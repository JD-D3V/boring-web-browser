// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/bitb_oauth_guard.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/scam/lookalike_brands.h"

namespace boring {

namespace {

using View = std::string_view;

constexpr size_t kMaxRedirectUriBytes = 4096;
constexpr size_t kMaxScopeParamBytes = 4096;
constexpr size_t kMaxHostBytes = 255;

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int HexDigitValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

bool EqualsIgnoreCase(View a, View b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiLower(a[i]) != AsciiLower(b[i])) return false;
  }
  return true;
}

bool StartsWithIgnoreCase(View text, View prefix) {
  if (text.size() < prefix.size()) return false;
  return EqualsIgnoreCase(text.substr(0, prefix.size()), prefix);
}

bool EndsWithIgnoreCase(View text, View suffix) {
  if (text.size() < suffix.size()) return false;
  return EqualsIgnoreCase(text.substr(text.size() - suffix.size()), suffix);
}

bool HostMatchesDomain(View host, View domain) {
  if (host.empty() || domain.empty()) return false;
  if (host == domain) return true;
  if (host.size() <= domain.size()) return false;
  const size_t dot_pos = host.size() - domain.size() - 1;
  return host[dot_pos] == '.' && host.substr(dot_pos + 1) == domain;
}

bool HostIsSubdomainOf(View host, View parent) {
  if (host.size() <= parent.size() + 1) return false;
  const size_t dot_pos = host.size() - parent.size() - 1;
  return host[dot_pos] == '.' && host.substr(dot_pos + 1) == parent;
}

View TrimAscii(View s) {
  while (!s.empty() && IsAsciiSpace(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && IsAsciiSpace(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

std::string ToLowerBounded(View s, size_t max_len) {
  const size_t n = std::min(s.size(), max_len);
  std::string out;
  out.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    const unsigned char ch = static_cast<unsigned char>(s[i]);
    if (ch == 0) continue;
    out.push_back(AsciiLower(static_cast<char>(ch)));
  }
  return out;
}

// Strips ASCII control chars and NUL bytes, keeping bounded printable text.
std::string SanitizeBoundedDisplay(View raw, size_t max_len) {
  std::string out;
  const size_t limit = std::min(raw.size(), max_len);
  out.reserve(limit);
  for (size_t i = 0; i < limit; ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    if (c < 0x20 || c == 0x7f) continue;
    out.push_back(static_cast<char>(c));
  }
  return out;
}

// Linear percent decoder for query parameters (optional '+' -> ' ').
std::string PercentDecode(View raw, bool plus_as_space, size_t max_out) {
  std::string out;
  out.reserve(std::min(raw.size(), max_out));
  for (size_t i = 0; i < raw.size() && out.size() < max_out; ++i) {
    const char c = raw[i];
    if (plus_as_space && c == '+') {
      out.push_back(' ');
    } else if (c == '%' && i + 2 < raw.size() && IsAsciiHex(raw[i + 1]) &&
               IsAsciiHex(raw[i + 2])) {
      const int hi = HexDigitValue(raw[i + 1]);
      const int lo = HexDigitValue(raw[i + 2]);
      const unsigned char byte = static_cast<unsigned char>((hi << 4) | lo);
      if (byte != 0) {
        out.push_back(static_cast<char>(byte));
      }
      i += 2;
    } else if (c != '\0') {
      out.push_back(c);
    }
  }
  return out;
}

struct ParsedUrl {
  bool valid = false;
  std::string scheme;
  bool has_userinfo = false;
  std::string host;       // Lowercase, without brackets or trailing dots.
  bool is_ipv6_literal = false;
  std::string path;       // Starts with '/' when non-empty.
  std::string query;      // Without leading '?'.
};

bool IsValidSchemeChar(char c, bool first) {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
  if (first) return false;
  return IsAsciiDigit(c) || c == '+' || c == '-' || c == '.';
}

// Parses scheme, authority/host, path, and query linearly (no backtracking).
ParsedUrl ParseUrlLinear(View raw_input, size_t max_bytes) {
  ParsedUrl out;
  View s = TrimAscii(raw_input.substr(0, std::min(raw_input.size(), max_bytes)));
  if (s.empty()) return out;

  // Reject embedded NUL or ASCII control chars in scheme/authority.
  size_t colon = View::npos;
  for (size_t i = 0; i < s.size() && i < 32; ++i) {
    if (s[i] == ':') {
      colon = i;
      break;
    }
    if (!IsValidSchemeChar(s[i], i == 0)) {
      break;
    }
  }
  if (colon == View::npos || colon == 0) {
    return out;
  }

  out.scheme = ToLowerBounded(s.substr(0, colon), 32);
  View rest = s.substr(colon + 1);

  // Strip fragment first so query parsing never includes '#...'.
  if (const size_t hash_pos = rest.find('#'); hash_pos != View::npos) {
    rest = rest.substr(0, hash_pos);
  }

  // Non-hierarchical schemes (e.g. javascript:, data:, vbscript:, mailto:).
  if (rest.size() < 2 || rest[0] != '/' || rest[1] != '/') {
    out.valid = true;
    out.path = std::string(rest.substr(0, std::min(rest.size(), size_t{512})));
    return out;
  }

  rest.remove_prefix(2);

  // Split query from authority+path.
  if (const size_t q_pos = rest.find('?'); q_pos != View::npos) {
    out.query = std::string(rest.substr(q_pos + 1));
    rest = rest.substr(0, q_pos);
  }

  // Split authority from path (treat '\' as authority terminator too).
  size_t path_pos = View::npos;
  for (size_t i = 0; i < rest.size(); ++i) {
    if (rest[i] == '/' || rest[i] == '\\') {
      path_pos = i;
      break;
    }
  }
  View authority = (path_pos == View::npos) ? rest : rest.substr(0, path_pos);
  if (path_pos != View::npos) {
    View raw_path = rest.substr(path_pos);
    out.path.reserve(std::min(raw_path.size(), size_t{2048}));
    for (size_t i = 0; i < raw_path.size() && out.path.size() < 2048; ++i) {
      const char ch = raw_path[i];
      if (ch == '\0' || ch == '\r' || ch == '\n') continue;
      out.path.push_back(ch == '\\' ? '/' : ch);
    }
  } else {
    out.path = "/";
  }

  // Handle userinfo ('user:pass@host').
  if (const size_t at_pos = authority.rfind('@'); at_pos != View::npos) {
    out.has_userinfo = true;
    authority = authority.substr(at_pos + 1);
  }

  authority = TrimAscii(authority);
  if (authority.empty()) {
    // Allow file:///... to still be marked valid so dangerous scheme checks fire.
    out.valid = (out.scheme == "file");
    return out;
  }

  View host_view;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == View::npos || close == 1) {
      return out;
    }
    host_view = authority.substr(1, close - 1);
    out.is_ipv6_literal = true;
    // Validate optional ':port' after ']'.
    View after = authority.substr(close + 1);
    if (!after.empty()) {
      if (after[0] != ':') return out;
      for (size_t i = 1; i < after.size(); ++i) {
        if (!IsAsciiDigit(after[i])) return out;
      }
    }
  } else {
    const size_t port_colon = authority.rfind(':');
    if (port_colon != View::npos) {
      View port_part = authority.substr(port_colon + 1);
      bool all_digits = !port_part.empty();
      for (char ch : port_part) {
        if (!IsAsciiDigit(ch)) {
          all_digits = false;
          break;
        }
      }
      if (all_digits) {
        host_view = authority.substr(0, port_colon);
      } else {
        host_view = authority;
      }
    } else {
      host_view = authority;
    }
  }

  if (host_view.empty() || host_view.size() > kMaxHostBytes) {
    return out;
  }

  // Reject whitespace or control bytes inside host.
  std::string host_lower;
  host_lower.reserve(host_view.size());
  for (size_t i = 0; i < host_view.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(host_view[i]);
    if (c <= 0x20 || c == 0x7f || c == '<' || c == '>' || c == '"' ||
        c == '\'' || c == '`' || c == '\\') {
      return out;
    }
    host_lower.push_back(AsciiLower(static_cast<char>(c)));
  }

  while (!host_lower.empty() && host_lower.back() == '.') {
    host_lower.pop_back();
  }
  if (host_lower.empty()) {
    return out;
  }

  out.host = std::move(host_lower);
  out.valid = true;
  return out;
}

// Normalizes a bare hostname or URL string into a lowercase host without port
// or trailing dots.
std::string NormalizeHost(View raw) {
  View s = TrimAscii(raw.substr(0, std::min(raw.size(), kMaxBitbFieldBytes)));
  if (s.empty()) return {};
  if (s.find("://") != View::npos) {
    ParsedUrl parsed = ParseUrlLinear(s, kMaxBitbFieldBytes);
    return parsed.valid ? parsed.host : std::string{};
  }
  // Trim path/query/fragment if present.
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '/' || s[i] == '?' || s[i] == '#' || s[i] == '\\') {
      s = s.substr(0, i);
      break;
    }
  }
  if (const size_t at = s.rfind('@'); at != View::npos) {
    s = s.substr(at + 1);
  }
  if (!s.empty() && s.front() == '[') {
    const size_t close = s.find(']');
    if (close == View::npos) return {};
    s = s.substr(1, close - 1);
  } else if (const size_t colon = s.rfind(':'); colon != View::npos) {
    View port = s.substr(colon + 1);
    bool digits = !port.empty();
    for (char c : port) {
      if (!IsAsciiDigit(c)) {
        digits = false;
        break;
      }
    }
    if (digits) s = s.substr(0, colon);
  }
  if (s.empty() || s.size() > kMaxHostBytes) return {};
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x20 || uc == 0x7f) return {};
    out.push_back(AsciiLower(c));
  }
  while (!out.empty() && out.back() == '.') {
    out.pop_back();
  }
  return out;
}

bool IsLoopbackHost(View host) {
  return host == "localhost" || host == "127.0.0.1" || host == "::1" ||
         host == "0:0:0:0:0:0:0:1" || HostIsSubdomainOf(host, "localhost");
}

bool IsLocalOrSafeHost(View host) {
  if (host.empty()) return true;
  if (IsLoopbackHost(host)) return true;
  if (host.find('.') == View::npos && host.find(':') == View::npos) {
    return true;  // Single-label intranet/non-unique hostname.
  }
  constexpr View kSafeSuffixes[] = {
      ".local", ".internal", ".lan", ".home", ".corp", ".intranet",
      ".gov",   ".edu",      ".mil", ".gov.uk", ".ac.uk", ".gov.au",
      ".edu.au", ".gc.ca",
  };
  for (View suf : kSafeSuffixes) {
    if (EndsWithIgnoreCase(host, suf)) return true;
  }
  // Boring Browser official domains.
  if (const size_t dot = host.rfind('.'); dot != View::npos) {
    View without_tld = host.substr(0, dot);
    if (without_tld == "boringbrowser" ||
        EndsWithIgnoreCase(without_tld, ".boringbrowser")) {
      return true;
    }
  }
  return false;
}

bool ParseIpv4Segment(View part, uint64_t* out_val, uint64_t max_val) {
  if (part.empty() || part.size() > 16) return false;
  uint64_t val = 0;
  if (part.size() >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X')) {
    if (part.size() == 2) return false;
    for (size_t i = 2; i < part.size(); ++i) {
      const int d = HexDigitValue(part[i]);
      if (d < 0) return false;
      val = (val << 4) | static_cast<uint64_t>(d);
      if (val > max_val) return false;
    }
  } else if (part.size() > 1 && part[0] == '0') {
    for (size_t i = 1; i < part.size(); ++i) {
      if (part[i] < '0' || part[i] > '7') return false;
      val = (val << 3) | static_cast<uint64_t>(part[i] - '0');
      if (val > max_val) return false;
    }
  } else {
    for (char c : part) {
      if (!IsAsciiDigit(c)) return false;
      val = val * 10 + static_cast<uint64_t>(c - '0');
      if (val > max_val) return false;
    }
  }
  *out_val = val;
  return true;
}

// Detects standard dotted IPv4, shorthand IPv4, decimal integer IPv4, hex/octal
// IPv4, and IPv6 literals.
bool IsIpAddressHost(View host, bool is_ipv6_literal) {
  if (host.empty()) return false;
  if (is_ipv6_literal || host.find(':') != View::npos) return true;

  std::array<View, 4> parts;
  size_t count = 0;
  size_t start = 0;
  while (start <= host.size()) {
    const size_t dot = host.find('.', start);
    if (count >= 4) return false;
    if (dot == View::npos) {
      parts[count++] = host.substr(start);
      break;
    }
    parts[count++] = host.substr(start, dot - start);
    start = dot + 1;
  }
  if (count == 0) return false;

  for (size_t i = 0; i < count; ++i) {
    const bool is_last = (i + 1 == count);
    uint64_t max_val = 255ULL;
    if (is_last) {
      if (count == 1) max_val = 0xFFFFFFFFULL;
      else if (count == 2) max_val = 0xFFFFFFULL;
      else if (count == 3) max_val = 0xFFFFULL;
    }
    uint64_t parsed = 0;
    if (!ParseIpv4Segment(parts[i], &parsed, max_val)) {
      return false;
    }
  }
  return true;
}

bool HasPunycodeOrNonAscii(View host) {
  for (unsigned char c : host) {
    if (c >= 0x80) return true;
  }
  size_t start = 0;
  while (start < host.size()) {
    const size_t dot = host.find('.', start);
    const View label = (dot == View::npos) ? host.substr(start)
                                           : host.substr(start, dot - start);
    if (StartsWithIgnoreCase(label, "xn--")) {
      return true;
    }
    if (dot == View::npos) break;
    start = dot + 1;
  }
  return false;
}

std::string ExtractRegistrableDomainApprox(View host) {
  if (host.empty() || host.find(':') != View::npos) {
    return std::string(host);
  }
  std::vector<View> labels;
  size_t start = 0;
  while (start < host.size()) {
    const size_t dot = host.find('.', start);
    if (dot == View::npos) {
      labels.push_back(host.substr(start));
      break;
    }
    labels.push_back(host.substr(start, dot - start));
    start = dot + 1;
  }
  if (labels.size() <= 2) return std::string(host);

  constexpr View kTwoPartPublicSuffixes[] = {
      "co.uk",  "org.uk", "ac.uk",  "gov.uk", "com.au", "net.au", "org.au",
      "co.nz",  "co.jp",  "ne.jp",  "or.jp",  "com.br", "com.mx", "co.in",
      "co.za",  "co.kr",  "com.sg", "com.hk", "com.tw", "com.tr", "com.cn",
      "co.id",  "com.ar", "com.co", "com.my", "com.ph", "com.vn", "com.pl",
      "co.il",  "com.ng", "com.sa", "com.eg", "com.pk", "com.pe", "co.th",
      "com.ua", "com.ec",
  };
  const std::string last_two =
      std::string(labels[labels.size() - 2]) + "." + std::string(labels.back());
  for (View sfx : kTwoPartPublicSuffixes) {
    if (last_two == sfx && labels.size() >= 3) {
      return std::string(labels[labels.size() - 3]) + "." + last_two;
    }
  }
  return last_two;
}

bool IsKnownUrlShortener(View host) {
  constexpr View kShorteners[] = {
      "bit.ly",      "tinyurl.com", "t.co",       "cutt.ly",
      "rb.gy",       "is.gd",       "v.gd",       "rebrand.ly",
      "shorturl.at", "ow.ly",       "tiny.cc",    "goo.gl",
      "buff.ly",     "bl.ink",      "short.io",   "clck.ru",
      "s.id",        "t.ly",        "lnkd.in",    "bitly.com",
  };
  for (View s : kShorteners) {
    if (HostMatchesDomain(host, s)) return true;
  }
  return false;
}

bool HasSuspiciousTldOrTunnel(View host) {
  constexpr View kSuspiciousTlds[] = {
      ".xyz",     ".top",     ".click",   ".tk",      ".ml",
      ".ga",      ".cf",      ".gq",      ".buzz",    ".icu",
      ".rest",    ".zip",     ".mov",     ".monster", ".cfd",
      ".sbs",     ".cam",     ".cyou",    ".quest",   ".loan",
      ".men",     ".work",    ".fit",     ".stream",
  };
  for (View tld : kSuspiciousTlds) {
    if (EndsWithIgnoreCase(host, tld)) return true;
  }
  constexpr View kEphemeralTunnels[] = {
      "ngrok.io",         "ngrok-free.app",   "ngrok-free.dev",
      "trycloudflare.com", "serveo.net",      "localtunnel.me",
      "loca.lt",          "duckdns.org",      "nip.io",
      "sslip.io",         "xip.io",           "burpcollaborator.net",
      "oastify.com",      "interact.sh",      "pipedream.net",
      "webhook.site",
  };
  for (View tunnel : kEphemeralTunnels) {
    if (HostMatchesDomain(host, tunnel)) return true;
  }
  return false;
}

bool IsDangerousScheme(View scheme) {
  return scheme == "javascript" || scheme == "data" || scheme == "blob" ||
         scheme == "file" || scheme == "vbscript";
}

// ---- Identity Provider Catalog (bare hosts only, zero URL schemes) ----

enum class IdpMatchMode {
  kExactHost,
  kDomainOrSubdomain,
  kSubdomainOnly,
};

struct IdpTarget {
  View pattern;
  View canonical_host;
  View display_name;
  View family_domain;
  View required_path_prefix;  // Optional; empty matches any path.
  IdpMatchMode mode;
};

constexpr IdpTarget kBitbIdpTargets[] = {
    {"accounts.google.com", "accounts.google.com", "Google", "google.com", "",
     IdpMatchMode::kExactHost},
    {"myaccount.google.com", "myaccount.google.com", "Google", "google.com", "",
     IdpMatchMode::kExactHost},
    {"oauth2.googleapis.com", "oauth2.googleapis.com", "Google",
     "googleapis.com", "", IdpMatchMode::kExactHost},
    {"login.microsoftonline.com", "login.microsoftonline.com", "Microsoft",
     "microsoftonline.com", "", IdpMatchMode::kExactHost},
    {"login.live.com", "login.live.com", "Microsoft", "live.com", "",
     IdpMatchMode::kExactHost},
    {"login.microsoft.com", "login.microsoft.com", "Microsoft", "microsoft.com",
     "", IdpMatchMode::kExactHost},
    {"account.microsoft.com", "account.microsoft.com", "Microsoft",
     "microsoft.com", "", IdpMatchMode::kExactHost},
    {"appleid.apple.com", "appleid.apple.com", "Apple", "apple.com", "",
     IdpMatchMode::kExactHost},
    {"idmsa.apple.com", "idmsa.apple.com", "Apple", "apple.com", "",
     IdpMatchMode::kExactHost},
    {"account.apple.com", "account.apple.com", "Apple", "apple.com", "",
     IdpMatchMode::kExactHost},
    {"okta.com", "okta.com", "Okta", "okta.com", "",
     IdpMatchMode::kDomainOrSubdomain},
    {"oktapreview.com", "oktapreview.com", "Okta", "oktapreview.com", "",
     IdpMatchMode::kDomainOrSubdomain},
    {"okta-emea.com", "okta-emea.com", "Okta", "okta-emea.com", "",
     IdpMatchMode::kDomainOrSubdomain},
    {"github.com", "github.com", "GitHub", "github.com", "/login",
     IdpMatchMode::kDomainOrSubdomain},
    {"github.com", "github.com", "GitHub", "github.com", "/session",
     IdpMatchMode::kDomainOrSubdomain},
    {"paypal.com", "paypal.com", "PayPal", "paypal.com", "/signin",
     IdpMatchMode::kDomainOrSubdomain},
    {"paypal.com", "paypal.com", "PayPal", "paypal.com", "/login",
     IdpMatchMode::kDomainOrSubdomain},
    {"auth0.com", "auth0.com", "Auth0", "auth0.com", "",
     IdpMatchMode::kSubdomainOnly},
    {"onelogin.com", "onelogin.com", "OneLogin", "onelogin.com", "",
     IdpMatchMode::kSubdomainOnly},
    {"duosecurity.com", "duosecurity.com", "Duo", "duosecurity.com", "",
     IdpMatchMode::kSubdomainOnly},
    {"login.salesforce.com", "login.salesforce.com", "Salesforce",
     "salesforce.com", "", IdpMatchMode::kExactHost},
    {"signin.aws.amazon.com", "signin.aws.amazon.com", "AWS", "amazon.com", "",
     IdpMatchMode::kExactHost},
    {"awsapps.com", "awsapps.com", "AWS", "awsapps.com", "",
     IdpMatchMode::kSubdomainOnly},
    {"login.yahoo.com", "login.yahoo.com", "Yahoo", "yahoo.com", "",
     IdpMatchMode::kExactHost},
    {"account.proton.me", "account.proton.me", "Proton", "proton.me", "",
     IdpMatchMode::kExactHost},
    {"facebook.com", "facebook.com", "Facebook", "facebook.com", "/login",
     IdpMatchMode::kDomainOrSubdomain},
    {"steamcommunity.com", "steamcommunity.com", "Steam", "steamcommunity.com",
     "/openid", IdpMatchMode::kDomainOrSubdomain},
    {"steamcommunity.com", "steamcommunity.com", "Steam", "steamcommunity.com",
     "/login", IdpMatchMode::kDomainOrSubdomain},
    {"linkedin.com", "linkedin.com", "LinkedIn", "linkedin.com", "/login",
     IdpMatchMode::kDomainOrSubdomain},
    {"discord.com", "discord.com", "Discord", "discord.com", "/login",
     IdpMatchMode::kDomainOrSubdomain},
    {"dropbox.com", "dropbox.com", "Dropbox", "dropbox.com", "/login",
     IdpMatchMode::kDomainOrSubdomain},
    {"dashboard.stripe.com", "dashboard.stripe.com", "Stripe", "stripe.com", "",
     IdpMatchMode::kExactHost},
    {"login.coinbase.com", "login.coinbase.com", "Coinbase", "coinbase.com", "",
     IdpMatchMode::kExactHost},
    {"slack.com", "slack.com", "Slack", "slack.com", "/signin",
     IdpMatchMode::kDomainOrSubdomain},
};

// Trusted IdP parent domains whose own pages are NEVER flagged as BitB popups.
constexpr View kTrustedIdpDomains[] = {
    "google.com",       "googleapis.com",     "microsoftonline.com",
    "microsoft.com",    "live.com",           "windows.net",
    "apple.com",        "icloud.com",         "okta.com",
    "oktapreview.com",  "okta-emea.com",      "github.com",
    "paypal.com",       "auth0.com",          "onelogin.com",
    "duosecurity.com",  "salesforce.com",     "amazon.com",
    "awsapps.com",      "yahoo.com",          "proton.me",
    "facebook.com",     "steamcommunity.com", "linkedin.com",
    "discord.com",      "dropbox.com",        "stripe.com",
    "coinbase.com",     "slack.com",
};

bool IsTrustedIdpPageHost(View host) {
  for (View d : kTrustedIdpDomains) {
    if (HostMatchesDomain(host, d)) return true;
  }
  return false;
}

struct MatchedBitbIdp {
  bool matched = false;
  std::string host;
  std::string display_name;
  std::string family_domain;
};

// Extracts host and optional path from fake address-bar text such as
// "https://accounts.google.com/v3/signin", "Secure | login.microsoftonline.com",
// or "github.com/login?return_to=...".
MatchedBitbIdp MatchSpoofedIdpFromAddressBar(View raw_text,
                                             bool has_fake_https_lock) {
  MatchedBitbIdp result;
  if (raw_text.empty()) return result;
  const std::string lower = ToLowerBounded(raw_text, kMaxBitbFieldBytes);

  // Scan linearly for candidate URL/host tokens.
  auto try_host_and_path = [&](View host, View path,
                               bool explicit_scheme) -> bool {
    if (host.empty() || host.find('.') == View::npos) return false;
    for (const IdpTarget& target : kBitbIdpTargets) {
      bool host_ok = false;
      switch (target.mode) {
        case IdpMatchMode::kExactHost:
          host_ok = (host == target.pattern);
          break;
        case IdpMatchMode::kDomainOrSubdomain:
          host_ok = HostMatchesDomain(host, target.pattern);
          break;
        case IdpMatchMode::kSubdomainOnly:
          host_ok = HostIsSubdomainOf(host, target.pattern);
          break;
      }
      if (!host_ok) continue;

      if (!target.required_path_prefix.empty()) {
        const bool path_matches =
            StartsWithIgnoreCase(path, target.required_path_prefix);
        // For path-scoped domains (github.com/login, paypal.com/signin),
        // require the login path prefix UNLESS the fake address bar explicitly
        // displays a scheme + lock with the bare domain (e.g. "github.com/login"
        // always matches; bare "github.com" without path requires lock+scheme
        // and is checked only for dedicated auth hosts).
        if (!path_matches) {
          continue;
        }
      } else if (!explicit_scheme && !has_fake_https_lock) {
        // Require either an explicit scheme ("https://") or a fake lock icon
        // so incidental text mentioning "okta.com" does not trigger.
        continue;
      }

      result.matched = true;
      result.host = std::string(host);
      result.display_name = std::string(target.display_name);
      result.family_domain = std::string(target.family_domain);
      return true;
    }
    return false;
  };

  // Pass 1: Look for explicit "https://" or "http://" anywhere in the bar text.
  size_t pos = 0;
  while (pos < lower.size()) {
    const size_t https_pos = lower.find("https://", pos);
    const size_t http_pos = lower.find("http://", pos);
    size_t scheme_pos = View::npos;
    if (https_pos != View::npos && http_pos != View::npos) {
      scheme_pos = std::min(https_pos, http_pos);
    } else {
      scheme_pos = (https_pos != View::npos) ? https_pos : http_pos;
    }
    if (scheme_pos == View::npos) break;

    size_t end = scheme_pos;
    while (end < lower.size() && !IsAsciiSpace(lower[end]) &&
           lower[end] != '"' && lower[end] != '\'' && lower[end] != '<' &&
           lower[end] != '>') {
      ++end;
    }
    const ParsedUrl parsed =
        ParseUrlLinear(View(lower).substr(scheme_pos, end - scheme_pos),
                       kMaxBitbFieldBytes);
    if (parsed.valid && try_host_and_path(parsed.host, parsed.path, true)) {
      return result;
    }
    pos = end + 1;
  }

  // Pass 2: Bare host/path tokens (when fake lock icon is shown, e.g.,
  // "[lock] accounts.google.com/v3/signin" or "[lock] github.com/login").
  auto is_token_sep = [](char c) {
    return IsAsciiSpace(c) || c == '|' || c == '[' || c == ']' || c == '(' ||
           c == ')' || c == '"' || c == '\'' || c == '<' || c == '>' ||
           static_cast<unsigned char>(c) >= 0x80;
  };
  size_t i = 0;
  while (i < lower.size()) {
    while (i < lower.size() && is_token_sep(lower[i])) {
      ++i;
    }
    if (i >= lower.size()) break;
    const size_t start = i;
    while (i < lower.size() && !is_token_sep(lower[i])) {
      ++i;
    }
    View tok = View(lower).substr(start, i - start);
    if (tok.find('.') == View::npos) continue;
    if (tok.find("://") != View::npos) continue;

    // Split host from optional path/query.
    size_t slash = tok.find('/');
    View raw_host = (slash == View::npos) ? tok : tok.substr(0, slash);
    View raw_path = (slash == View::npos) ? View("/") : tok.substr(slash);
    if (const size_t q = raw_path.find('?'); q != View::npos) {
      raw_path = raw_path.substr(0, q);
    }
    const std::string host = NormalizeHost(raw_host);
    if (try_host_and_path(host, raw_path, false)) {
      return result;
    }
  }

  return result;
}

// ---- OAuth Endpoint & Scope Classifiers ----

enum class OAuthEndpointKind {
  kNone = 0,
  kConsent,
  kDeviceCode,
};

struct MatchedOAuthEndpoint {
  OAuthEndpointKind kind = OAuthEndpointKind::kNone;
  View idp_display;
  View idp_family;  // Used to exempt legitimate same-IdP redirect hops.
};

MatchedOAuthEndpoint MatchOAuthEndpoint(View host, View path) {
  std::string lower_path = ToLowerBounded(path, 512);
  // Trim trailing slashes (keep leading '/').
  while (lower_path.size() > 1 && lower_path.back() == '/') {
    lower_path.pop_back();
  }

  // Microsoft Entra / Azure AD / Live
  if (host == "login.microsoftonline.com" || host == "login.microsoft.com" ||
      host == "login.windows.net" || host == "login.live.com") {
    if (EndsWithIgnoreCase(lower_path, "/oauth2/v2.0/authorize") ||
        EndsWithIgnoreCase(lower_path, "/oauth2/authorize") ||
        lower_path == "/oauth20_authorize.srf" ||
        EndsWithIgnoreCase(lower_path, "/adminconsent")) {
      return {OAuthEndpointKind::kConsent, "Microsoft", "microsoft"};
    }
    if (lower_path == "/devicelogin" || lower_path == "/device" ||
        EndsWithIgnoreCase(lower_path, "/oauth2/deviceauth") ||
        EndsWithIgnoreCase(lower_path, "/devicelogin")) {
      return {OAuthEndpointKind::kDeviceCode, "Microsoft", "microsoft"};
    }
  }
  if (host == "microsoft.com" || host == "www.microsoft.com") {
    if (lower_path == "/devicelogin" ||
        StartsWithIgnoreCase(lower_path, "/devicelogin/")) {
      return {OAuthEndpointKind::kDeviceCode, "Microsoft", "microsoft"};
    }
  }

  // Google
  if (host == "accounts.google.com" || host == "oauth2.googleapis.com") {
    if (lower_path == "/o/oauth2/v2/auth" || lower_path == "/o/oauth2/auth" ||
        StartsWithIgnoreCase(lower_path, "/signin/oauth")) {
      return {OAuthEndpointKind::kConsent, "Google", "google"};
    }
    if (lower_path == "/device" ||
        lower_path == "/o/oauth2/device/usercode") {
      return {OAuthEndpointKind::kDeviceCode, "Google", "google"};
    }
  }
  if (host == "google.com" || host == "www.google.com") {
    if (lower_path == "/device") {
      return {OAuthEndpointKind::kDeviceCode, "Google", "google"};
    }
  }

  // GitHub
  if (host == "github.com") {
    if (lower_path == "/login/oauth/authorize") {
      return {OAuthEndpointKind::kConsent, "GitHub", "github"};
    }
    if (lower_path == "/login/device" ||
        StartsWithIgnoreCase(lower_path, "/login/device/")) {
      return {OAuthEndpointKind::kDeviceCode, "GitHub", "github"};
    }
  }

  // Apple
  if (host == "appleid.apple.com") {
    if (lower_path == "/auth/authorize") {
      return {OAuthEndpointKind::kConsent, "Apple", "apple"};
    }
  }

  // Okta
  if (HostMatchesDomain(host, "okta.com") ||
      HostMatchesDomain(host, "oktapreview.com") ||
      HostMatchesDomain(host, "okta-emea.com")) {
    if (EndsWithIgnoreCase(lower_path, "/v1/authorize") ||
        lower_path == "/oauth2/v1/authorize") {
      return {OAuthEndpointKind::kConsent, "Okta", "okta"};
    }
    if (lower_path == "/activate" || lower_path == "/device") {
      return {OAuthEndpointKind::kDeviceCode, "Okta", "okta"};
    }
  }

  // Auth0
  if (HostIsSubdomainOf(host, "auth0.com")) {
    if (lower_path == "/authorize") {
      return {OAuthEndpointKind::kConsent, "Auth0", "auth0"};
    }
    if (lower_path == "/activate") {
      return {OAuthEndpointKind::kDeviceCode, "Auth0", "auth0"};
    }
  }

  // Slack, Discord, Dropbox, Salesforce, Atlassian, Zoom
  if (host == "slack.com" &&
      (lower_path == "/oauth/v2/authorize" ||
       lower_path == "/oauth/authorize")) {
    return {OAuthEndpointKind::kConsent, "Slack", "slack"};
  }
  if (host == "discord.com" &&
      (lower_path == "/oauth2/authorize" ||
       lower_path == "/api/oauth2/authorize")) {
    return {OAuthEndpointKind::kConsent, "Discord", "discord"};
  }
  if ((host == "dropbox.com" || host == "www.dropbox.com") &&
      lower_path == "/oauth2/authorize") {
    return {OAuthEndpointKind::kConsent, "Dropbox", "dropbox"};
  }
  if (host == "login.salesforce.com" &&
      lower_path == "/services/oauth2/authorize") {
    return {OAuthEndpointKind::kConsent, "Salesforce", "salesforce"};
  }
  if (host == "auth.atlassian.com" && lower_path == "/authorize") {
    return {OAuthEndpointKind::kConsent, "Atlassian", "atlassian"};
  }
  if (host == "zoom.us" && lower_path == "/oauth/authorize") {
    return {OAuthEndpointKind::kConsent, "Zoom", "zoom"};
  }

  return {};
}

bool IsSameIdpFamilyHost(View host, View family) {
  if (host.empty()) return true;
  if (family == "microsoft") {
    return HostMatchesDomain(host, "microsoft.com") ||
           HostMatchesDomain(host, "microsoftonline.com") ||
           HostMatchesDomain(host, "live.com") ||
           HostMatchesDomain(host, "aka.ms") ||
           HostMatchesDomain(host, "office.com") ||
           HostMatchesDomain(host, "azure.com") ||
           HostMatchesDomain(host, "windows.net");
  }
  if (family == "google") {
    return HostMatchesDomain(host, "google.com") ||
           HostMatchesDomain(host, "googleapis.com") ||
           HostMatchesDomain(host, "gstatic.com") ||
           HostMatchesDomain(host, "goo.gle");
  }
  if (family == "github") {
    return HostMatchesDomain(host, "github.com");
  }
  if (family == "okta") {
    return HostMatchesDomain(host, "okta.com") ||
           HostMatchesDomain(host, "oktapreview.com") ||
           HostMatchesDomain(host, "okta-emea.com");
  }
  if (family == "auth0") {
    return HostMatchesDomain(host, "auth0.com");
  }
  return false;
}

struct QueryParams {
  std::string redirect_uri;
  std::vector<std::string> scope_values;
  std::string access_type;
  std::string otc;
  std::string user_code;
};

QueryParams ParseOAuthQueryParams(View query) {
  QueryParams params;
  const size_t limit = std::min(query.size(), kMaxOAuthUrlBytes);
  size_t pos = 0;
  size_t pair_count = 0;
  while (pos < limit && pair_count < 128) {
    ++pair_count;
    size_t amp = query.find('&', pos);
    if (amp == View::npos || amp > limit) amp = limit;
    View pair = query.substr(pos, amp - pos);
    pos = (amp < limit) ? amp + 1 : limit;
    if (pair.empty()) continue;

    const size_t eq = pair.find('=');
    if (eq == View::npos) continue;
    const std::string key = ToLowerBounded(
        PercentDecode(pair.substr(0, eq), true, 64), 64);
    const View raw_val = pair.substr(eq + 1);

    if ((key == "redirect_uri" || key == "redirect_url") &&
        params.redirect_uri.empty()) {
      params.redirect_uri =
          PercentDecode(raw_val, false, kMaxRedirectUriBytes);
    } else if (key == "scope" || key == "scopes") {
      if (params.scope_values.size() < 8) {
        params.scope_values.push_back(
            PercentDecode(raw_val, true, kMaxScopeParamBytes));
      }
    } else if (key == "access_type" && params.access_type.empty()) {
      params.access_type = ToLowerBounded(PercentDecode(raw_val, true, 32), 32);
    } else if (key == "otc" && params.otc.empty()) {
      params.otc = SanitizeBoundedDisplay(PercentDecode(raw_val, true, 64), 64);
    } else if ((key == "user_code" || key == "usercode" ||
                key == "device_code") &&
               params.user_code.empty()) {
      params.user_code =
          SanitizeBoundedDisplay(PercentDecode(raw_val, true, 64), 64);
    }
  }
  return params;
}

enum class ScopeSeverity {
  kBenign = 0,
  kSensitive,     // High-risk when combined with offline_access or another high-risk scope.
  kHighRisk,      // Dangerous on its own when paired with suspicious redirect_uri.
  kOfflineAccess, // Persistence amplifier.
};

enum class CapabilityBucket {
  kNone = 0,
  kEmailReadWriteSend,
  kEmailSend,
  kEmailRead,
  kCloudFilesFull,
  kDirectoryOrOrgAdmin,
  kCodeReposFull,
  kCloudPlatformAdmin,
  kAllAppPermissions,
};

struct ScopeRule {
  View normalized_key;
  View canonical_label;
  ScopeSeverity severity;
  CapabilityBucket bucket;
};

// All URI scopes are stored WITHOUT "https://" scheme (stripped dynamically at
// match time) so no external https:// literals appear in source.
constexpr ScopeRule kScopeRules[] = {
    // Persistence amplifier
    {"offline_access", "offline_access", ScopeSeverity::kOfflineAccess,
     CapabilityBucket::kNone},

    // Microsoft Graph / Exchange / Office 365 Mail
    {"mail.readwrite", "Mail.ReadWrite", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"mail.readwrite.shared", "Mail.ReadWrite.Shared", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"mail.send", "Mail.Send", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailSend},
    {"mail.send.shared", "Mail.Send.Shared", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailSend},
    {"mailboxsettings.readwrite", "MailboxSettings.ReadWrite",
     ScopeSeverity::kHighRisk, CapabilityBucket::kEmailReadWriteSend},
    {"ews.accessasuser.all", "EWS.AccessAsUser.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"eas.accessasuser.all", "EAS.AccessAsUser.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"imap.accessasuser.all", "IMAP.AccessAsUser.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"pop.accessasuser.all", "POP.AccessAsUser.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"smtp.send", "SMTP.Send", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailSend},
    {"mail.read", "Mail.Read", ScopeSeverity::kSensitive,
     CapabilityBucket::kEmailRead},

    // Microsoft Files / SharePoint / OneDrive
    {"files.readwrite.all", "Files.ReadWrite.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kCloudFilesFull},
    {"files.readwrite", "Files.ReadWrite", ScopeSeverity::kSensitive,
     CapabilityBucket::kCloudFilesFull},
    {"files.read.all", "Files.Read.All", ScopeSeverity::kSensitive,
     CapabilityBucket::kCloudFilesFull},
    {"sites.readwrite.all", "Sites.ReadWrite.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kCloudFilesFull},
    {"sites.fullcontrol.all", "Sites.FullControl.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kCloudFilesFull},

    // Microsoft Entra Directory / Admin
    {"directory.readwrite.all", "Directory.ReadWrite.All",
     ScopeSeverity::kHighRisk, CapabilityBucket::kDirectoryOrOrgAdmin},
    {"rolemanagement.readwrite.directory", "RoleManagement.ReadWrite.Directory",
     ScopeSeverity::kHighRisk, CapabilityBucket::kDirectoryOrOrgAdmin},
    {"application.readwrite.all", "Application.ReadWrite.All",
     ScopeSeverity::kHighRisk, CapabilityBucket::kDirectoryOrOrgAdmin},
    {"approleassignment.readwrite.all", "AppRoleAssignment.ReadWrite.All",
     ScopeSeverity::kHighRisk, CapabilityBucket::kDirectoryOrOrgAdmin},
    {"delegatedpermissiongrant.readwrite.all",
     "DelegatedPermissionGrant.ReadWrite.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"user.readwrite.all", "User.ReadWrite.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"group.readwrite.all", "Group.ReadWrite.All", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {".default", ".default", ScopeSeverity::kSensitive,
     CapabilityBucket::kAllAppPermissions},

    // Google Mail / Drive / Admin / Cloud
    {"mail.google.com", "mail.google.com", ScopeSeverity::kHighRisk,
     CapabilityBucket::kEmailReadWriteSend},
    {"www.googleapis.com/auth/gmail.modify", "gmail.modify",
     ScopeSeverity::kHighRisk, CapabilityBucket::kEmailReadWriteSend},
    {"www.googleapis.com/auth/gmail.send", "gmail.send",
     ScopeSeverity::kHighRisk, CapabilityBucket::kEmailSend},
    {"www.googleapis.com/auth/gmail.compose", "gmail.compose",
     ScopeSeverity::kHighRisk, CapabilityBucket::kEmailSend},
    {"www.googleapis.com/auth/gmail.settings.basic", "gmail.settings.basic",
     ScopeSeverity::kHighRisk, CapabilityBucket::kEmailReadWriteSend},
    {"www.googleapis.com/auth/gmail.settings.sharing", "gmail.settings.sharing",
     ScopeSeverity::kHighRisk, CapabilityBucket::kEmailReadWriteSend},
    {"www.googleapis.com/auth/gmail.readonly", "gmail.readonly",
     ScopeSeverity::kSensitive, CapabilityBucket::kEmailRead},
    {"www.googleapis.com/auth/drive", "drive", ScopeSeverity::kHighRisk,
     CapabilityBucket::kCloudFilesFull},
    {"www.googleapis.com/auth/drive.readonly", "drive.readonly",
     ScopeSeverity::kSensitive, CapabilityBucket::kCloudFilesFull},
    {"www.googleapis.com/auth/admin.directory.user", "admin.directory.user",
     ScopeSeverity::kHighRisk, CapabilityBucket::kDirectoryOrOrgAdmin},
    {"www.googleapis.com/auth/admin.directory.group", "admin.directory.group",
     ScopeSeverity::kHighRisk, CapabilityBucket::kDirectoryOrOrgAdmin},
    {"www.googleapis.com/auth/cloud-platform", "cloud-platform",
     ScopeSeverity::kHighRisk, CapabilityBucket::kCloudPlatformAdmin},

    // GitHub
    {"repo", "repo", ScopeSeverity::kSensitive,
     CapabilityBucket::kCodeReposFull},
    {"admin:org", "admin:org", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"write:org", "write:org", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"delete_repo", "delete_repo", ScopeSeverity::kHighRisk,
     CapabilityBucket::kCodeReposFull},
    {"workflow", "workflow", ScopeSeverity::kSensitive,
     CapabilityBucket::kCodeReposFull},
    {"admin:public_key", "admin:public_key", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"admin:gpg_key", "admin:gpg_key", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"admin:ssh_signing_key", "admin:ssh_signing_key", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
    {"site_admin", "site_admin", ScopeSeverity::kHighRisk,
     CapabilityBucket::kDirectoryOrOrgAdmin},
};

std::string NormalizeScopeToken(View raw_token) {
  // Handle doubly-encoded scope URIs if present.
  std::string decoded =
      (raw_token.find('%') != View::npos)
          ? PercentDecode(raw_token, false, 256)
          : std::string(raw_token.substr(0, std::min(raw_token.size(), size_t{256})));
  std::string s = ToLowerBounded(TrimAscii(decoded), 256);

  if (StartsWithIgnoreCase(s, "https://")) {
    s.erase(0, 8);
  } else if (StartsWithIgnoreCase(s, "http://")) {
    s.erase(0, 7);
  }
  while (!s.empty() && s.back() == '/') {
    s.pop_back();
  }

  // Strip known Microsoft resource prefixes so "graph.microsoft.com/mail.readwrite"
  // normalizes cleanly to "mail.readwrite".
  constexpr View kMicrosoftResourcePrefixes[] = {
      "graph.microsoft.com/",
      "outlook.office.com/",
      "outlook.office365.com/",
      "graph.windows.net/",
  };
  for (View pfx : kMicrosoftResourcePrefixes) {
    if (StartsWithIgnoreCase(s, pfx)) {
      s.erase(0, pfx.size());
      break;
    }
  }
  return s;
}

const char* DescribeCapability(CapabilityBucket bucket) {
  switch (bucket) {
    case CapabilityBucket::kEmailReadWriteSend:
      return "read, modify, and send your emails";
    case CapabilityBucket::kEmailSend:
      return "send emails from your account";
    case CapabilityBucket::kEmailRead:
      return "read your emails";
    case CapabilityBucket::kCloudFilesFull:
      return "read and edit all of your cloud files";
    case CapabilityBucket::kDirectoryOrOrgAdmin:
      return "change organization and directory accounts";
    case CapabilityBucket::kCodeReposFull:
      return "read and write all of your code repositories";
    case CapabilityBucket::kCloudPlatformAdmin:
      return "manage your cloud infrastructure";
    case CapabilityBucket::kAllAppPermissions:
      return "use all default permissions assigned to this app";
    case CapabilityBucket::kNone:
      return "";
  }
  return "";
}

void PushUniqueString(std::vector<std::string>& vec, View val) {
  if (val.empty()) return;
  for (const std::string& existing : vec) {
    if (existing == val) return;
  }
  vec.emplace_back(val);
}

std::string JoinHumanList(const std::vector<std::string>& items) {
  if (items.empty()) return {};
  if (items.size() == 1) return items[0];
  if (items.size() == 2) return items[0] + " and " + items[1];
  std::string out;
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out += (i + 1 == items.size()) ? ", and " : ", ";
    }
    out += items[i];
  }
  return out;
}

struct RedirectUriAssessment {
  bool suspicious = false;
  bool dangerous_scheme = false;
  uint32_t flags = 0;
  std::string sanitized_host;
  std::string destination_description;
};

RedirectUriAssessment AnalyzeRedirectUri(View raw_redirect_uri) {
  RedirectUriAssessment res;
  if (raw_redirect_uri.empty()) return res;

  std::string candidate(
      raw_redirect_uri.substr(0, std::min(raw_redirect_uri.size(), kMaxRedirectUriBytes)));
  // Unwrap one extra percent-encoding layer if the whole URI was double-encoded.
  if (candidate.find("://") == View::npos &&
      (candidate.find("%3A") != View::npos ||
       candidate.find("%3a") != View::npos)) {
    candidate = PercentDecode(candidate, false, kMaxRedirectUriBytes);
  }

  const ParsedUrl parsed = ParseUrlLinear(candidate, kMaxRedirectUriBytes);
  if (!parsed.valid) {
    return res;
  }

  if (IsDangerousScheme(parsed.scheme)) {
    res.suspicious = true;
    res.dangerous_scheme = true;
    res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kDangerousSchemeRedirectUri);
    res.destination_description = "an unsafe " + parsed.scheme + " link";
    return res;
  }

  // Only inspect http/https redirect_uris for web-host risk; leave native app
  // custom schemes (e.g. vscode://, msauth://) alone.
  if (parsed.scheme != "http" && parsed.scheme != "https") {
    return res;
  }

  res.sanitized_host = SanitizeBoundedDisplay(parsed.host, kMaxHostBytes);
  if (parsed.has_userinfo) {
    res.suspicious = true;
    res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kCredentialInRedirectUri);
  }

  const bool loopback = IsLoopbackHost(parsed.host);
  if (parsed.scheme == "http" && !loopback) {
    res.suspicious = true;
    res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kNonHttpsRedirectUri);
  }

  const bool is_ip = IsIpAddressHost(parsed.host, parsed.is_ipv6_literal);
  if (is_ip && !loopback) {
    res.suspicious = true;
    res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kIpRedirectUri);
  }

  if (HasPunycodeOrNonAscii(parsed.host)) {
    res.suspicious = true;
    res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kPunycodeOrIdnRedirectUri);
  }

  if (!is_ip && !loopback) {
    if (IsKnownUrlShortener(parsed.host)) {
      res.suspicious = true;
      res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kUrlShortenerRedirectUri);
    }

    const std::string reg_domain = ExtractRegistrableDomainApprox(parsed.host);
    const std::string lookalike =
        FindLookalikeBrandInAddress(parsed.host, reg_domain);
    if (!lookalike.empty()) {
      res.suspicious = true;
      res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kLookalikeRedirectUri);
    }

    if (HasSuspiciousTldOrTunnel(parsed.host)) {
      res.suspicious = true;
      res.flags |= static_cast<uint32_t>(OAuthRiskFlag::kSuspiciousTldRedirectUri);
    }
  }

  if (res.suspicious) {
    const bool non_https =
        (res.flags & static_cast<uint32_t>(OAuthRiskFlag::kNonHttpsRedirectUri)) != 0;
    const bool raw_ip =
        (res.flags & static_cast<uint32_t>(OAuthRiskFlag::kIpRedirectUri)) != 0;
    if (non_https && raw_ip) {
      res.destination_description =
          "an unencrypted IP address (" + res.sanitized_host + ")";
    } else if (raw_ip) {
      res.destination_description =
          "a raw IP address (" + res.sanitized_host + ")";
    } else if (non_https) {
      res.destination_description =
          "an unencrypted site (" + res.sanitized_host + ")";
    } else if ((res.flags &
                static_cast<uint32_t>(OAuthRiskFlag::kLookalikeRedirectUri)) != 0) {
      res.destination_description =
          "a lookalike site (" + res.sanitized_host + ")";
    } else if ((res.flags &
                static_cast<uint32_t>(OAuthRiskFlag::kPunycodeOrIdnRedirectUri)) !=
               0) {
      res.destination_description =
          "an unusual internationalized site (" + res.sanitized_host + ")";
    } else {
      res.destination_description =
          "an unusual site (" + res.sanitized_host + ")";
    }
  }

  return res;
}

bool IsSuspiciousProvenanceHost(View host) {
  if (host.empty() || IsLocalOrSafeHost(host)) return false;
  if (IsIpAddressHost(host, host.find(':') != View::npos) &&
      !IsLoopbackHost(host)) {
    return true;
  }
  if (HasPunycodeOrNonAscii(host) || IsKnownUrlShortener(host) ||
      HasSuspiciousTldOrTunnel(host)) {
    return true;
  }
  const std::string reg = ExtractRegistrableDomainApprox(host);
  return !FindLookalikeBrandInAddress(host, reg).empty();
}

}  // namespace

BitbVerdict AnalyzeBitbSignal(const BitbSignal& signal) {
  BitbVerdict verdict;

  if (signal.is_safe_or_local || signal.is_top_domain ||
      signal.is_engaged_site) {
    return verdict;
  }

  const std::string page_host = NormalizeHost(signal.page_host);
  if (page_host.empty() || IsLocalOrSafeHost(page_host) ||
      IsTrustedIdpPageHost(page_host)) {
    return verdict;
  }

  // Strictly require a floating overlay, fake address bar, window chrome,
  // and a live sign-in form or iframe; ignore docs/blog tutorial mockups.
  if (!signal.has_floating_overlay || !signal.has_fake_address_bar ||
      !signal.has_window_controls) {
    return verdict;
  }
  if (!signal.has_titlebar && !signal.has_fake_https_lock) {
    return verdict;
  }
  if (!signal.has_signin_surface && !signal.has_signin_iframe) {
    return verdict;
  }
  if (signal.is_code_or_article_context) {
    return verdict;
  }

  const MatchedBitbIdp matched = MatchSpoofedIdpFromAddressBar(
      signal.spoofed_url_text, signal.has_fake_https_lock);
  if (!matched.matched) {
    return verdict;
  }

  // Never flag a site rendering chrome pointing to its own registrable domain
  // or same IdP family.
  if (HostMatchesDomain(page_host, matched.family_domain)) {
    return verdict;
  }
  const std::string page_reg =
      signal.page_registrable_domain.empty()
          ? ExtractRegistrableDomainApprox(page_host)
          : NormalizeHost(signal.page_registrable_domain);
  const std::string spoofed_reg = ExtractRegistrableDomainApprox(matched.host);
  if (!page_reg.empty() && page_reg == spoofed_reg) {
    return verdict;
  }

  const std::string display_site =
      page_reg.empty() ? SanitizeBoundedDisplay(page_host, kMaxHostBytes)
                       : SanitizeBoundedDisplay(page_reg, kMaxHostBytes);

  verdict.is_bitb = true;
  verdict.kind = BitbThreatKind::kFakeLoginPopup;
  verdict.spoofed_idp_host = matched.host;
  verdict.spoofed_idp_display = matched.display_name;
  verdict.display_page_site = display_site;
  verdict.reason = "fake_os_window_spoofing_" + matched.host;
  verdict.warning_message =
      "This site (" + display_site + ") is drawing a fake " +
      matched.display_name +
      " sign-in window inside the page instead of opening a real browser "
      "window. Do not enter your password here.";
  return verdict;
}

OAuthAnalysisVerdict AnalyzeOAuthAuthorizationUrl(
    std::string_view navigation_url,
    const OAuthNavigationContext& context) {
  OAuthAnalysisVerdict verdict;
  if (navigation_url.empty()) return verdict;

  const ParsedUrl parsed = ParseUrlLinear(navigation_url, kMaxOAuthUrlBytes);
  if (!parsed.valid || (parsed.scheme != "https" && parsed.scheme != "http")) {
    return verdict;
  }

  const MatchedOAuthEndpoint endpoint =
      MatchOAuthEndpoint(parsed.host, parsed.path);
  if (endpoint.kind == OAuthEndpointKind::kNone) {
    return verdict;
  }

  verdict.idp_host = parsed.host;
  verdict.idp_display = std::string(endpoint.idp_display);

  const QueryParams params = ParseOAuthQueryParams(parsed.query);

  // ---- Branch 1: Device-Code Phishing Lure Detection ----
  if (endpoint.kind == OAuthEndpointKind::kDeviceCode) {
    const bool has_otc = params.otc.size() >= 4;
    const bool has_user_code = params.user_code.size() >= 4;
    const bool has_prefilled_code = has_otc || has_user_code;
    if (has_prefilled_code) {
      verdict.flags |=
          static_cast<uint32_t>(OAuthRiskFlag::kDeviceCodePrefilledCode);
    }

    bool has_cross_site_source = false;
    bool has_cross_site_redirect_hop = false;
    bool has_suspicious_source = false;

    auto inspect_source_url = [&](View raw_src, bool is_redirect_hop) {
      if (raw_src.empty()) return;
      const ParsedUrl src = ParseUrlLinear(raw_src, kMaxRedirectUriBytes);
      if (!src.valid || src.host.empty()) return;
      if (IsSameIdpFamilyHost(src.host, endpoint.idp_family)) return;
      if (IsLocalOrSafeHost(src.host)) return;
      has_cross_site_source = true;
      if (is_redirect_hop) {
        has_cross_site_redirect_hop = true;
      }
      if (src.scheme == "http" || IsSuspiciousProvenanceHost(src.host)) {
        has_suspicious_source = true;
      }
    };

    inspect_source_url(context.referrer_url, /*is_redirect_hop=*/false);
    inspect_source_url(context.previous_url, /*is_redirect_hop=*/false);
    const size_t chain_limit =
        std::min(context.redirect_chain.size(), kMaxOAuthRedirectChainHops);
    for (size_t i = 0; i < chain_limit; ++i) {
      // Skip the final destination if it equals our current IdP host.
      const ParsedUrl hop =
          ParseUrlLinear(context.redirect_chain[i], kMaxRedirectUriBytes);
      if (hop.valid && hop.host == parsed.host) continue;
      inspect_source_url(context.redirect_chain[i], /*is_redirect_hop=*/true);
    }
    // Only fall back to referrer/previous provenance for server-redirect checks
    // when the caller did not supply a redirect_chain.
    if (context.redirect_chain.empty() && has_cross_site_source) {
      has_cross_site_redirect_hop = true;
    }

    if (has_cross_site_redirect_hop ||
        (has_cross_site_source &&
         (has_prefilled_code || has_suspicious_source))) {
      verdict.flags |=
          static_cast<uint32_t>(OAuthRiskFlag::kDeviceCodeCrossSiteLure);
    }

    // Confirmed device-code phishing lure when:
    //   a) Cross-site referrer/redirect arrives with a pre-filled code, OR
    //   b) Microsoft's ?otc= one-time-code lure parameter is pre-filled, OR
    //   c) An external redirector hop in redirect_chain performs a server
    //      redirect onto a device-code page (never a same-IdP 302 such as
    //      microsoft.com/devicelogin -> login.microsoftonline.com), OR
    //   d) A suspicious external host funnels the user onto a device-code page.
    const bool confirmed_lure =
        (has_cross_site_source && has_prefilled_code) ||
        (has_otc && endpoint.idp_family == "microsoft") ||
        (has_cross_site_redirect_hop && context.was_server_redirect) ||
        (has_cross_site_source && has_suspicious_source);

    if (confirmed_lure) {
      verdict.is_phishing = true;
      verdict.risk_level = OAuthRiskLevel::kHighRisk;
      verdict.kind = OAuthThreatKind::kDeviceCodePhishing;
      verdict.reason = has_prefilled_code ? "device_code_prefilled_lure"
                                          : "device_code_cross_site_redirect";
      if (has_prefilled_code) {
        verdict.warning_message =
            "This " + verdict.idp_display +
            " device sign-in page was opened with a pre-filled code. "
            "Confirming a code someone else sent you hands over full access "
            "to your " +
            verdict.idp_display + " account.";
      } else {
        verdict.warning_message =
            "You were redirected to this " + verdict.idp_display +
            " device sign-in page from another site. Only enter a device code "
            "for a device you are physically setting up yourself.";
      }
    } else if (has_prefilled_code) {
      verdict.risk_level = OAuthRiskLevel::kCaution;
      verdict.reason = "device_code_direct_prefilled";
    }
    return verdict;
  }

  // ---- Branch 2: OAuth/SSO Consent Phishing Detection ----
  const RedirectUriAssessment redirect_eval =
      AnalyzeRedirectUri(params.redirect_uri);
  verdict.redirect_uri_host = redirect_eval.sanitized_host;
  verdict.flags |= redirect_eval.flags;

  bool has_high_risk_scope = false;
  bool has_sensitive_scope = false;
  bool has_offline_access = (params.access_type == "offline");
  bool has_repo_scope = false;
  bool has_org_or_workflow_scope = false;

  size_t total_scopes = 0;
  for (const std::string& scope_blob : params.scope_values) {
    size_t pos = 0;
    while (pos < scope_blob.size() && total_scopes < kMaxOAuthScopes) {
      while (pos < scope_blob.size() &&
             (IsAsciiSpace(scope_blob[pos]) || scope_blob[pos] == ',')) {
        ++pos;
      }
      if (pos >= scope_blob.size()) break;
      size_t end = pos;
      while (end < scope_blob.size() && !IsAsciiSpace(scope_blob[end]) &&
             scope_blob[end] != ',') {
        ++end;
      }
      const std::string norm =
          NormalizeScopeToken(View(scope_blob).substr(pos, end - pos));
      pos = end;
      if (norm.empty()) continue;
      ++total_scopes;

      for (const ScopeRule& rule : kScopeRules) {
        if (norm != rule.normalized_key) continue;
        if (rule.severity == ScopeSeverity::kOfflineAccess) {
          has_offline_access = true;
        } else if (rule.severity == ScopeSeverity::kHighRisk) {
          has_high_risk_scope = true;
          PushUniqueString(verdict.dangerous_scopes, rule.canonical_label);
          PushUniqueString(verdict.requested_access_summary,
                           DescribeCapability(rule.bucket));
        } else if (rule.severity == ScopeSeverity::kSensitive) {
          has_sensitive_scope = true;
          PushUniqueString(verdict.dangerous_scopes, rule.canonical_label);
          PushUniqueString(verdict.requested_access_summary,
                           DescribeCapability(rule.bucket));
        }
        if (norm == "repo") has_repo_scope = true;
        if (norm == "admin:org" || norm == "write:org" ||
            norm == "delete_repo" || norm == "workflow") {
          has_org_or_workflow_scope = true;
        }
        break;
      }
    }
  }

  if (has_repo_scope && has_org_or_workflow_scope) {
    has_high_risk_scope = true;
  }

  const bool has_over_privileged_scopes =
      has_high_risk_scope || (has_sensitive_scope && has_offline_access) ||
      (has_repo_scope && redirect_eval.suspicious);

  if (has_over_privileged_scopes) {
    verdict.flags |= static_cast<uint32_t>(OAuthRiskFlag::kDangerousScopes);
  }
  if (has_offline_access && (has_high_risk_scope || has_sensitive_scope)) {
    verdict.flags |=
        static_cast<uint32_t>(OAuthRiskFlag::kOfflineAccessAmplifier);
    PushUniqueString(verdict.requested_access_summary,
                     "keep background access even when you are signed out");
  }

  // Always block dangerous-scheme redirect_uris (javascript:, data:, file:).
  if (redirect_eval.dangerous_scheme) {
    verdict.is_phishing = true;
    verdict.risk_level = OAuthRiskLevel::kHighRisk;
    verdict.kind = OAuthThreatKind::kOverPrivilegedConsent;
    verdict.reason = "oauth_dangerous_scheme_redirect_uri";
    verdict.warning_message =
        "This " + verdict.idp_display +
        " sign-in link tries to send your approval to " +
        redirect_eval.destination_description +
        ". Do not approve this request.";
    return verdict;
  }

  if (has_over_privileged_scopes && redirect_eval.suspicious) {
    verdict.is_phishing = true;
    verdict.risk_level = OAuthRiskLevel::kHighRisk;
    verdict.kind = OAuthThreatKind::kOverPrivilegedConsent;
    verdict.reason = "oauth_over_privileged_suspicious_redirect";

    const std::string access_desc =
        verdict.requested_access_summary.empty()
            ? std::string("broad access to your account")
            : JoinHumanList(verdict.requested_access_summary);
    verdict.warning_message =
        "This " + verdict.idp_display + " sign-in link asks to " + access_desc +
        ", and sends the approval to " + redirect_eval.destination_description +
        ". Do not approve unless you started this request yourself.";
    return verdict;
  }

  if (has_over_privileged_scopes) {
    // Legitimate SaaS apps with clean HTTPS redirect_uris stay non-phishing.
    verdict.risk_level = OAuthRiskLevel::kCaution;
    verdict.reason = "oauth_high_privilege_clean_redirect";
  }

  return verdict;
}

}  // namespace boring
