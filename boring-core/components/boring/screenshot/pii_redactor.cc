// Copyright 2026 boring. BSD style license.

#include "components/boring/screenshot/pii_redactor.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

namespace boring::screenshot {

namespace {

constexpr bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

constexpr bool IsAsciiUpper(char c) {
  return c >= 'A' && c <= 'Z';
}

constexpr bool IsAsciiLower(char c) {
  return c >= 'a' && c <= 'z';
}

constexpr bool IsAsciiAlpha(char c) {
  return IsAsciiUpper(c) || IsAsciiLower(c);
}

constexpr bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

constexpr char ToAsciiLower(char c) {
  return IsAsciiUpper(c) ? static_cast<char>(c - 'A' + 'a') : c;
}

constexpr bool IsHorizontalSpace(char c) {
  return c == ' ' || c == '\t';
}

constexpr bool IsEmailLocalChar(char c) {
  return IsAsciiAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' ||
         c == '-';
}

constexpr bool IsDomainChar(char c) {
  return IsAsciiAlnum(c) || c == '.' || c == '-';
}

constexpr bool IsTokenChar(char c) {
  return IsAsciiAlnum(c) || c == '.' || c == '_' || c == '-' || c == '~' ||
         c == '+' || c == '/' || c == '=';
}

constexpr bool IsKeyBodyChar(char c) {
  return IsAsciiAlnum(c) || c == '_' || c == '-';
}

constexpr bool IsUpperOrDigit(char c) {
  return IsAsciiUpper(c) || IsAsciiDigit(c);
}

constexpr bool IsBase64UrlChar(char c) {
  return IsAsciiAlnum(c) || c == '_' || c == '-';
}

bool StartsWithCaseInsensitive(std::string_view text,
                               size_t pos,
                               std::string_view prefix) {
  if (pos + prefix.size() > text.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    if (ToAsciiLower(text[pos + i]) != ToAsciiLower(prefix[i])) {
      return false;
    }
  }
  return true;
}

bool StartsWithExact(std::string_view text,
                     size_t pos,
                     std::string_view prefix) {
  return pos + prefix.size() <= text.size() &&
         text.substr(pos, prefix.size()) == prefix;
}

bool HasWordLeftBoundary(std::string_view text, size_t pos) {
  if (pos == 0) {
    return true;
  }
  const char prev = text[pos - 1];
  return !IsAsciiAlnum(prev) && prev != '_';
}

bool HasNumericLeftBoundary(std::string_view text, size_t pos) {
  if (pos == 0) {
    return true;
  }
  const char prev = text[pos - 1];
  return !IsAsciiAlnum(prev) && prev != '_' && prev != '.' && prev != '-' &&
         prev != '/';
}

bool HasNumericRightBoundary(std::string_view text, size_t end_pos) {
  if (end_pos >= text.size()) {
    return true;
  }
  const char next = text[end_pos];
  if (next == '.') {
    // Allow sentence-ending period (e.g. "SSN 123-45-6789.") while rejecting
    // decimals, version numbers, and IPv4 octets (e.g. "159.0.8154.112").
    return end_pos + 1 >= text.size() || !IsAsciiAlnum(text[end_pos + 1]);
  }
  return !IsAsciiAlnum(next) && next != '_' && next != '-' && next != '/';
}

int PiiPriority(PiiKind kind) {
  switch (kind) {
    case PiiKind::kApiKeyOrToken:
      return 5;
    case PiiKind::kEmail:
      return 4;
    case PiiKind::kPaymentCard:
      return 3;
    case PiiKind::kSsn:
      return 2;
    case PiiKind::kPhone:
      return 1;
  }
  return 0;
}

// Prefix table for well-known secret/API key formats.
struct SecretPrefixSpec {
  std::string_view prefix;
  size_t min_body_len;
  size_t exact_body_len;  // 0 means variable >= min_body_len
  bool upper_alnum_only;
};

constexpr std::array<SecretPrefixSpec, 19> kSecretPrefixes = {{
    {"github_pat_", 20, 0, false},
    {"sk_live_", 12, 0, false},
    {"sk_test_", 12, 0, false},
    {"pk_live_", 12, 0, false},
    {"rk_live_", 12, 0, false},
    {"sk-proj-", 16, 0, false},
    {"sk-ant-", 16, 0, false},
    {"glpat-", 16, 0, false},
    {"xoxb-", 12, 0, false},
    {"xoxp-", 12, 0, false},
    {"xoxa-", 12, 0, false},
    {"xoxr-", 12, 0, false},
    {"xoxs-", 12, 0, false},
    {"ghp_", 20, 0, false},
    {"gho_", 20, 0, false},
    {"ghu_", 20, 0, false},
    {"ghs_", 20, 0, false},
    {"ghr_", 20, 0, false},
    {"npm_", 24, 0, false},
}};

// Pass 1: Linear O(N) scan for Bearer tokens, known API keys, and JWTs.
void ScanApiKeysAndTokens(std::string_view text, std::vector<PiiSpan>& out) {
  const size_t n = text.size();
  size_t i = 0;
  while (i < n) {
    if (!HasWordLeftBoundary(text, i)) {
      ++i;
      continue;
    }

    // Case 1: "Bearer <token>" (case-insensitive header scheme).
    if ((text[i] == 'B' || text[i] == 'b') &&
        StartsWithCaseInsensitive(text, i, "bearer")) {
      size_t j = i + 6;
      size_t ws_count = 0;
      while (j < n && IsHorizontalSpace(text[j])) {
        ++j;
        ++ws_count;
      }
      if (ws_count >= 1 && j < n) {
        const size_t tok_start = j;
        while (j < n && IsTokenChar(text[j])) {
          ++j;
        }
        // Trim trailing punctuation commonly following tokens in prose.
        while (j > tok_start &&
               (text[j - 1] == '.' || text[j - 1] == ',' ||
                text[j - 1] == ';')) {
          --j;
        }
        if (j - tok_start >= 12) {
          out.push_back(PiiSpan{PiiKind::kApiKeyOrToken, i, j - i});
          i = j;
          continue;
        }
      }
    }

    // Case 2: AWS Access Key IDs (AKIA / ASIA + 16 uppercase alphanumerics).
    if ((StartsWithExact(text, i, "AKIA") ||
         StartsWithExact(text, i, "ASIA")) &&
        i + 20 <= n) {
      bool valid_aws = true;
      for (size_t k = i + 4; k < i + 20; ++k) {
        if (!IsUpperOrDigit(text[k])) {
          valid_aws = false;
          break;
        }
      }
      if (valid_aws && (i + 20 == n || !IsKeyBodyChar(text[i + 20]))) {
        out.push_back(PiiSpan{PiiKind::kApiKeyOrToken, i, 20});
        i += 20;
        continue;
      }
    }

    // Case 3: Google API keys (AIza + 35 base64url chars = 39 chars total).
    if (StartsWithExact(text, i, "AIza") && i + 39 <= n) {
      bool valid_g = true;
      for (size_t k = i + 4; k < i + 39; ++k) {
        if (!IsBase64UrlChar(text[k])) {
          valid_g = false;
          break;
        }
      }
      if (valid_g && (i + 39 == n || !IsKeyBodyChar(text[i + 39]))) {
        out.push_back(PiiSpan{PiiKind::kApiKeyOrToken, i, 39});
        i += 39;
        continue;
      }
    }

    // Case 4: Table of prefixed vendor API keys.
    bool matched_prefix = false;
    for (const SecretPrefixSpec& spec : kSecretPrefixes) {
      if (StartsWithExact(text, i, spec.prefix)) {
        size_t j = i + spec.prefix.size();
        const size_t body_start = j;
        while (j < n &&
               (spec.upper_alnum_only ? IsUpperOrDigit(text[j])
                                      : IsKeyBodyChar(text[j]))) {
          ++j;
        }
        const size_t body_len = j - body_start;
        const bool ok_len = spec.exact_body_len > 0
                                ? (body_len == spec.exact_body_len)
                                : (body_len >= spec.min_body_len);
        if (ok_len) {
          out.push_back(PiiSpan{PiiKind::kApiKeyOrToken, i, j - i});
          i = j;
          matched_prefix = true;
          break;
        }
      }
    }
    if (matched_prefix) {
      continue;
    }

    // Case 5: Legacy OpenAI "sk-<20+ alnum>" secret key.
    if (StartsWithExact(text, i, "sk-")) {
      size_t j = i + 3;
      while (j < n && IsKeyBodyChar(text[j])) {
        ++j;
      }
      if (j - (i + 3) >= 20) {
        out.push_back(PiiSpan{PiiKind::kApiKeyOrToken, i, j - i});
        i = j;
        continue;
      }
    }

    // Case 6: Compact JWS/JWT ("eyJ<hdr>.<payload>.<sig>").
    if (StartsWithExact(text, i, "eyJ")) {
      size_t j = i;
      size_t seg1_end = i;
      while (j < n && IsBase64UrlChar(text[j])) {
        ++j;
      }
      seg1_end = j;
      if (seg1_end - i >= 10 && j < n && text[j] == '.') {
        ++j;
        const size_t seg2_start = j;
        while (j < n && IsBase64UrlChar(text[j])) {
          ++j;
        }
        const size_t seg2_end = j;
        if (seg2_end - seg2_start >= 10 && j < n && text[j] == '.') {
          ++j;
          const size_t seg3_start = j;
          while (j < n && IsBase64UrlChar(text[j])) {
            ++j;
          }
          if (j - seg3_start >= 8 && j - i >= 36 &&
              (j == n || !IsKeyBodyChar(text[j]))) {
            out.push_back(PiiSpan{PiiKind::kApiKeyOrToken, i, j - i});
            i = j;
            continue;
          }
        }
      }
    }

    ++i;
  }
}

bool IsValidDomain(std::string_view domain) {
  if (domain.size() < 4 || domain.size() > 253) {
    return false;
  }
  size_t label_start = 0;
  size_t dot_count = 0;
  size_t last_label_start = 0;
  size_t last_label_len = 0;

  for (size_t i = 0; i <= domain.size(); ++i) {
    if (i == domain.size() || domain[i] == '.') {
      const size_t len = i - label_start;
      if (len == 0 || len > 63) {
        return false;
      }
      if (!IsAsciiAlnum(domain[label_start]) ||
          !IsAsciiAlnum(domain[i - 1])) {
        return false;
      }
      if (i < domain.size()) {
        ++dot_count;
      } else {
        last_label_start = label_start;
        last_label_len = len;
      }
      label_start = i + 1;
    }
  }

  if (dot_count < 1 || last_label_len < 2 || last_label_len > 24) {
    return false;
  }
  for (size_t i = last_label_start; i < last_label_start + last_label_len;
       ++i) {
    if (!IsAsciiAlpha(domain[i])) {
      return false;
    }
  }
  return true;
}

// Pass 2: Linear O(N) email detector anchored on '@'.
void ScanEmails(std::string_view text, std::vector<PiiSpan>& out) {
  const size_t n = text.size();
  size_t last_email_end = 0;
  for (size_t at = 1; at + 4 < n; ++at) {
    if (text[at] != '@') {
      continue;
    }

    // Walk left up to 64 chars (never crossing previous email end).
    size_t left = at;
    const size_t left_limit =
        std::max(last_email_end, at > 64 ? at - 64 : static_cast<size_t>(0));
    while (left > left_limit && IsEmailLocalChar(text[left - 1])) {
      --left;
    }
    // Trim leading/trailing dots in local part.
    while (left < at && text[left] == '.') {
      ++left;
    }
    if (left == at || text[at - 1] == '.') {
      continue;
    }
    // Reject if preceded by '@' or an unallowed local char inside a longer run.
    if (left > 0 && text[left - 1] == '@') {
      continue;
    }
    // Reject consecutive dots in local part.
    bool bad_local = false;
    for (size_t k = left; k + 1 < at; ++k) {
      if (text[k] == '.' && text[k + 1] == '.') {
        bad_local = true;
        break;
      }
    }
    if (bad_local) {
      continue;
    }

    // Walk right over domain chars (max 253).
    size_t right = at + 1;
    const size_t right_limit = std::min(n, at + 1 + 253);
    while (right < right_limit && IsDomainChar(text[right])) {
      ++right;
    }
    // Trim trailing sentence dots/hyphens.
    while (right > at + 1 &&
           (text[right - 1] == '.' || text[right - 1] == '-')) {
      --right;
    }
    if (right <= at + 1) {
      continue;
    }
    // Reject if immediately followed by '@' (e.g. a@b@c.com).
    if (right < n && text[right] == '@') {
      continue;
    }

    const std::string_view domain = text.substr(at + 1, right - (at + 1));
    if (!IsValidDomain(domain)) {
      continue;
    }

    out.push_back(PiiSpan{PiiKind::kEmail, left, right - left});
    last_email_end = right;
    at = right - 1;
  }
}

// Pass 3: Linear O(N) US SSN detector (NNN-NN-NNNN with SSA validity bounds).
void ScanSsns(std::string_view text, std::vector<PiiSpan>& out) {
  const size_t n = text.size();
  if (n < 11) {
    return;
  }
  for (size_t i = 0; i + 11 <= n; ++i) {
    if (!IsAsciiDigit(text[i]) || !HasNumericLeftBoundary(text, i)) {
      continue;
    }
    if (IsAsciiDigit(text[i + 1]) && IsAsciiDigit(text[i + 2]) &&
        text[i + 3] == '-' && IsAsciiDigit(text[i + 4]) &&
        IsAsciiDigit(text[i + 5]) && text[i + 6] == '-' &&
        IsAsciiDigit(text[i + 7]) && IsAsciiDigit(text[i + 8]) &&
        IsAsciiDigit(text[i + 9]) && IsAsciiDigit(text[i + 10]) &&
        HasNumericRightBoundary(text, i + 11)) {
      const int area = (text[i] - '0') * 100 + (text[i + 1] - '0') * 10 +
                       (text[i + 2] - '0');
      const int group = (text[i + 4] - '0') * 10 + (text[i + 5] - '0');
      const int serial = (text[i + 7] - '0') * 1000 +
                         (text[i + 8] - '0') * 100 + (text[i + 9] - '0') * 10 +
                         (text[i + 10] - '0');
      if (area != 0 && area != 666 && area < 900 && group != 0 && serial != 0) {
        out.push_back(PiiSpan{PiiKind::kSsn, i, 11});
        i += 10;
      }
    }
  }
}

// Checks whether a 13-19 digit string matches a plausible payment-card IIN/BIN
// prefix (Visa 4, Mastercard 2/5, Amex/Diners/JCB 3, Discover/UnionPay/Maestro
// 6) while excluding 13-digit Unix millisecond timestamps (starting with 1) and
// leading-zero sequences.
bool HasPlausibleCardPrefix(const char* digits, size_t digit_count) {
  if (digit_count < 13 || digit_count > 19) {
    return false;
  }
  const char first = digits[0];
  if (digit_count == 13) {
    // Only legacy Visa cards are 13 digits; excludes 13-digit Unix ms epoch.
    return first == '4';
  }
  return first >= '2' && first <= '6';
}

// Pass 4: Linear O(N) Luhn-validated payment card detector (13-19 digits).
// Supports contiguous 13-19 digit PANs and standard grouped cards starting with
// a 4-digit BIN group (e.g. 4-4-4-4, 4-6-5 Amex, 4-6-4 Diners, 4-4-4-4-3) while
// preventing adjacent numbers like "Qty 1 4111 1111 1111 1111 2028" from
// swallowing or masking a real card number.
void ScanPaymentCards(std::string_view text, std::vector<PiiSpan>& out) {
  const size_t n = text.size();
  size_t i = 0;
  while (i < n) {
    if (!IsAsciiDigit(text[i]) || !HasNumericLeftBoundary(text, i)) {
      ++i;
      continue;
    }

    // Measure first contiguous digit run.
    size_t g0_end = i;
    while (g0_end < n && IsAsciiDigit(text[g0_end])) {
      ++g0_end;
    }
    const size_t g0_len = g0_end - i;

    // Case A: Contiguous unformatted 13-19 digit PAN.
    if (g0_len >= 13 && g0_len <= 19) {
      if (HasNumericRightBoundary(text, g0_end) &&
          HasPlausibleCardPrefix(text.data() + i, g0_len)) {
        const std::string_view candidate = text.substr(i, g0_len);
        if (PassesLuhnCheck(candidate)) {
          out.push_back(PiiSpan{PiiKind::kPaymentCard, i, g0_len});
          i = g0_end;
          continue;
        }
      }
      i = g0_end;
      continue;
    }

    // Case B: Formatted card always begins with a 4-digit BIN group.
    if (g0_len != 4 || g0_end >= n ||
        (text[g0_end] != ' ' && text[g0_end] != '-')) {
      i = g0_end;
      continue;
    }

    const char sep_char = text[g0_end];
    struct DigitGroup {
      size_t end_pos;
      size_t total_digits;
    };
    std::array<DigitGroup, 5> groups{};
    size_t group_count = 0;
    char digits[20];
    size_t digit_count = 0;

    for (size_t k = i; k < g0_end; ++k) {
      digits[digit_count++] = text[k];
    }
    groups[group_count++] = DigitGroup{g0_end, digit_count};

    size_t j = g0_end;
    bool hyphen_overflow = false;
    while (j < n && text[j] == sep_char && group_count < groups.size()) {
      const size_t next_start = j + 1;
      if (next_start >= n || !IsAsciiDigit(text[next_start])) {
        break;
      }
      size_t next_end = next_start;
      while (next_end < n && IsAsciiDigit(text[next_end])) {
        ++next_end;
      }
      const size_t glen = next_end - next_start;
      if (digit_count + glen > 19) {
        if (sep_char == '-') {
          hyphen_overflow = true;
          j = next_end;
          while (j < n && (IsAsciiDigit(text[j]) || text[j] == '-')) {
            ++j;
          }
        }
        break;
      }
      for (size_t k = next_start; k < next_end; ++k) {
        digits[digit_count++] = text[k];
      }
      groups[group_count++] = DigitGroup{next_end, digit_count};
      j = next_end;
    }

    // If hyphen-joined token continues with more hyphen-digits beyond 5 groups,
    // treat as a non-card hyphenated identifier.
    if (!hyphen_overflow && sep_char == '-' && j < n && text[j] == '-' &&
        j + 1 < n && IsAsciiDigit(text[j + 1])) {
      hyphen_overflow = true;
      while (j < n && (IsAsciiDigit(text[j]) || text[j] == '-')) {
        ++j;
      }
    }

    if (hyphen_overflow) {
      i = std::max(g0_end, j);
      continue;
    }

    // Try longest valid group prefix (19 down to 13 digits). For hyphenated
    // tokens only the full hyphen-delimited token is accepted; for space-
    // separated tokens a valid 13-19 digit card prefix before trailing numbers
    // (such as an expiry year) is accepted.
    bool matched = false;
    const size_t min_group_idx = (sep_char == '-') ? (group_count - 1) : 1;
    for (size_t g = group_count; g-- > min_group_idx;) {
      const size_t cand_digits = groups[g].total_digits;
      const size_t cand_end = groups[g].end_pos;
      if (cand_digits < 13 || cand_digits > 19) {
        continue;
      }
      if (!HasNumericRightBoundary(text, cand_end) ||
          !HasPlausibleCardPrefix(digits, cand_digits)) {
        continue;
      }
      const std::string_view candidate = text.substr(i, cand_end - i);
      if (PassesLuhnCheck(candidate)) {
        out.push_back(PiiSpan{PiiKind::kPaymentCard, i, cand_end - i});
        i = cand_end;
        matched = true;
        break;
      }
    }

    if (!matched) {
      i = g0_end;
    }
  }
}

// Pass 5: Linear O(N) formatted phone number detector.
// Recognizes:
//   - International numbers starting with '+' (7-15 digits, e.g. +1-555-234-5678,
//     +44 20 7946 0958, +15551234567)
//   - Parenthesized area-code formats: (555) 234-5678, (555)234-5678
//   - Grouped North American 10/11-digit formats: 555-234-5678, 555.234.5678,
//     1-800-555-0199, 555 234 5678
// Rejects unformatted bare numbers, IPv4 addresses, version strings, and dates.
void ScanPhones(std::string_view text, std::vector<PiiSpan>& out) {
  const size_t n = text.size();
  size_t i = 0;
  while (i < n) {
    const char c = text[i];
    if (c != '+' && c != '(' && !IsAsciiDigit(c)) {
      ++i;
      continue;
    }

    // Left boundary: must not be embedded in an identifier, path, or decimal.
    if (i > 0) {
      const char prev = text[i - 1];
      if (IsAsciiAlnum(prev) || prev == '_' || prev == '.' || prev == '/') {
        ++i;
        continue;
      }
      if (c != '+' && prev == '-') {
        ++i;
        continue;
      }
    }

    const bool has_plus = (c == '+');
    size_t j = i;
    size_t digit_count = 0;
    size_t dot_count = 0;
    size_t group_count = 0;
    size_t current_group_len = 0;
    std::array<size_t, 6> group_lens{};
    bool has_parens = false;
    bool open_paren = false;
    bool paren_closed = false;
    bool has_separator = false;
    bool prev_sep = false;
    bool invalid_syntax = false;
    size_t last_valid_end = i;

    if (has_plus) {
      ++j;
      if (j >= n || !IsAsciiDigit(text[j])) {
        ++i;
        continue;
      }
    }

    while (j < n && (j - i) < 28) {
      const char ch = text[j];
      if (IsAsciiDigit(ch)) {
        if (digit_count >= 16) {
          invalid_syntax = true;
          break;
        }
        ++digit_count;
        ++current_group_len;
        prev_sep = false;
        last_valid_end = j + 1;
        ++j;
      } else if (ch == '(') {
        if (open_paren || paren_closed || current_group_len > 0) {
          break;
        }
        // Only allow '(' at start or right after +<country_code><sep>.
        if (digit_count > 3) {
          break;
        }
        has_parens = true;
        open_paren = true;
        prev_sep = true;
        ++j;
      } else if (ch == ')') {
        if (!open_paren || current_group_len < 2 || current_group_len > 4) {
          break;
        }
        if (group_count < group_lens.size()) {
          group_lens[group_count++] = current_group_len;
        }
        current_group_len = 0;
        open_paren = false;
        paren_closed = true;
        has_separator = true;
        prev_sep = false;
        last_valid_end = j + 1;
        ++j;
      } else if (ch == '-' || ch == '.' || ch == ' ') {
        if (open_paren || prev_sep) {
          break;
        }
        if (ch == '.' && (j + 1 >= n || !IsAsciiDigit(text[j + 1]))) {
          // Sentence period after phone number (e.g. "555.234.5678.").
          break;
        }
        if (current_group_len > 0) {
          if (group_count < group_lens.size()) {
            group_lens[group_count++] = current_group_len;
          }
          current_group_len = 0;
        }
        if (ch == '.') {
          ++dot_count;
        }
        has_separator = true;
        prev_sep = true;
        ++j;
      } else {
        break;
      }
    }

    if (current_group_len > 0 && group_count < group_lens.size()) {
      group_lens[group_count++] = current_group_len;
    }

    // Strip any trailing separator and reject unclosed parentheses.
    if (open_paren || invalid_syntax || last_valid_end <= i) {
      ++i;
      continue;
    }
    // Must end on a digit (never on ')' or separator).
    while (last_valid_end > i && !IsAsciiDigit(text[last_valid_end - 1])) {
      --last_valid_end;
    }
    if (last_valid_end <= i || !HasNumericRightBoundary(text, last_valid_end)) {
      ++i;
      continue;
    }

    bool valid_phone = false;
    if (has_plus) {
      // International E.164 / formatted: 7..15 digits, never 4 dot-separated
      // version/IP octets.
      if (digit_count >= 7 && digit_count <= 15 && dot_count < 3) {
        valid_phone = true;
      }
    } else if (has_parens) {
      // (NNN) NNN-NNNN or 1 (NNN) NNN-NNNN -> 10 or 11 digits with explicit
      // area code parens.
      if (digit_count == 10 || (digit_count == 11 && text[i] == '1')) {
        valid_phone = true;
      }
    } else if (has_separator && dot_count < 3) {
      // Strict North American group geometry without '+' or '()':
      //   - 3-3-4 (10 digits, e.g. 555-234-5678 / 555.234.5678 / 555 234 5678)
      //   - 1-3-3-4 (11 digits starting with '1', e.g. 1-800-555-0199)
      if (digit_count == 10 && group_count == 3 && group_lens[0] == 3 &&
          group_lens[1] == 3 && group_lens[2] == 4) {
        valid_phone = true;
      } else if (digit_count == 11 && text[i] == '1' && group_count == 4 &&
                 group_lens[0] == 1 && group_lens[1] == 3 &&
                 group_lens[2] == 3 && group_lens[3] == 4) {
        valid_phone = true;
      }
    }

    if (valid_phone) {
      out.push_back(PiiSpan{PiiKind::kPhone, i, last_valid_end - i});
      i = last_valid_end;
    } else {
      ++i;
    }
  }
}

bool OverlapsAnySorted(const std::vector<PiiSpan>& accepted,
                       const PiiSpan& cand) {
  auto it = std::lower_bound(
      accepted.begin(), accepted.end(), cand.start,
      [](const PiiSpan& s, size_t start) { return s.start < start; });
  if (it != accepted.end() && cand.end() > it->start) {
    return true;
  }
  if (it != accepted.begin()) {
    const auto prev = std::prev(it);
    if (prev->end() > cand.start) {
      return true;
    }
  }
  return false;
}

void InsertSorted(std::vector<PiiSpan>& accepted, const PiiSpan& cand) {
  auto it = std::lower_bound(
      accepted.begin(), accepted.end(), cand.start,
      [](const PiiSpan& s, size_t start) { return s.start < start; });
  accepted.insert(it, cand);
}

}  // namespace

bool PassesLuhnCheck(std::string_view candidate) {
  char digits[20];
  size_t count = 0;
  bool any_nonzero = false;
  bool prev_sep = true;  // Disallow leading separator.

  for (char c : candidate) {
    if (IsAsciiDigit(c)) {
      if (count >= 19) {
        return false;
      }
      if (c != '0') {
        any_nonzero = true;
      }
      digits[count++] = c;
      prev_sep = false;
    } else if (c == ' ' || c == '-') {
      if (prev_sep) {
        return false;
      }
      prev_sep = true;
    } else {
      return false;
    }
  }

  if (prev_sep || count < 13 || count > 19 || !any_nonzero) {
    return false;
  }

  int sum = 0;
  bool double_next = false;
  for (size_t idx = count; idx > 0; --idx) {
    int d = digits[idx - 1] - '0';
    if (double_next) {
      d *= 2;
      if (d > 9) {
        d -= 9;
      }
    }
    sum += d;
    double_next = !double_next;
  }
  return (sum % 10) == 0;
}

std::vector<PiiSpan> DetectPiiSpans(std::string_view text) {
  if (text.empty()) {
    return {};
  }
  if (text.size() > kMaxPiiScanBytes) {
    text = text.substr(0, kMaxPiiScanBytes);
  }

  std::vector<PiiSpan> candidates;
  ScanApiKeysAndTokens(text, candidates);
  ScanEmails(text, candidates);
  ScanPaymentCards(text, candidates);
  ScanSsns(text, candidates);
  ScanPhones(text, candidates);

  if (candidates.empty()) {
    return {};
  }

  // Resolve overlaps deterministically: higher-specificity PII kind wins,
  // then longer span, then earlier offset.
  std::sort(candidates.begin(), candidates.end(),
            [](const PiiSpan& a, const PiiSpan& b) {
              const int pa = PiiPriority(a.kind);
              const int pb = PiiPriority(b.kind);
              if (pa != pb) {
                return pa > pb;
              }
              if (a.length != b.length) {
                return a.length > b.length;
              }
              return a.start < b.start;
            });

  std::vector<PiiSpan> accepted;
  accepted.reserve(std::min(candidates.size(), kMaxPiiSpans));
  for (const PiiSpan& cand : candidates) {
    if (accepted.size() >= kMaxPiiSpans) {
      break;
    }
    if (cand.length == 0 || cand.end() > text.size()) {
      continue;
    }
    if (!OverlapsAnySorted(accepted, cand)) {
      InsertSorted(accepted, cand);
    }
  }
  return accepted;
}

RedactionApplyStats ApplyRedactionsToRgbaBuffer(
    uint8_t* rgba,
    int width,
    int height,
    int stride,
    std::span<const RedactionRect> rects) {
  RedactionApplyStats stats;
  stats.rects_requested = rects.size();

  if (rgba == nullptr || width <= 0 || height <= 0 || stride <= 0 ||
      width > kMaxRedactionBufferDim || height > kMaxRedactionBufferDim) {
    return stats;
  }

  const uint64_t min_row_bytes = static_cast<uint64_t>(width) * 4ull;
  const uint64_t stride_u64 = static_cast<uint64_t>(stride);
  const uint64_t height_u64 = static_cast<uint64_t>(height);
  if (stride_u64 < min_row_bytes) {
    return stats;
  }
  if (height_u64 >
      static_cast<uint64_t>(std::numeric_limits<size_t>::max()) / stride_u64) {
    return stats;
  }

  const size_t stride_sz = static_cast<size_t>(stride_u64);
  const size_t process_count = std::min(rects.size(), kMaxRedactionRects);
  stats.ok = true;
  stats.rects_processed = process_count;
  stats.rects_truncated = rects.size() - process_count;

  for (size_t i = 0; i < process_count; ++i) {
    const RedactionRect& rect = rects[i];
    if (rect.width <= 0 || rect.height <= 0) {
      continue;
    }

    // Clamp with 64-bit signed arithmetic so INT32_MIN/INT32_MAX never overflow.
    const int64_t raw_x0 = static_cast<int64_t>(rect.x);
    const int64_t raw_y0 = static_cast<int64_t>(rect.y);
    const int64_t raw_x1 = raw_x0 + static_cast<int64_t>(rect.width);
    const int64_t raw_y1 = raw_y0 + static_cast<int64_t>(rect.height);

    const int64_t cx0 = std::clamp<int64_t>(raw_x0, 0, width);
    const int64_t cy0 = std::clamp<int64_t>(raw_y0, 0, height);
    const int64_t cx1 = std::clamp<int64_t>(raw_x1, 0, width);
    const int64_t cy1 = std::clamp<int64_t>(raw_y1, 0, height);

    if (cx1 <= cx0 || cy1 <= cy0) {
      continue;
    }

    stats.rects_applied += 1;

    switch (rect.mode) {
      case RedactionMode::kPixelate: {
        const int block = std::clamp(
            rect.block_size > 0 ? rect.block_size : kDefaultPixelateBlockSize,
            kMinPixelateBlockSize, kMaxPixelateBlockSize);
        for (int64_t by = cy0; by < cy1; by += block) {
          const int64_t by1 = std::min<int64_t>(by + block, cy1);
          for (int64_t bx = cx0; bx < cx1; bx += block) {
            const int64_t bx1 = std::min<int64_t>(bx + block, cx1);
            uint64_t sum_r = 0;
            uint64_t sum_g = 0;
            uint64_t sum_b = 0;
            uint64_t sum_a = 0;
            const uint64_t count = static_cast<uint64_t>(by1 - by) *
                                   static_cast<uint64_t>(bx1 - bx);

            for (int64_t y = by; y < by1; ++y) {
              uint8_t* row = rgba + static_cast<size_t>(y) * stride_sz;
              for (int64_t x = bx; x < bx1; ++x) {
                const size_t px = static_cast<size_t>(x) * 4u;
                sum_r += row[px + 0];
                sum_g += row[px + 1];
                sum_b += row[px + 2];
                sum_a += row[px + 3];
              }
            }

            const uint64_t half = count / 2u;
            const uint8_t avg_r = static_cast<uint8_t>((sum_r + half) / count);
            const uint8_t avg_g = static_cast<uint8_t>((sum_g + half) / count);
            const uint8_t avg_b = static_cast<uint8_t>((sum_b + half) / count);
            const uint8_t avg_a = static_cast<uint8_t>((sum_a + half) / count);

            for (int64_t y = by; y < by1; ++y) {
              uint8_t* row = rgba + static_cast<size_t>(y) * stride_sz;
              for (int64_t x = bx; x < bx1; ++x) {
                const size_t px = static_cast<size_t>(x) * 4u;
                row[px + 0] = avg_r;
                row[px + 1] = avg_g;
                row[px + 2] = avg_b;
                row[px + 3] = avg_a;
              }
            }
            stats.pixels_modified += count;
          }
        }
        break;
      }

      case RedactionMode::kBlackout: {
        const uint8_t r = rect.color.r;
        const uint8_t g = rect.color.g;
        const uint8_t b = rect.color.b;
        constexpr uint8_t kOpaqueAlpha = 255;
        for (int64_t y = cy0; y < cy1; ++y) {
          uint8_t* row = rgba + static_cast<size_t>(y) * stride_sz;
          for (int64_t x = cx0; x < cx1; ++x) {
            const size_t px = static_cast<size_t>(x) * 4u;
            row[px + 0] = r;
            row[px + 1] = g;
            row[px + 2] = b;
            row[px + 3] = kOpaqueAlpha;
          }
        }
        stats.pixels_modified += static_cast<uint64_t>(cy1 - cy0) *
                                 static_cast<uint64_t>(cx1 - cx0);
        break;
      }

      case RedactionMode::kHighlightBox: {
        const int border = std::clamp(
            rect.border_px > 0 ? rect.border_px : kDefaultHighlightBorderPx,
            kMinHighlightBorderPx, kMaxHighlightBorderPx);
        const uint8_t r = rect.color.r;
        const uint8_t g = rect.color.g;
        const uint8_t b = rect.color.b;
        constexpr uint8_t kOpaqueAlpha = 255;

        const int64_t inner_y0 = cy0 + border;
        const int64_t inner_y1 = cy1 - border;
        const int64_t inner_x0 = cx0 + border;
        const int64_t inner_x1 = cx1 - border;

        for (int64_t y = cy0; y < cy1; ++y) {
          uint8_t* row = rgba + static_cast<size_t>(y) * stride_sz;
          const bool top_or_bottom = (y < inner_y0 || y >= inner_y1);
          if (top_or_bottom) {
            for (int64_t x = cx0; x < cx1; ++x) {
              const size_t px = static_cast<size_t>(x) * 4u;
              row[px + 0] = r;
              row[px + 1] = g;
              row[px + 2] = b;
              row[px + 3] = kOpaqueAlpha;
            }
            stats.pixels_modified += static_cast<uint64_t>(cx1 - cx0);
          } else {
            const int64_t left_end = std::min<int64_t>(inner_x0, cx1);
            for (int64_t x = cx0; x < left_end; ++x) {
              const size_t px = static_cast<size_t>(x) * 4u;
              row[px + 0] = r;
              row[px + 1] = g;
              row[px + 2] = b;
              row[px + 3] = kOpaqueAlpha;
            }
            stats.pixels_modified += static_cast<uint64_t>(left_end - cx0);

            const int64_t right_start = std::max<int64_t>(inner_x1, left_end);
            for (int64_t x = right_start; x < cx1; ++x) {
              const size_t px = static_cast<size_t>(x) * 4u;
              row[px + 0] = r;
              row[px + 1] = g;
              row[px + 2] = b;
              row[px + 3] = kOpaqueAlpha;
            }
            stats.pixels_modified += static_cast<uint64_t>(cx1 - right_start);
          }
        }
        break;
      }
    }
  }

  return stats;
}

std::string_view PiiKindToString(PiiKind kind) {
  switch (kind) {
    case PiiKind::kEmail:
      return "email";
    case PiiKind::kPhone:
      return "phone";
    case PiiKind::kPaymentCard:
      return "payment_card";
    case PiiKind::kSsn:
      return "ssn";
    case PiiKind::kApiKeyOrToken:
      return "api_key_or_token";
  }
  return "unknown";
}

std::string_view RedactionModeToString(RedactionMode mode) {
  switch (mode) {
    case RedactionMode::kPixelate:
      return "pixelate";
    case RedactionMode::kBlackout:
      return "blackout";
    case RedactionMode::kHighlightBox:
      return "highlight";
  }
  return "pixelate";
}

}  // namespace boring::screenshot
