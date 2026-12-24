// Copyright 2026 boring. BSD style license.

#include "components/boring/command_palette/command_palette_model.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::command_palette {

namespace {

constexpr int kNegInf = std::numeric_limits<int>::min() / 4;

// Single-field DP scoring constants.
constexpr int kBaseCharScore = 10;
constexpr int kStartOfStringBonus = 28;
constexpr int kWordBoundaryBonus = 26;
constexpr int kConsecutiveBonus = 18;
constexpr int kMaxShortGap = 12;

// Mutually exclusive structural match tier boosts.
constexpr int kExactTierBoost = 400;
constexpr int kPrefixTierBoost = 260;
constexpr int kAcronymTierBoost = 180;
constexpr int kWordBoundaryTierBoost = 150;
constexpr int kSubstringTierBoost = 80;

// Recency boost bounds and time buckets (milliseconds).
constexpr int kMaxRecencyBoost = 60;
constexpr int64_t kFiveMinutesMs = 5LL * 60 * 1000;
constexpr int64_t kOneHourMs = 60LL * 60 * 1000;
constexpr int64_t kOneDayMs = 24LL * 60 * 60 * 1000;
constexpr int64_t kSevenDaysMs = 7LL * 24 * 60 * 60 * 1000;

constexpr size_t kMaxQueryTokens = 6;
constexpr uint64_t kKiB = 1024ULL;
constexpr uint64_t kMiB = 1024ULL * 1024ULL;
constexpr uint64_t kGiB = 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t kHeavyTabBadgeBytes = 400ULL * kMiB;

constexpr std::array<BuiltinActionSpec, 22> kBuiltinActions = {{
    {
        BuiltinActionId::kCaptureScreenshotRegion,
        "action:capture_screenshot_region",
        "Capture screenshot (region)",
        "Quick action",
        "screenshot capture snip area selection region screen",
        "Ctrl+Shift+S",
    },
    {
        BuiltinActionId::kCaptureScreenshotFullPage,
        "action:capture_screenshot_full_page",
        "Capture screenshot (full page)",
        "Quick action",
        "screenshot capture full page scroll entire document",
        "",
    },
    {
        BuiltinActionId::kTranslatePage,
        "action:translate_page",
        "Translate this page",
        "Quick action",
        "translate language private on-device offline page",
        "",
    },
    {
        BuiltinActionId::kToggleReaderMode,
        "action:toggle_reader_mode",
        "Toggle Reader Mode",
        "Quick action",
        "reader mode article clean reading view distill",
        "F9",
    },
    {
        BuiltinActionId::kForgetSession,
        "action:forget_session",
        "Forget this session",
        "Quick action",
        "forget clear session history cookies cache wipe private",
        "Ctrl+Shift+Delete",
    },
    {
        BuiltinActionId::kMuteAllMediaTabs,
        "action:mute_all_media_tabs",
        "Mute all media tabs",
        "Quick action",
        "mute audio sound silence media tabs hub",
        "Ctrl+Shift+M",
    },
    {
        BuiltinActionId::kSyncEncryptedFolderNow,
        "action:sync_encrypted_folder_now",
        "Sync encrypted folder now",
        "Quick action",
        "sync encrypted folder backup vault e2ee now",
        "",
    },
    {
        BuiltinActionId::kOpenProtectionSettings,
        "action:open_protection_settings",
        "Open Protection settings",
        "Quick action",
        "protection shield privacy adblock tracker scam settings",
        "",
    },
    {
        BuiltinActionId::kToggleSideTabs,
        "action:toggle_side_tabs",
        "Toggle side tabs",
        "Quick action",
        "side tabs vertical rail sidebar tab strip",
        "",
    },
    {
        BuiltinActionId::kToggleSplitView,
        "action:toggle_split_view",
        "Toggle split view",
        "Quick action",
        "split view side by side dual pane compare tabs",
        "",
    },
    {
        BuiltinActionId::kCloseDuplicateTabs,
        "action:close_duplicate_tabs",
        "Close duplicate tabs",
        "Quick action",
        "close duplicate tabs dedup cleanup tidy merge identical urls",
        "",
    },
    {
        BuiltinActionId::kSleepBackgroundTabs,
        "action:sleep_background_tabs",
        "Sleep background tabs",
        "Quick action",
        "sleep discard suspend unload background tabs memory saver free ram",
        "",
    },
    {
        BuiltinActionId::kSleepHeavyTabs,
        "action:sleep_heavy_tabs",
        "Sleep heavy tabs (>400 MB)",
        "Quick action",
        "sleep heavy high memory ram usage tabs 400 mb unload free",
        "",
    },
    {
        BuiltinActionId::kMuteOtherTabs,
        "action:mute_other_tabs",
        "Mute other tabs",
        "Quick action",
        "mute silence other background tabs audio sound media quiet",
        "",
    },
    {
        BuiltinActionId::kReopenClosedTab,
        "action:reopen_closed_tab",
        "Reopen closed tab",
        "Quick action",
        "reopen restore undo closed tab history last",
        "Ctrl+Shift+T",
    },
    {
        BuiltinActionId::kOpenCrashDiagnostics,
        "action:open_crash_diagnostics",
        "Open crash diagnostics",
        "Quick action",
        "crash diagnostics reports dumps local boring-crashes debug",
        "",
    },
    {
        BuiltinActionId::kOpenGraphicsDiagnostics,
        "action:open_graphics_diagnostics",
        "Open graphics diagnostics",
        "Quick action",
        "graphics gpu webgl hardware acceleration swiftshader diagnostics",
        "",
    },
    {
        BuiltinActionId::kAutoGroupTabsBySite,
        "action:auto_group_tabs_by_site",
        "Auto-group tabs by site",
        "Quick action",
        "auto group tabs domain site organize cluster tidy",
        "Alt+Shift+G",
    },
    {
        BuiltinActionId::kSplitSwapPanes,
        "action:split_swap_panes",
        "Swap split panes",
        "Quick action",
        "split view swap reverse flip left right panes tabs",
        "Alt+Shift+X",
    },
    {
        BuiltinActionId::kSplitToggleLayout,
        "action:split_toggle_layout",
        "Toggle split layout (side-by-side / stacked)",
        "Quick action",
        "split view layout orientation side by side stacked horizontal vertical",
        "Alt+Shift+L",
    },
    {
        BuiltinActionId::kSplitCycleRatio,
        "action:split_cycle_ratio",
        "Cycle split pane ratio",
        "Quick action",
        "split view resize ratio width balance 50 65 35 panes",
        "Alt+Shift+E",
    },
    {
        BuiltinActionId::kSplitUnsplit,
        "action:split_unsplit",
        "Unsplit active tabs",
        "Quick action",
        "split view unsplit close separate exit dual pane tabs",
        "Alt+Shift+U",
    },
}};

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

bool IsAsciiUpper(char c) {
  return c >= 'A' && c <= 'Z';
}

bool IsAsciiLower(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlpha(char c) {
  return IsAsciiUpper(c) || IsAsciiLower(c);
}

bool IsWordSeparator(char c) {
  switch (c) {
    case ' ':
    case '\t':
    case '-':
    case '_':
    case '/':
    case '\\':
    case '.':
    case ':':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case ',':
    case ';':
    case '|':
    case '@':
    case '+':
    case '=':
    case '&':
    case '?':
    case '#':
      return true;
    default:
      return false;
  }
}

bool IsSchemeChar(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '+' || c == '-' || c == '.';
}

std::string_view TrimAscii(std::string_view s) {
  size_t start = 0;
  while (start < s.size() && IsAsciiWhitespace(s[start])) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && IsAsciiWhitespace(s[end - 1])) {
    --end;
  }
  return s.substr(start, end - start);
}

// Truncates UTF-8 string cleanly to at most |max_len| bytes without splitting
// a multi-byte UTF-8 codepoint sequence.
std::string TruncateUtf8(std::string_view s, size_t max_len) {
  if (s.size() <= max_len) {
    return std::string(s);
  }
  size_t len = max_len;
  while (len > 0 &&
         (static_cast<unsigned char>(s[len]) & 0xC0u) == 0x80u) {
    --len;
  }
  return std::string(s.substr(0, len));
}

bool IsValidPortString(std::string_view port_str) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
  }
  uint32_t port = 0;
  const auto res =
      std::from_chars(port_str.data(), port_str.data() + port_str.size(), port);
  return res.ec == std::errc{} &&
         res.ptr == port_str.data() + port_str.size() && port >= 1 &&
         port <= 65535;
}

bool IsValidIpv6Literal(std::string_view bracketed) {
  if (bracketed.size() < 4 || bracketed.front() != '[' ||
      bracketed.back() != ']') {
    return false;
  }
  const std::string_view inner = bracketed.substr(1, bracketed.size() - 2);
  bool has_colon = false;
  for (char c : inner) {
    const bool hex = IsAsciiDigit(c) || (c >= 'a' && c <= 'f') ||
                     (c >= 'A' && c <= 'F');
    if (c == ':') {
      has_colon = true;
    } else if (!hex && c != '.') {
      return false;
    }
  }
  return has_colon;
}

bool IsValidSafeHostChars(std::string_view host) {
  if (host.empty() || host.size() > kMaxHostLength) {
    return false;
  }
  if (host.front() == '[') {
    return IsValidIpv6Literal(host);
  }
  if (host.front() == '.' || host.back() == '.') {
    return false;
  }
  size_t label_start = 0;
  while (label_start < host.size()) {
    const size_t dot = host.find('.', label_start);
    const size_t label_end = dot == std::string_view::npos ? host.size() : dot;
    const size_t label_len = label_end - label_start;
    if (label_len == 0 || label_len > 63) {
      return false;
    }
    const std::string_view label = host.substr(label_start, label_len);
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (char c : label) {
      if (!IsAsciiLower(c) && !IsAsciiDigit(c) && c != '-' && c != '_') {
        return false;
      }
    }
    if (dot == std::string_view::npos) {
      break;
    }
    label_start = dot + 1;
  }
  return true;
}

// Redacts any embedded scheme://userinfo@host substrings in arbitrary text so
// credentials (usernames, passwords, bearer tokens in URLs) never survive into
// palette titles, subtitles, or searchable keywords.
std::string RedactCredentialedUrlsInText(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t sep = text.find("://", pos);
    if (sep == std::string_view::npos) {
      out.append(text.substr(pos));
      break;
    }
    // Walk backward from sep to verify a valid URI scheme prefix.
    size_t scheme_start = sep;
    while (scheme_start > pos && IsSchemeChar(text[scheme_start - 1])) {
      --scheme_start;
    }
    const bool valid_scheme =
        scheme_start < sep && IsAsciiAlpha(text[scheme_start]);
    if (!valid_scheme) {
      out.append(text.substr(pos, (sep + 3) - pos));
      pos = sep + 3;
      continue;
    }

    const size_t auth_start = sep + 3;
    size_t auth_end = auth_start;
    while (auth_end < text.size() && text[auth_end] != '/' &&
           text[auth_end] != '?' && text[auth_end] != '#' &&
           text[auth_end] != '\\' && !IsAsciiWhitespace(text[auth_end])) {
      ++auth_end;
    }
    const std::string_view authority =
        text.substr(auth_start, auth_end - auth_start);
    const size_t at = authority.rfind('@');
    if (at == std::string_view::npos) {
      out.append(text.substr(pos, auth_end - pos));
      pos = auth_end;
      continue;
    }

    // Found credentials in authority: strip everything up to the last '@'
    // and also drop path/query/fragment of that credentialed URL token.
    const std::string_view host_after_at = authority.substr(at + 1);
    if (host_after_at.empty()) {
      out.append(text.substr(pos, scheme_start - pos));
    } else {
      out.append(text.substr(pos, auth_start - pos));
      out.append(host_after_at);
    }
    size_t url_end = auth_end;
    while (url_end < text.size() && !IsAsciiWhitespace(text[url_end])) {
      ++url_end;
    }
    pos = url_end;
  }
  return out;
}

std::string CleanId(std::string_view raw) {
  std::string out;
  out.reserve(std::min(raw.size(), kMaxIdLength));
  for (unsigned char uc : raw) {
    if (uc < 0x20u || uc == 0x7Fu) {
      continue;
    }
    if (out.size() >= kMaxIdLength) {
      break;
    }
    out.push_back(static_cast<char>(uc));
  }
  return std::string(TrimAscii(out));
}

int KindBasePriority(ItemKind kind) {
  switch (kind) {
    case ItemKind::kOpenTab:
      return 40;
    case ItemKind::kQuickAction:
      return 35;
    case ItemKind::kWorkspaceSwitch:
      return 30;
    case ItemKind::kWorkspaceMoveTab:
      return 25;
    case ItemKind::kContainerOpen:
      return 22;
    case ItemKind::kContainerClearCookies:
      return 18;
    case ItemKind::kSessionSave:
      return 33;
    case ItemKind::kSessionRestore:
      return 20;
    case ItemKind::kSessionDelete:
      return 12;
    case ItemKind::kPanicLockdown:
      return 36;
    case ItemKind::kFamilySafetyAudit:
      return 34;
    case ItemKind::kEarlierTab:
      return 15;
    case ItemKind::kBookmark:
      return 10;
    case ItemKind::kHistory:
      return 8;
  }
  return 0;
}

int ComputeVisitBoost(int visit_count) {
  if (visit_count >= 50) {
    return 24;
  }
  if (visit_count >= 15) {
    return 18;
  }
  if (visit_count >= 5) {
    return 12;
  }
  if (visit_count >= 2) {
    return 6;
  }
  return 0;
}

std::string Fnv1a64Hex(std::string_view input) {
  uint64_t hash = 14695981039346656037ULL;
  for (unsigned char byte : input) {
    hash ^= static_cast<uint64_t>(byte);
    hash *= 1099511628211ULL;
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(16, '0');
  for (size_t i = 0; i < 16; ++i) {
    out[15 - i] = kHex[hash & 0xFu];
    hash >>= 4;
  }
  return out;
}

int ComputeRecencyBoost(int64_t last_used_ms,
                        int64_t now_ms,
                        int64_t max_indexed_ts) {
  if (last_used_ms <= 0) {
    return 0;
  }
  if (now_ms > 0) {
    const int64_t age_ms = now_ms > last_used_ms ? (now_ms - last_used_ms) : 0;
    if (age_ms <= kFiveMinutesMs) {
      return kMaxRecencyBoost;
    }
    if (age_ms <= kOneHourMs) {
      return 45;
    }
    if (age_ms <= kOneDayMs) {
      return 30;
    }
    if (age_ms <= kSevenDaysMs) {
      return 15;
    }
    return 5;
  }
  if (max_indexed_ts <= 0) {
    return 0;
  }
  const int64_t clamped = std::min(last_used_ms, max_indexed_ts);
  const int64_t scaled = (clamped * kMaxRecencyBoost) / max_indexed_ts;
  return static_cast<int>(
      std::clamp<int64_t>(scaled, 1, kMaxRecencyBoost));
}

void BuildWordStartMap(std::string_view text,
                       std::vector<uint8_t>* is_word_start) {
  const size_t n = text.size();
  is_word_start->assign(n, 0);
  for (size_t j = 0; j < n; ++j) {
    if (IsWordSeparator(text[j])) {
      continue;
    }
    if (j == 0) {
      (*is_word_start)[j] = 1;
      continue;
    }
    const char prev = text[j - 1];
    const char cur = text[j];
    const bool after_sep = IsWordSeparator(prev);
    const bool camel_case = IsAsciiUpper(cur) && IsAsciiLower(prev);
    const bool digit_edge =
        (IsAsciiDigit(cur) && IsAsciiAlpha(prev)) ||
        (IsAsciiAlpha(cur) && IsAsciiDigit(prev));
    if (after_sep || camel_case || digit_edge) {
      (*is_word_start)[j] = 1;
    }
  }
}

FieldMatchResult FinalizeFieldMatch(std::string_view normalized_query,
                                    std::string_view text,
                                    std::string_view lower_text,
                                    const std::vector<uint8_t>& is_word_start,
                                    int dp_score,
                                    std::vector<size_t> positions) {
  FieldMatchResult res;
  if (positions.size() != normalized_query.size() || positions.empty()) {
    return res;
  }

  const size_t m = normalized_query.size();
  const size_t n = text.size();

  bool contiguous = true;
  for (size_t i = 1; i < m; ++i) {
    if (positions[i] != positions[i - 1] + 1) {
      contiguous = false;
      break;
    }
  }

  bool query_has_space = false;
  for (char c : normalized_query) {
    if (c == ' ') {
      query_has_space = true;
      break;
    }
  }

  bool all_word_starts = (m >= 2 && !query_has_space);
  if (all_word_starts) {
    for (size_t pos : positions) {
      if (!is_word_start[pos]) {
        all_word_starts = false;
        break;
      }
    }
  }

  MatchTier tier = MatchTier::kSubsequence;
  int tier_boost = 0;
  if (lower_text == normalized_query) {
    tier = MatchTier::kExact;
    tier_boost = kExactTierBoost;
  } else if (lower_text.size() >= m &&
             lower_text.substr(0, m) == normalized_query) {
    tier = MatchTier::kPrefix;
    tier_boost = kPrefixTierBoost;
    positions.resize(m);
    for (size_t i = 0; i < m; ++i) {
      positions[i] = i;
    }
  } else if (all_word_starts) {
    tier = MatchTier::kAcronym;
    tier_boost = kAcronymTierBoost;
  } else if (contiguous && is_word_start[positions[0]]) {
    tier = MatchTier::kWordBoundary;
    tier_boost = kWordBoundaryTierBoost;
  } else if (contiguous) {
    tier = MatchTier::kSubstring;
    tier_boost = kSubstringTierBoost;
  }

  const int length_penalty =
      static_cast<int>(std::min<size_t>(n - m, 60));

  res.matched = true;
  res.tier = tier;
  res.score = dp_score + tier_boost - length_penalty;
  if (positions.size() > kMaxHighlightPositions) {
    positions.resize(kMaxHighlightPositions);
  }
  res.matched_indices = std::move(positions);
  return res;
}

FieldMatchResult TryAcronymMatch(std::string_view normalized_query,
                                 std::string_view text,
                                 std::string_view lower_text,
                                 const std::vector<uint8_t>& is_word_start) {
  const size_t m = normalized_query.size();
  if (m < 2) {
    return {};
  }
  for (char c : normalized_query) {
    if (c == ' ') {
      return {};
    }
  }

  std::vector<size_t> positions;
  positions.reserve(m);
  size_t qi = 0;
  for (size_t j = 0; j < lower_text.size() && qi < m; ++j) {
    if (is_word_start[j] && lower_text[j] == normalized_query[qi]) {
      positions.push_back(j);
      ++qi;
    }
  }
  if (qi != m) {
    return {};
  }

  int raw_score = 0;
  for (size_t i = 0; i < m; ++i) {
    const size_t j = positions[i];
    raw_score += kBaseCharScore;
    raw_score += (j == 0) ? kStartOfStringBonus : kWordBoundaryBonus;
    if (i == 0) {
      raw_score -= static_cast<int>(std::min<size_t>(j, 24));
    } else {
      const size_t gap = j - positions[i - 1] - 1;
      if (gap == 0) {
        raw_score += kConsecutiveBonus;
      } else {
        raw_score -=
            1 + static_cast<int>(std::min<size_t>(gap, kMaxShortGap));
      }
    }
  }
  return FinalizeFieldMatch(normalized_query, text, lower_text, is_word_start,
                            raw_score, std::move(positions));
}

std::vector<std::string_view> SplitTokens(std::string_view query) {
  std::vector<std::string_view> tokens;
  size_t pos = 0;
  while (pos < query.size() && tokens.size() < kMaxQueryTokens) {
    while (pos < query.size() && query[pos] == ' ') {
      ++pos;
    }
    if (pos >= query.size()) {
      break;
    }
    const size_t end = query.find(' ', pos);
    if (end == std::string_view::npos) {
      tokens.push_back(query.substr(pos));
      break;
    }
    tokens.push_back(query.substr(pos, end - pos));
    pos = end + 1;
  }
  return tokens;
}

struct ItemEval {
  bool matched = false;
  int score = 0;
  MatchTier tier = MatchTier::kNone;
  std::vector<size_t> matched_title_indices;
};

ItemEval EvaluateSingleQuery(std::string_view normalized_query,
                             const PaletteItem& item) {
  ItemEval best;

  const auto consider = [&](const FieldMatchResult& m, int weight_num,
                            int weight_den, bool capture_title_indices) {
    if (!m.matched) {
      return;
    }
    const int weighted = (m.score * weight_num) / weight_den;
    if (!best.matched || weighted > best.score ||
        (weighted == best.score &&
         static_cast<int>(m.tier) > static_cast<int>(best.tier))) {
      best.matched = true;
      best.score = weighted;
      best.tier = m.tier;
      best.matched_title_indices =
          capture_title_indices ? m.matched_indices : std::vector<size_t>{};
    }
  };

  // Primary match against item title (full weight 100%).
  consider(FuzzyMatchField(normalized_query, item.title), 100, 100, true);

  // Secondary match against sanitized display host (85% weight).
  if (!item.host.empty()) {
    consider(FuzzyMatchField(normalized_query, item.host), 85, 100, false);
  }

  // Secondary match against subtitle when distinct from host (80% weight).
  if (!item.subtitle.empty() && item.subtitle != item.host) {
    consider(FuzzyMatchField(normalized_query, item.subtitle), 80, 100, false);
  }

  // Tertiary match against keyword aliases (65% weight).
  if (!item.keywords.empty()) {
    consider(FuzzyMatchField(normalized_query, item.keywords), 65, 100, false);
  }

  return best;
}

ItemEval EvaluateItemAgainstQuery(std::string_view normalized_query,
                                  const PaletteItem& item) {
  ItemEval single = EvaluateSingleQuery(normalized_query, item);

  // If the query has multiple space-separated tokens, also allow cross-field
  // multi-token matching (for example "github issues" matching host
  // "github.com" + title "Open Issues", or "banking clear" matching
  // "Clear Banking cookies").
  if (normalized_query.find(' ') == std::string_view::npos) {
    return single;
  }

  const std::vector<std::string_view> tokens = SplitTokens(normalized_query);
  if (tokens.size() <= 1) {
    return single;
  }

  int total_score = 0;
  MatchTier min_tier = MatchTier::kExact;
  std::vector<size_t> merged_title_indices;

  for (std::string_view tok : tokens) {
    const ItemEval tok_eval = EvaluateSingleQuery(tok, item);
    if (!tok_eval.matched) {
      return single;
    }
    total_score += tok_eval.score;
    if (static_cast<int>(tok_eval.tier) < static_cast<int>(min_tier)) {
      min_tier = tok_eval.tier;
    }
    merged_title_indices.insert(merged_title_indices.end(),
                                tok_eval.matched_title_indices.begin(),
                                tok_eval.matched_title_indices.end());
  }

  // Discount multi-token aggregate slightly so single-field exact/prefix
  // matches still win cleanly over split cross-field matches.
  const int averaged_multi =
      (total_score * 80) / static_cast<int>(tokens.size() * 100);
  const int multi_score =
      averaged_multi + static_cast<int>(tokens.size()) * 15;

  if (!single.matched || multi_score > single.score) {
    std::sort(merged_title_indices.begin(), merged_title_indices.end());
    merged_title_indices.erase(
        std::unique(merged_title_indices.begin(), merged_title_indices.end()),
        merged_title_indices.end());
    if (merged_title_indices.size() > kMaxHighlightPositions) {
      merged_title_indices.resize(kMaxHighlightPositions);
    }
    ItemEval combined;
    combined.matched = true;
    combined.score = multi_score;
    combined.tier = min_tier;
    combined.matched_title_indices = std::move(merged_title_indices);
    return combined;
  }
  return single;
}

std::string FormatCountSuffix(size_t count) {
  std::string out = std::to_string(count);
  out += (count == 1 ? " tab" : " tabs");
  return out;
}

std::string FormatWindowTabSummary(size_t window_count, size_t tab_count) {
  std::string out = std::to_string(window_count);
  out += (window_count == 1 ? " window, " : " windows, ");
  out += std::to_string(tab_count);
  out += (tab_count == 1 ? " tab" : " tabs");
  return out;
}

// Extracts bounded, credential-free ASCII path tokens from an HTTP(S) URL so
// SQLite History path matches remain searchable in CommandPaletteModel::Search()
// without ever leaking userinfo, query parameters, or fragments.
std::string ExtractSafePathTokens(std::string_view raw_url) {
  const std::string_view s = TrimAscii(raw_url);
  size_t after_scheme = 0;
  if (s.size() >= 8 && ToLowerAscii(s.substr(0, 8)) == "https://") {
    after_scheme = 8;
  } else if (s.size() >= 7 && ToLowerAscii(s.substr(0, 7)) == "http://") {
    after_scheme = 7;
  } else {
    return {};
  }
  const size_t path_start = s.find('/', after_scheme);
  if (path_start == std::string_view::npos) {
    return {};
  }
  const size_t query_or_hash = s.find_first_of("?#", after_scheme);
  if (query_or_hash != std::string_view::npos && query_or_hash <= path_start) {
    return {};
  }
  const std::string_view path =
      (query_or_hash == std::string_view::npos)
          ? s.substr(path_start)
          : s.substr(path_start, query_or_hash - path_start);

  constexpr size_t kMaxPathKeywordChars = 120;
  std::string out;
  out.reserve(std::min(path.size(), kMaxPathKeywordChars));
  bool prev_space = true;
  for (size_t i = 0; i < path.size() && out.size() < kMaxPathKeywordChars;
       ++i) {
    const unsigned char uc = static_cast<unsigned char>(path[i]);
    if (uc == '%' && i + 2 < path.size()) {
      i += 2;
      if (!prev_space && !out.empty()) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    const char c = static_cast<char>(uc);
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9')) {
      out.push_back(ToLowerAsciiChar(c));
      prev_space = false;
    } else if (!prev_space && !out.empty()) {
      out.push_back(' ');
      prev_space = true;
    }
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

}  // namespace

std::span<const BuiltinActionSpec> BuiltinActionCatalog() {
  return kBuiltinActions;
}

std::string_view CategoryLabel(ItemKind kind) {
  switch (kind) {
    case ItemKind::kOpenTab:
      return "Tab";
    case ItemKind::kEarlierTab:
      return "Earlier";
    case ItemKind::kBookmark:
      return "Bookmark";
    case ItemKind::kHistory:
      return "History";
    case ItemKind::kWorkspaceSwitch:
    case ItemKind::kWorkspaceMoveTab:
      return "Workspace";
    case ItemKind::kContainerOpen:
    case ItemKind::kContainerClearCookies:
      return "Container";
    case ItemKind::kQuickAction:
      return "Action";
    case ItemKind::kSessionSave:
    case ItemKind::kSessionRestore:
    case ItemKind::kSessionDelete:
      return "Session";
    case ItemKind::kPanicLockdown:
    case ItemKind::kFamilySafetyAudit:
      return "Safety";
  }
  return "Item";
}

std::string_view FilterScopeLabel(FilterScope scope) {
  switch (scope) {
    case FilterScope::kAll:
      return "All";
    case FilterScope::kActions:
      return "Actions";
    case FilterScope::kTabs:
      return "Tabs";
    case FilterScope::kWorkspacesAndContainers:
      return "Workspaces & Containers";
    case FilterScope::kBookmarks:
      return "Bookmarks";
  }
  return "All";
}

std::string_view ItemKindToString(ItemKind kind) {
  switch (kind) {
    case ItemKind::kOpenTab:
      return "open_tab";
    case ItemKind::kEarlierTab:
      return "earlier_tab";
    case ItemKind::kBookmark:
      return "bookmark";
    case ItemKind::kHistory:
      return "history";
    case ItemKind::kWorkspaceSwitch:
      return "workspace_switch";
    case ItemKind::kWorkspaceMoveTab:
      return "workspace_move_tab";
    case ItemKind::kContainerOpen:
      return "container_open";
    case ItemKind::kContainerClearCookies:
      return "container_clear_cookies";
    case ItemKind::kQuickAction:
      return "quick_action";
    case ItemKind::kSessionSave:
      return "session_save";
    case ItemKind::kSessionRestore:
      return "session_restore";
    case ItemKind::kSessionDelete:
      return "session_delete";
    case ItemKind::kPanicLockdown:
      return "panic_lockdown";
    case ItemKind::kFamilySafetyAudit:
      return "family_safety_audit";
  }
  return "unknown";
}

std::string_view BuiltinActionIdToString(BuiltinActionId action_id) {
  switch (action_id) {
    case BuiltinActionId::kNone:
      return "none";
    case BuiltinActionId::kCaptureScreenshotRegion:
      return "capture_screenshot_region";
    case BuiltinActionId::kCaptureScreenshotFullPage:
      return "capture_screenshot_full_page";
    case BuiltinActionId::kTranslatePage:
      return "translate_page";
    case BuiltinActionId::kToggleReaderMode:
      return "toggle_reader_mode";
    case BuiltinActionId::kForgetSession:
      return "forget_session";
    case BuiltinActionId::kMuteAllMediaTabs:
      return "mute_all_media_tabs";
    case BuiltinActionId::kSyncEncryptedFolderNow:
      return "sync_encrypted_folder_now";
    case BuiltinActionId::kOpenProtectionSettings:
      return "open_protection_settings";
    case BuiltinActionId::kToggleSideTabs:
      return "toggle_side_tabs";
    case BuiltinActionId::kToggleSplitView:
      return "toggle_split_view";
    case BuiltinActionId::kCloseDuplicateTabs:
      return "close_duplicate_tabs";
    case BuiltinActionId::kSleepBackgroundTabs:
      return "sleep_background_tabs";
    case BuiltinActionId::kSleepHeavyTabs:
      return "sleep_heavy_tabs";
    case BuiltinActionId::kMuteOtherTabs:
      return "mute_other_tabs";
    case BuiltinActionId::kReopenClosedTab:
      return "reopen_closed_tab";
    case BuiltinActionId::kOpenCrashDiagnostics:
      return "open_crash_diagnostics";
    case BuiltinActionId::kOpenGraphicsDiagnostics:
      return "open_graphics_diagnostics";
    case BuiltinActionId::kAutoGroupTabsBySite:
      return "auto_group_tabs_by_site";
    case BuiltinActionId::kSplitSwapPanes:
      return "split_swap_panes";
    case BuiltinActionId::kSplitToggleLayout:
      return "split_toggle_layout";
    case BuiltinActionId::kSplitCycleRatio:
      return "split_cycle_ratio";
    case BuiltinActionId::kSplitUnsplit:
      return "split_unsplit";
  }
  return "none";
}

std::string_view MatchTierToString(MatchTier tier) {
  switch (tier) {
    case MatchTier::kNone:
      return "none";
    case MatchTier::kSubsequence:
      return "subsequence";
    case MatchTier::kSubstring:
      return "substring";
    case MatchTier::kWordBoundary:
      return "word_boundary";
    case MatchTier::kAcronym:
      return "acronym";
    case MatchTier::kPrefix:
      return "prefix";
    case MatchTier::kExact:
      return "exact";
  }
  return "none";
}

bool KindMatchesScope(ItemKind kind, FilterScope scope) {
  switch (scope) {
    case FilterScope::kAll:
      return true;
    case FilterScope::kActions:
      return kind == ItemKind::kQuickAction || kind == ItemKind::kSessionSave ||
             kind == ItemKind::kSessionRestore ||
             kind == ItemKind::kSessionDelete ||
             kind == ItemKind::kPanicLockdown ||
             kind == ItemKind::kFamilySafetyAudit;
    case FilterScope::kTabs:
      return kind == ItemKind::kOpenTab || kind == ItemKind::kEarlierTab;
    case FilterScope::kWorkspacesAndContainers:
      return kind == ItemKind::kWorkspaceSwitch ||
             kind == ItemKind::kWorkspaceMoveTab ||
             kind == ItemKind::kContainerOpen ||
             kind == ItemKind::kContainerClearCookies;
    case FilterScope::kBookmarks:
      return kind == ItemKind::kBookmark;
  }
  return false;
}

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char c : input) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

ParsedQuery ParseQuery(std::string_view raw_query) {
  ParsedQuery parsed;

  // Strip ASCII control chars, collapse whitespace runs to single spaces, and
  // trim leading/trailing whitespace.
  std::string cleaned;
  cleaned.reserve(std::min(raw_query.size(), kMaxQueryLength + 16));
  bool prev_space = true;
  for (unsigned char uc : raw_query) {
    if (uc < 0x20u || uc == 0x7Fu) {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    const char c = static_cast<char>(uc);
    if (IsAsciiWhitespace(c)) {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    cleaned.push_back(c);
    prev_space = false;
    if (cleaned.size() > kMaxQueryLength + 8) {
      parsed.was_truncated = true;
      break;
    }
  }
  if (!cleaned.empty() && cleaned.back() == ' ') {
    cleaned.pop_back();
  }

  std::string_view view(cleaned);
  if (!view.empty()) {
    switch (view.front()) {
      case '>':
        parsed.scope = FilterScope::kActions;
        parsed.prefix_char = '>';
        view.remove_prefix(1);
        break;
      case '@':
        parsed.scope = FilterScope::kTabs;
        parsed.prefix_char = '@';
        view.remove_prefix(1);
        break;
      case '#':
        parsed.scope = FilterScope::kWorkspacesAndContainers;
        parsed.prefix_char = '#';
        view.remove_prefix(1);
        break;
      case '*':
        parsed.scope = FilterScope::kBookmarks;
        parsed.prefix_char = '*';
        view.remove_prefix(1);
        break;
      default:
        break;
    }
  }

  view = TrimAscii(view);
  if (view.size() > kMaxQueryLength) {
    parsed.was_truncated = true;
    parsed.query = ToLowerAscii(TruncateUtf8(view, kMaxQueryLength));
  } else {
    parsed.query = ToLowerAscii(view);
  }
  return parsed;
}

std::optional<std::string> ParseSaveSessionCommandName(
    std::string_view raw_query) {
  std::string cleaned;
  cleaned.reserve(std::min(raw_query.size(),
                           boring::session_guard::kMaxNamedSessionNameBytes + 32));
  bool prev_space = true;
  for (unsigned char uc : raw_query) {
    if (uc < 0x20u || uc == 0x7Fu) {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    const char c = static_cast<char>(uc);
    if (IsAsciiWhitespace(c)) {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    cleaned.push_back(c);
    prev_space = false;
    if (cleaned.size() >
        boring::session_guard::kMaxNamedSessionNameBytes + 64) {
      break;
    }
  }
  if (!cleaned.empty() && cleaned.back() == ' ') {
    cleaned.pop_back();
  }

  std::string_view view(cleaned);
  if (!view.empty() && view.front() == '>') {
    view.remove_prefix(1);
    view = TrimAscii(view);
  }

  const std::string lower = ToLowerAscii(view);
  std::string_view remainder;
  constexpr std::string_view kSaveSessionPrefix = "save session ";
  constexpr std::string_view kSaveSnapshotPrefix = "save snapshot ";
  if (lower.starts_with(kSaveSessionPrefix)) {
    remainder = view.substr(kSaveSessionPrefix.size());
  } else if (lower.starts_with(kSaveSnapshotPrefix)) {
    remainder = view.substr(kSaveSnapshotPrefix.size());
  } else {
    return std::nullopt;
  }

  const std::string clean_name = SanitizePaletteText(
      remainder, boring::session_guard::kMaxNamedSessionNameBytes);
  if (clean_name.empty()) {
    return std::nullopt;
  }
  return clean_name;
}

std::string ExtractSafeDisplayHost(std::string_view raw_url_or_host) {
  std::string_view s = TrimAscii(raw_url_or_host);
  if (s.empty()) {
    return {};
  }

  // Unwrap at most two nested wrapper prefixes such as "view-source:" or
  // "blob:" so credentialed inner URLs are still stripped cleanly.
  for (int depth = 0; depth < 2; ++depth) {
    const std::string lower_prefix =
        ToLowerAscii(s.substr(0, std::min<size_t>(s.size(), 16)));
    if (lower_prefix.starts_with("blob:")) {
      s = TrimAscii(s.substr(5));
      continue;
    }
    if (lower_prefix.starts_with("view-source:")) {
      s = TrimAscii(s.substr(12));
      continue;
    }
    break;
  }

  if (s.empty()) {
    return {};
  }

  std::string scheme;
  const size_t scheme_sep = s.find("://");
  const size_t first_colon = s.find(':');
  const size_t first_slash = s.find('/');

  if (scheme_sep != std::string_view::npos &&
      (first_slash == std::string_view::npos || scheme_sep < first_slash)) {
    const std::string_view raw_scheme = s.substr(0, scheme_sep);
    if (raw_scheme.empty() || !IsAsciiAlpha(raw_scheme.front())) {
      return {};
    }
    for (char c : raw_scheme) {
      if (!IsSchemeChar(c)) {
        return {};
      }
    }
    scheme = ToLowerAscii(raw_scheme);
    s.remove_prefix(scheme_sep + 3);
  } else if (first_colon != std::string_view::npos &&
             (first_slash == std::string_view::npos ||
              first_colon < first_slash)) {
    // Either an opaque scheme (javascript:, data:, about:, mailto:) OR a bare
    // host:port / user:pass@host. Check for opaque non-authority schemes first.
    const std::string_view prefix = s.substr(0, first_colon);
    const std::string lower_prefix = ToLowerAscii(prefix);
    if (lower_prefix == "javascript" || lower_prefix == "data" ||
        lower_prefix == "about" || lower_prefix == "mailto" ||
        lower_prefix == "file" || lower_prefix == "tel" ||
        lower_prefix == "urn") {
      return {};
    }
  }

  // Opaque/local schemes never expose filesystem paths or data payloads.
  if (scheme == "file" || scheme == "data" || scheme == "javascript" ||
      scheme == "about" || scheme == "filesystem") {
    return {};
  }

  // Isolate the authority segment before any path ('/'), query ('?'), or
  // fragment ('#').
  size_t auth_end = s.size();
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '/' || s[i] == '?' || s[i] == '#' || s[i] == '\\') {
      auth_end = i;
      break;
    }
  }
  std::string_view authority = TrimAscii(s.substr(0, auth_end));
  if (authority.empty()) {
    return {};
  }

  // RFC 3986 authority: discard EVERYTHING up to and including the LAST '@' so
  // embedded usernames, passwords, and tokens can NEVER leak.
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty()) {
    return {};
  }

  // Strip optional ":port" while respecting bracketed IPv6 literals.
  std::string_view host_part = authority;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return {};
    }
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':' ||
          !IsValidPortString(authority.substr(close + 2))) {
        return {};
      }
    }
    host_part = authority.substr(0, close + 1);
  } else {
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      if (!IsValidPortString(authority.substr(colon + 1))) {
        return {};
      }
      host_part = authority.substr(0, colon);
    }
  }

  // Strip a single trailing FQDN dot.
  if (!host_part.empty() && host_part.back() == '.') {
    host_part.remove_suffix(1);
  }

  std::string host = ToLowerAscii(host_part);
  if (!IsValidSafeHostChars(host)) {
    return {};
  }

  // Preserve internal browser scheme prefix (e.g. "chrome://settings",
  // "boring://protection") while stripping paths, queries, and credentials.
  if (scheme == "chrome" || scheme == "boring" || scheme == "chrome-extension" ||
      scheme == "devtools") {
    return scheme + "://" + host;
  }

  // For standard web/network schemes (or bare hostnames), expose only the host.
  if (scheme.empty() || scheme == "http" || scheme == "https" ||
      scheme == "ws" || scheme == "wss" || scheme == "ftp") {
    return host;
  }

  return {};
}

bool ContainsCredentialedUrl(std::string_view text) {
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t sep = text.find("://", pos);
    if (sep == std::string_view::npos) {
      return false;
    }
    size_t scheme_start = sep;
    while (scheme_start > pos && IsSchemeChar(text[scheme_start - 1])) {
      --scheme_start;
    }
    if (scheme_start < sep && IsAsciiAlpha(text[scheme_start])) {
      const size_t auth_start = sep + 3;
      size_t auth_end = auth_start;
      while (auth_end < text.size() && text[auth_end] != '/' &&
             text[auth_end] != '?' && text[auth_end] != '#' &&
             text[auth_end] != '\\' && !IsAsciiWhitespace(text[auth_end])) {
        ++auth_end;
      }
      if (text.substr(auth_start, auth_end - auth_start).find('@') !=
          std::string_view::npos) {
        return true;
      }
      pos = auth_end;
    } else {
      pos = sep + 3;
    }
  }
  return false;
}

std::string HistoryItemIdForUrl(std::string_view raw_url) {
  const std::string_view trimmed = TrimAscii(raw_url);
  if (trimmed.empty() || ExtractSafeDisplayHost(trimmed).empty()) {
    return {};
  }
  return "history:" + Fnv1a64Hex(trimmed);
}

std::string FormatTabMemoryBadge(uint64_t bytes) {
  if (bytes == 0) {
    return {};
  }
  if (bytes < kMiB) {
    const uint64_t kib = (bytes + kKiB - 1) / kKiB;
    if (kib >= 1024ULL) {
      return "1 MB";
    }
    return std::to_string(kib) + " KB";
  }
  if (bytes < kGiB) {
    const uint64_t mib = (bytes + (kMiB / 2)) / kMiB;
    if (mib >= 1024ULL) {
      return "1.0 GB";
    }
    return std::to_string(mib) + " MB";
  }
  uint64_t whole_gib = bytes / kGiB;
  const uint64_t rem_bytes = bytes % kGiB;
  uint64_t tenths = (rem_bytes * 10ULL + (kGiB / 2)) / kGiB;
  if (tenths >= 10ULL) {
    ++whole_gib;
    tenths = 0;
  }
  return std::to_string(whole_gib) + "." + std::to_string(tenths) + " GB";
}

std::string SanitizePaletteText(std::string_view raw, size_t max_len) {
  if (raw.empty() || max_len == 0) {
    return {};
  }

  // First strip control characters and collapse runs of ASCII whitespace.
  std::string cleaned;
  cleaned.reserve(std::min(raw.size(), max_len * 2));
  bool prev_space = true;
  for (unsigned char uc : raw) {
    if (uc < 0x20u || uc == 0x7Fu) {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    const char c = static_cast<char>(uc);
    if (IsAsciiWhitespace(c)) {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    cleaned.push_back(c);
    prev_space = false;
  }
  if (!cleaned.empty() && cleaned.back() == ' ') {
    cleaned.pop_back();
  }

  if (cleaned.empty()) {
    return {};
  }

  // Redact any embedded credentialed URLs (for example when a browser tab's
  // fallback title is a raw URL containing user:pass@).
  if (ContainsCredentialedUrl(cleaned)) {
    cleaned = RedactCredentialedUrlsInText(cleaned);
    cleaned = std::string(TrimAscii(cleaned));
  }

  return TruncateUtf8(cleaned, max_len);
}

FieldMatchResult FuzzyMatchField(std::string_view normalized_query,
                                 std::string_view text) {
  if (normalized_query.empty() || text.empty()) {
    return {};
  }
  if (normalized_query.size() > kMaxQueryLength) {
    normalized_query = normalized_query.substr(0, kMaxQueryLength);
  }
  if (text.size() > kMaxHostLength) {
    text = text.substr(0, kMaxHostLength);
  }

  const size_t m = normalized_query.size();
  const size_t n = text.size();
  if (m > n) {
    return {};
  }

  // Normalize query to lowercase ASCII defensively in case caller passed mixed
  // case directly to FuzzyMatchField().
  const std::string q = ToLowerAscii(normalized_query);
  const std::string lower_text = ToLowerAscii(text);

  // Fast O(n) subsequence pre-check before allocating DP buffers.
  {
    size_t qi = 0;
    for (size_t j = 0; j < n && qi < m; ++j) {
      if (lower_text[j] == q[qi]) {
        ++qi;
      }
    }
    if (qi < m) {
      return {};
    }
  }

  std::vector<uint8_t> is_word_start;
  BuildWordStartMap(text, &is_word_start);

  // Fast exact / prefix checks still benefit from DP/acronym comparison, but
  // running O(m * n) DP is cheap (m <= 128, n <= 253) and gives exact optimal
  // highlight indices for every query.
  std::vector<int> prev_row(n, kNegInf);
  std::vector<int> cur_row(n, kNegInf);
  std::vector<int16_t> parent(m * n, -1);

  // Row 0: match q[0] at every matching position j.
  for (size_t j = 0; j < n; ++j) {
    if (lower_text[j] != q[0]) {
      continue;
    }
    int score = kBaseCharScore;
    if (j == 0) {
      score += kStartOfStringBonus;
    } else if (is_word_start[j]) {
      score += kWordBoundaryBonus;
    }
    score -= static_cast<int>(std::min<size_t>(j, 24));
    prev_row[j] = score;
  }

  // Rows 1..m-1: strictly O(n) per row via bounded short-gap window + far max.
  for (size_t i = 1; i < m; ++i) {
    std::fill(cur_row.begin(), cur_row.end(), kNegInf);
    int far_best_score = kNegInf;
    int16_t far_best_idx = -1;

    for (size_t j = i; j < n; ++j) {
      // Advance the far-gap maximum for predecessors strictly older than
      // (j - kMaxShortGap - 1).
      if (j >= kMaxShortGap + 2) {
        const size_t far_cand = j - kMaxShortGap - 2;
        if (prev_row[far_cand] >= far_best_score &&
            prev_row[far_cand] > kNegInf / 2) {
          far_best_score = prev_row[far_cand];
          far_best_idx = static_cast<int16_t>(far_cand);
        }
      }

      if (lower_text[j] != q[i]) {
        continue;
      }

      int best_prev_score = kNegInf;
      int16_t best_prev_idx = -1;

      // 1. Far gap (gap > kMaxShortGap): clamped penalty -(1 + kMaxShortGap).
      if (far_best_idx >= 0) {
        const int cand = far_best_score - (1 + kMaxShortGap);
        if (cand > best_prev_score) {
          best_prev_score = cand;
          best_prev_idx = far_best_idx;
        }
      }

      // 2. Short gaps (1 <= gap <= kMaxShortGap).
      const size_t short_begin =
          j > (kMaxShortGap + 1) ? (j - kMaxShortGap - 1) : 0;
      for (size_t p = short_begin; p + 1 < j; ++p) {
        if (prev_row[p] <= kNegInf / 2) {
          continue;
        }
        const int gap = static_cast<int>(j - p - 1);
        const int cand = prev_row[p] - (1 + gap);
        if (cand >= best_prev_score) {
          best_prev_score = cand;
          best_prev_idx = static_cast<int16_t>(p);
        }
      }

      // 3. Consecutive predecessor (p == j - 1).
      if (prev_row[j - 1] > kNegInf / 2) {
        const int cand = prev_row[j - 1] + kConsecutiveBonus;
        if (cand >= best_prev_score) {
          best_prev_score = cand;
          best_prev_idx = static_cast<int16_t>(j - 1);
        }
      }

      if (best_prev_idx < 0) {
        continue;
      }

      int cell = best_prev_score + kBaseCharScore;
      if (is_word_start[j]) {
        cell += kWordBoundaryBonus;
      }
      cur_row[j] = cell;
      parent[i * n + j] = best_prev_idx;
    }

    prev_row.swap(cur_row);
  }

  int best_end_score = kNegInf;
  size_t best_end_j = 0;
  bool found = false;
  for (size_t j = m - 1; j < n; ++j) {
    if (prev_row[j] > best_end_score) {
      best_end_score = prev_row[j];
      best_end_j = j;
      found = true;
    }
  }
  if (!found || best_end_score <= kNegInf / 2) {
    return {};
  }

  std::vector<size_t> positions(m);
  size_t cur_j = best_end_j;
  for (size_t i = m; i-- > 0;) {
    positions[i] = cur_j;
    if (i > 0) {
      const int16_t p = parent[i * n + cur_j];
      if (p < 0) {
        return {};
      }
      cur_j = static_cast<size_t>(p);
    }
  }

  FieldMatchResult dp_res = FinalizeFieldMatch(
      q, text, lower_text, is_word_start, best_end_score, std::move(positions));

  // Also check explicit word-start acronym alignment so acronyms across long
  // words (e.g. "ops" -> "Open Protection settings") are guaranteed to be
  // discovered with MatchTier::kAcronym.
  FieldMatchResult acronym_res =
      TryAcronymMatch(q, text, lower_text, is_word_start);
  if (acronym_res.matched &&
      (!dp_res.matched || acronym_res.score > dp_res.score ||
       (acronym_res.score == dp_res.score &&
        static_cast<int>(acronym_res.tier) > static_cast<int>(dp_res.tier)))) {
    return acronym_res;
  }

  return dp_res;
}

CommandPaletteModel::CommandPaletteModel() = default;
CommandPaletteModel::~CommandPaletteModel() = default;

void CommandPaletteModel::Clear() {
  items_.clear();
}

void CommandPaletteModel::AddBuiltInActions() {
  for (const BuiltinActionSpec& spec : BuiltinActionCatalog()) {
    PaletteItem item;
    item.id = spec.item_id;
    item.kind = ItemKind::kQuickAction;
    item.action_id = spec.action_id;
    item.target_id = spec.item_id;
    item.title = spec.title;
    item.subtitle = spec.subtitle;
    item.keywords = spec.keywords;
    item.shortcut_hint = spec.shortcut_hint;
    AddItem(std::move(item));
  }
}

bool CommandPaletteModel::AddOpenTab(const OpenTabInput& tab) {
  if (tab.tab_id == kInvalidTabId) {
    return false;
  }
  const std::string safe_host = ExtractSafeDisplayHost(tab.url_or_host);
  std::string safe_title = SanitizePaletteText(tab.title, kMaxTitleLength);
  if (safe_title.empty()) {
    safe_title = !safe_host.empty() ? safe_host : "Untitled tab";
  }

  PaletteItem item;
  item.id = "tab:" + std::to_string(tab.tab_id);
  item.kind = ItemKind::kOpenTab;
  item.tab_id = tab.tab_id;
  item.target_id = std::to_string(tab.tab_id);
  item.title = std::move(safe_title);
  item.host = safe_host;
  item.window_index = tab.window_index;
  item.is_current_window = tab.is_current_window;
  item.memory_bytes = tab.memory_bytes;
  item.memory_badge = FormatTabMemoryBadge(tab.memory_bytes);
  if (!tab.is_current_window) {
    const std::string window_label =
        tab.window_index > 0 ? ("Window " + std::to_string(tab.window_index))
                             : std::string("Other window");
    item.subtitle =
        safe_host.empty() ? window_label : (safe_host + " - " + window_label);
  } else {
    item.subtitle = safe_host;
  }
  if (tab.is_muted) {
    item.keywords = "open tab muted audio";
  } else if (tab.is_audible) {
    item.keywords = "open tab playing audio media";
  } else if (tab.is_active) {
    item.keywords = "open tab active current";
  } else {
    item.keywords = "open tab";
  }
  if (!tab.is_current_window) {
    item.keywords += " other window";
  }
  if (tab.memory_bytes >= kHeavyTabBadgeBytes) {
    item.keywords += " heavy memory";
  }
  item.last_used_ms = std::max<int64_t>(0, tab.last_used_ms);
  return AddItem(std::move(item));
}

bool CommandPaletteModel::AddHistoryEntry(const HistoryEntry& entry) {
  const std::string safe_host = ExtractSafeDisplayHost(entry.url);
  if (safe_host.empty()) {
    return false;
  }
  const std::string item_id = HistoryItemIdForUrl(entry.url);
  if (item_id.empty()) {
    return false;
  }
  std::string safe_title = SanitizePaletteText(entry.title, kMaxTitleLength);
  if (safe_title.empty()) {
    safe_title = safe_host;
  }

  PaletteItem item;
  item.id = item_id;
  item.kind = ItemKind::kHistory;
  item.target_id = item_id;
  item.title = std::move(safe_title);
  item.host = safe_host;
  item.visit_count = std::max(0, entry.visit_count);
  item.subtitle =
      item.visit_count >= 2
          ? (safe_host + " - " + std::to_string(item.visit_count) + " visits")
          : safe_host;
  const std::string path_tokens = ExtractSafePathTokens(entry.url);
  item.keywords = path_tokens.empty()
                      ? "history recent visited"
                      : ("history recent visited " + path_tokens);
  item.last_used_ms = std::max<int64_t>(0, entry.last_visit_ms);
  return AddItem(std::move(item));
}

void CommandPaletteModel::ClearHistoryEntries() {
  std::erase_if(items_, [](const PaletteItem& item) {
    return item.kind == ItemKind::kHistory;
  });
}

size_t CommandPaletteModel::ReplaceHistoryEntries(
    std::span<const HistoryEntry> entries) {
  ClearHistoryEntries();
  size_t added = 0;
  for (const HistoryEntry& entry : entries) {
    if (AddHistoryEntry(entry)) {
      ++added;
    }
  }
  return added;
}

bool CommandPaletteModel::AddEarlierTab(const EarlierTabInput& tab) {
  const std::string clean_id = CleanId(tab.earlier_id);
  if (clean_id.empty()) {
    return false;
  }
  const std::string safe_host = ExtractSafeDisplayHost(tab.url_or_host);
  std::string safe_title = SanitizePaletteText(tab.title, kMaxTitleLength);
  if (safe_title.empty()) {
    safe_title = !safe_host.empty() ? safe_host : "Earlier tab";
  }

  PaletteItem item;
  item.id = "earlier:" + clean_id;
  item.kind = ItemKind::kEarlierTab;
  item.target_id = clean_id;
  item.title = std::move(safe_title);
  item.host = safe_host;
  item.subtitle = safe_host.empty() ? "Earlier tab" : safe_host;
  item.keywords = "earlier tab reopen archived";
  item.last_used_ms = std::max<int64_t>(0, tab.last_used_ms);
  return AddItem(std::move(item));
}

bool CommandPaletteModel::AddBookmark(const BookmarkInput& bookmark) {
  const std::string clean_id = CleanId(bookmark.bookmark_id);
  if (clean_id.empty()) {
    return false;
  }
  const std::string safe_host = ExtractSafeDisplayHost(bookmark.url_or_host);
  std::string safe_title = SanitizePaletteText(bookmark.title, kMaxTitleLength);
  if (safe_title.empty()) {
    safe_title = !safe_host.empty() ? safe_host : "Bookmark";
  }

  const std::string safe_folder =
      SanitizePaletteText(bookmark.folder_name, 64);

  PaletteItem item;
  item.id = "bookmark:" + clean_id;
  item.kind = ItemKind::kBookmark;
  item.target_id = clean_id;
  item.title = std::move(safe_title);
  item.host = safe_host;
  item.subtitle = safe_host;
  item.keywords =
      safe_folder.empty() ? "bookmark star" : ("bookmark " + safe_folder);
  item.last_used_ms = std::max<int64_t>(0, bookmark.last_used_ms);
  return AddItem(std::move(item));
}

size_t CommandPaletteModel::AddWorkspace(const WorkspaceInput& workspace) {
  const std::string clean_id = CleanId(workspace.workspace_id);
  const std::string clean_name = SanitizePaletteText(workspace.name, 64);
  if (clean_id.empty() || clean_name.empty()) {
    return 0;
  }

  size_t added = 0;
  {
    PaletteItem sw;
    sw.id = "workspace:switch:" + clean_id;
    sw.kind = ItemKind::kWorkspaceSwitch;
    sw.target_id = clean_id;
    sw.title = "Switch to " + clean_name;
    sw.subtitle = workspace.is_active
                      ? ("Active workspace, " +
                         FormatCountSuffix(workspace.tab_count))
                      : ("Workspace, " +
                         FormatCountSuffix(workspace.tab_count));
    sw.keywords = "workspace switch space " + clean_name;
    if (workspace.display_index < 9) {
      sw.shortcut_hint =
          "Alt+Shift+" + std::to_string(workspace.display_index + 1);
    }
    sw.last_used_ms = std::max<int64_t>(0, workspace.last_active_ms);
    if (AddItem(std::move(sw))) {
      ++added;
    }
  }

  if (!workspace.is_active && workspace.has_movable_tab) {
    PaletteItem mv;
    mv.id = "workspace:move:" + clean_id;
    mv.kind = ItemKind::kWorkspaceMoveTab;
    mv.target_id = clean_id;
    mv.title = "Move tab to " + clean_name;
    mv.subtitle = "Move current tab to workspace";
    mv.keywords = "workspace move send tab " + clean_name;
    mv.last_used_ms = std::max<int64_t>(0, workspace.last_active_ms);
    if (AddItem(std::move(mv))) {
      ++added;
    }
  }

  return added;
}

size_t CommandPaletteModel::AddContainer(const ContainerInput& container) {
  const std::string clean_id = CleanId(container.container_id);
  const std::string clean_name = SanitizePaletteText(container.name, 64);
  if (clean_id.empty() || clean_name.empty()) {
    return 0;
  }

  size_t added = 0;
  {
    PaletteItem open_item;
    open_item.id = "container:open:" + clean_id;
    open_item.kind = ItemKind::kContainerOpen;
    open_item.target_id = clean_id;
    open_item.title = "Open in " + clean_name;
    open_item.subtitle = "Cookie container";
    open_item.keywords = "container cookie isolated open " + clean_name;
    open_item.last_used_ms = std::max<int64_t>(0, container.last_used_ms);
    if (AddItem(std::move(open_item))) {
      ++added;
    }
  }

  if (!container.is_default) {
    PaletteItem clear_item;
    clear_item.id = "container:clear:" + clean_id;
    clear_item.kind = ItemKind::kContainerClearCookies;
    clear_item.target_id = clean_id;
    clear_item.title = "Clear " + clean_name + " cookies";
    clear_item.subtitle = "Clear isolated container site data";
    clear_item.keywords =
        "container clear cookies site data wipe " + clean_name;
    clear_item.last_used_ms = std::max<int64_t>(0, container.last_used_ms);
    if (AddItem(std::move(clear_item))) {
      ++added;
    }
  }

  return added;
}

bool CommandPaletteModel::AddSaveSessionAction(bool is_off_the_record) {
  if (is_off_the_record) {
    return false;
  }
  PaletteItem item;
  item.id = "session:save";
  item.kind = ItemKind::kSessionSave;
  item.target_id.clear();
  item.title = "Save current session as snapshot...";
  item.subtitle = "Save open windows and tabs (or type > save session <name>)";
  item.keywords = "save session snapshot windows tabs named backup store";
  return AddItem(std::move(item));
}

size_t CommandPaletteModel::AddSavedSession(const SavedSessionInput& session,
                                            bool is_off_the_record) {
  if (is_off_the_record || session.window_count == 0 ||
      session.tab_count == 0) {
    return 0;
  }
  const std::string clean_id = CleanId(session.session_id);
  const std::string clean_name = SanitizePaletteText(
      session.name, boring::session_guard::kMaxNamedSessionNameBytes);
  if (clean_id.empty() || clean_name.empty()) {
    return 0;
  }

  const std::string summary =
      FormatWindowTabSummary(session.window_count, session.tab_count);
  const int64_t ts = std::max<int64_t>(0, session.updated_at_ms);

  size_t added = 0;
  {
    PaletteItem restore;
    restore.id = "session:restore:" + clean_id;
    restore.kind = ItemKind::kSessionRestore;
    restore.target_id = clean_id;
    restore.title = "Restore session: " + clean_name + " (" + summary + ")";
    restore.subtitle = "Open saved multi-window session snapshot";
    restore.keywords = "restore session open snapshot named " + clean_name;
    restore.last_used_ms = ts;
    if (AddItem(std::move(restore))) {
      ++added;
    }
  }
  {
    PaletteItem del;
    del.id = "session:delete:" + clean_id;
    del.kind = ItemKind::kSessionDelete;
    del.target_id = clean_id;
    del.title = "Delete session: " + clean_name;
    del.subtitle = "Remove saved session snapshot (" + summary + ")";
    del.keywords = "delete remove session snapshot named " + clean_name;
    del.last_used_ms = ts;
    if (AddItem(std::move(del))) {
      ++added;
    }
  }
  return added;
}

size_t CommandPaletteModel::AddNamedSession(
    const boring::session_guard::NamedSession& session,
    bool is_off_the_record) {
  if (is_off_the_record) {
    return 0;
  }
  SavedSessionInput input;
  input.session_id = session.id;
  input.name = session.name;
  input.window_count = session.WindowCount();
  input.tab_count = session.TabCount();
  input.updated_at_ms =
      session.updated_at_ms > 0 ? session.updated_at_ms : session.created_at_ms;
  return AddSavedSession(input, /*is_off_the_record=*/false);
}

void CommandPaletteModel::ClearSavedSessions() {
  std::erase_if(items_, [](const PaletteItem& item) {
    return item.kind == ItemKind::kSessionRestore ||
           item.kind == ItemKind::kSessionDelete;
  });
}

size_t CommandPaletteModel::ReplaceSavedSessions(
    std::span<const boring::session_guard::NamedSession> sessions,
    bool is_off_the_record) {
  ClearSavedSessions();
  if (is_off_the_record) {
    return 0;
  }
  size_t added = 0;
  for (const boring::session_guard::NamedSession& session : sessions) {
    added += AddNamedSession(session, /*is_off_the_record=*/false);
  }
  return added;
}

bool CommandPaletteModel::AddPanicLockdownAction() {
  PaletteItem item;
  item.id = "safety:panic_lockdown";
  item.kind = ItemKind::kPanicLockdown;
  item.target_id = "panic_lockdown";
  item.title = "Panic / Lockdown Mode";
  item.subtitle =
      "Drop fullscreen, mute tabs, clear clipboard, and forget session";
  item.keywords =
      "panic lockdown emergency scam mute fullscreen clipboard forget lock";
  return AddItem(std::move(item));
}

bool CommandPaletteModel::AddFamilySafetyAuditAction() {
  PaletteItem item;
  item.id = "safety:family_audit";
  item.kind = ItemKind::kFamilySafetyAudit;
  item.target_id = "family_safety_audit";
  item.title = "Copy Family Safety Audit";
  item.subtitle = "Copy zero-PII Markdown safety summary to clipboard";
  item.keywords =
      "safety audit family audit export report summary markdown checklist";
  return AddItem(std::move(item));
}

size_t CommandPaletteModel::AddSafetyActions() {
  size_t added = 0;
  if (AddPanicLockdownAction()) {
    ++added;
  }
  if (AddFamilySafetyAuditAction()) {
    ++added;
  }
  return added;
}

bool CommandPaletteModel::AddItem(PaletteItem item) {
  item.id = CleanId(item.id);
  if (item.id.empty()) {
    return false;
  }

  item.target_id = CleanId(item.target_id);
  item.host = ExtractSafeDisplayHost(item.host);
  item.title = SanitizePaletteText(item.title, kMaxTitleLength);
  if (item.title.empty()) {
    return false;
  }
  item.subtitle = SanitizePaletteText(item.subtitle, kMaxSubtitleLength);
  item.keywords = SanitizePaletteText(item.keywords, kMaxKeywordsLength);
  item.shortcut_hint =
      SanitizePaletteText(item.shortcut_hint, kMaxShortcutLength);
  item.memory_badge =
      SanitizePaletteText(item.memory_badge, kMaxMemoryBadgeLength);
  if (item.visit_count < 0) {
    item.visit_count = 0;
  }
  if (item.last_used_ms < 0) {
    item.last_used_ms = 0;
  }

  for (PaletteItem& existing : items_) {
    if (existing.id == item.id) {
      existing = std::move(item);
      return true;
    }
  }

  if (items_.size() >= kMaxIndexedItems) {
    return false;
  }
  items_.push_back(std::move(item));
  return true;
}

const PaletteItem* CommandPaletteModel::FindById(
    std::string_view item_id) const {
  for (const PaletteItem& item : items_) {
    if (item.id == item_id) {
      return &item;
    }
  }
  return nullptr;
}

bool CommandPaletteModel::RecordActivation(std::string_view item_id,
                                           int64_t now_ms) {
  const int64_t ts = std::max<int64_t>(0, now_ms);
  for (PaletteItem& item : items_) {
    if (item.id == item_id) {
      if (ts > item.last_used_ms) {
        item.last_used_ms = ts;
      }
      return true;
    }
  }
  return false;
}

SearchResponse CommandPaletteModel::Search(std::string_view raw_query,
                                           const SearchOptions& options) const {
  SearchResponse response;
  response.parsed_query = ParseQuery(raw_query);
  response.total_indexed = items_.size();

  const size_t limit = std::clamp<size_t>(
      options.max_results == 0 ? kDefaultResultLimit : options.max_results, 1,
      kMaxResultLimit);

  int64_t max_indexed_ts = 0;
  for (const PaletteItem& item : items_) {
    if (item.last_used_ms > max_indexed_ts) {
      max_indexed_ts = item.last_used_ms;
    }
  }

  struct RankedEntry {
    const PaletteItem* item = nullptr;
    int score = 0;
    MatchTier tier = MatchTier::kNone;
    int kind_priority = 0;
    std::string lower_title;
    std::vector<size_t> matched_title_indices;
  };

  std::vector<RankedEntry> candidates;
  candidates.reserve(items_.size() + 1);
  std::optional<PaletteItem> dynamic_save_item;

  const std::string_view effective_query = response.parsed_query.query;
  const FilterScope scope = response.parsed_query.scope;

  if (scope == FilterScope::kAll || scope == FilterScope::kActions) {
    const PaletteItem* save_base = FindById("session:save");
    if (save_base && save_base->kind == ItemKind::kSessionSave) {
      if (const std::optional<std::string> typed_name =
              ParseSaveSessionCommandName(raw_query);
          typed_name.has_value()) {
        PaletteItem dyn = *save_base;
        dyn.target_id = CleanId(*typed_name);
        dyn.title = SanitizePaletteText(
            "Save current session as \"" + *typed_name + "\"", kMaxTitleLength);
        dyn.subtitle = "Save open windows and tabs as named session snapshot";
        dynamic_save_item = std::move(dyn);
      }
    }
  }

  for (const PaletteItem& item : items_) {
    if (!KindMatchesScope(item.kind, scope)) {
      continue;
    }
    if (dynamic_save_item.has_value() && item.id == "session:save") {
      continue;
    }

    const int recency =
        ComputeRecencyBoost(item.last_used_ms, options.now_ms, max_indexed_ts);
    const int visit_boost =
        item.kind == ItemKind::kHistory ? ComputeVisitBoost(item.visit_count)
                                        : 0;
    const int kind_prio = KindBasePriority(item.kind);

    if (effective_query.empty()) {
      RankedEntry entry;
      entry.item = &item;
      entry.score = kind_prio + recency + visit_boost;
      entry.tier = MatchTier::kNone;
      entry.kind_priority = kind_prio;
      entry.lower_title = ToLowerAscii(item.title);
      candidates.push_back(std::move(entry));
      continue;
    }

    ItemEval eval = EvaluateItemAgainstQuery(effective_query, item);
    if (!eval.matched) {
      continue;
    }

    RankedEntry entry;
    entry.item = &item;
    entry.score = eval.score + recency + visit_boost;
    entry.tier = eval.tier;
    entry.kind_priority = kind_prio;
    entry.lower_title = ToLowerAscii(item.title);
    entry.matched_title_indices = std::move(eval.matched_title_indices);
    candidates.push_back(std::move(entry));
  }

  if (dynamic_save_item.has_value()) {
    RankedEntry dyn_entry;
    dyn_entry.item = &*dynamic_save_item;
    dyn_entry.score = 2000;
    dyn_entry.tier = MatchTier::kExact;
    dyn_entry.kind_priority = KindBasePriority(ItemKind::kSessionSave);
    dyn_entry.lower_title = ToLowerAscii(dynamic_save_item->title);
    candidates.push_back(std::move(dyn_entry));
  }

  response.total_matches = candidates.size();

  // Deterministic strict total order comparator.
  std::sort(candidates.begin(), candidates.end(),
            [](const RankedEntry& a, const RankedEntry& b) {
              if (a.score != b.score) {
                return a.score > b.score;
              }
              if (a.tier != b.tier) {
                return static_cast<int>(a.tier) > static_cast<int>(b.tier);
              }
              if (a.item->last_used_ms != b.item->last_used_ms) {
                return a.item->last_used_ms > b.item->last_used_ms;
              }
              if (a.kind_priority != b.kind_priority) {
                return a.kind_priority > b.kind_priority;
              }
              if (a.lower_title != b.lower_title) {
                return a.lower_title < b.lower_title;
              }
              return a.item->id < b.item->id;
            });

  const size_t emit_count = std::min(candidates.size(), limit);
  response.results.reserve(emit_count);
  for (size_t i = 0; i < emit_count; ++i) {
    SearchResult out;
    out.item = *candidates[i].item;
    out.score = candidates[i].score;
    out.match_tier = candidates[i].tier;
    out.matched_title_indices = std::move(candidates[i].matched_title_indices);
    response.results.push_back(std::move(out));
  }
  return response;
}

bool CommandPaletteModel::CheckInvariants(std::string* error_out) const {
  auto fail = [&](std::string msg) {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (items_.size() > kMaxIndexedItems) {
    return fail("indexed item count exceeds kMaxIndexedItems");
  }

  std::set<std::string_view> seen_ids;
  for (const PaletteItem& item : items_) {
    if (item.id.empty() || item.id.size() > kMaxIdLength) {
      return fail("item has empty or oversized id");
    }
    if (!seen_ids.insert(item.id).second) {
      return fail("duplicate item id: " + item.id);
    }
    if (item.title.empty() || item.title.size() > kMaxTitleLength) {
      return fail("item has empty or oversized title: " + item.id);
    }
    if (item.subtitle.size() > kMaxSubtitleLength) {
      return fail("item has oversized subtitle: " + item.id);
    }
    if (item.host.size() > kMaxHostLength) {
      return fail("item has oversized host: " + item.id);
    }
    if (item.keywords.size() > kMaxKeywordsLength) {
      return fail("item has oversized keywords: " + item.id);
    }
    if (item.shortcut_hint.size() > kMaxShortcutLength) {
      return fail("item has oversized shortcut_hint: " + item.id);
    }
    if (item.memory_badge.size() > kMaxMemoryBadgeLength) {
      return fail("item has oversized memory_badge: " + item.id);
    }
    if (item.visit_count < 0) {
      return fail("item has negative visit_count: " + item.id);
    }
    if (item.last_used_ms < 0) {
      return fail("item has negative last_used_ms: " + item.id);
    }
    if (!item.host.empty() && item.host.find('@') != std::string::npos) {
      return fail("item host contains '@': " + item.id);
    }
    if (ContainsCredentialedUrl(item.title) ||
        ContainsCredentialedUrl(item.subtitle) ||
        ContainsCredentialedUrl(item.host) ||
        ContainsCredentialedUrl(item.keywords) ||
        ContainsCredentialedUrl(item.memory_badge) ||
        ContainsCredentialedUrl(item.target_id)) {
      return fail("item exposes credentialed URL: " + item.id);
    }
    if (item.kind == ItemKind::kOpenTab && item.tab_id == kInvalidTabId) {
      return fail("open tab item missing valid tab_id: " + item.id);
    }
    if (item.kind == ItemKind::kHistory && item.host.empty()) {
      return fail("history item missing safe display host: " + item.id);
    }
  }
  return true;
}

}  // namespace boring::command_palette
