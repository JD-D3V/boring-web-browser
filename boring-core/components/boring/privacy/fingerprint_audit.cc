// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/fingerprint_audit.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

namespace boring::privacy {

namespace {

constexpr int32_t kUniformHardwareConcurrency = 8;
constexpr int32_t kUniformMaxTouchPoints = 0;
constexpr int kMaxJsonNestingDepth = 8;

struct ScreenBucket {
  int32_t width;
  int32_t height;
};

constexpr std::array<ScreenBucket, 6> kUniformScreenBuckets = {{
    {1366, 768},
    {1536, 864},
    {1600, 900},
    {1920, 1080},
    {2560, 1440},
    {3840, 2160},
}};

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(AsciiLower(c));
  }
  return out;
}

std::string_view TrimAscii(std::string_view s) {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' ||
          s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
          s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

bool ContainsAsciiCaseInsensitive(std::string_view haystack,
                                  std::string_view needle) {
  if (needle.empty() || haystack.size() < needle.size()) {
    return false;
  }
  for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
    bool match = true;
    for (size_t j = 0; j < needle.size(); ++j) {
      if (AsciiLower(haystack[i + j]) != AsciiLower(needle[j])) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

// Strips ASCII control bytes, em dashes, and bounds length for safe inclusion
// in JSON/Markdown/UI output.
std::string SanitizeProbeText(std::string_view raw,
                              size_t max_len = kMaxAuditFieldLength) {
  std::string out;
  out.reserve(std::min(raw.size(), max_len));
  bool prev_space = true;
  for (size_t i = 0; i < raw.size() && out.size() < max_len; ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    // Replace UTF-8 em dash (E2 80 94) with ASCII hyphen-minus.
    if (c == 0xE2u && i + 2u < raw.size() &&
        static_cast<unsigned char>(raw[i + 1u]) == 0x80u &&
        static_cast<unsigned char>(raw[i + 2u]) == 0x94u) {
      out.push_back('-');
      prev_space = false;
      i += 2u;
      continue;
    }
    if (c < 0x20u || c == 0x7Fu) {
      if (!prev_space && out.size() < max_len) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (c == ' ') {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    out.push_back(static_cast<char>(c));
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

bool IsHexDigit(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

int HexValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

bool HasGpuHardwareToken(std::string_view text) {
  constexpr std::string_view kHardwareTokens[] = {
      "nvidia",      "geforce",   "rtx",       "gtx",         "quadro",
      "amd",         "radeon",    "rx ",       "intel(r)",    "uhd graphics",
      "iris",        "hd graphics", "apple m", "apple gpu",   "adreno",
      "mali-",       "powervr",   "direct3d",  "vulkan",      "metal",
      "mesa",        "llvmpipe",  "swiftshader", "d3d11",     "d3d12",
      "opengl",      "arc(",      "vega",      "navi",
  };
  for (std::string_view tok : kHardwareTokens) {
    if (ContainsAsciiCaseInsensitive(text, tok)) {
      return true;
    }
  }
  return false;
}

bool IsGenericWebGlVendor(std::string_view vendor) {
  const std::string lower = ToLowerAscii(TrimAscii(vendor));
  if (lower.empty() || lower == "google inc." || lower == "google inc" ||
      lower == "generic" || lower == "mozilla" || lower == "webkit") {
    return true;
  }
  return false;
}

bool IsGenericWebGlRenderer(std::string_view renderer) {
  const std::string lower = ToLowerAscii(TrimAscii(renderer));
  if (lower.empty() || lower == "angle (generic)" || lower == "generic" ||
      lower == "webkit webgl" || lower == "mozilla") {
    return true;
  }
  return false;
}

std::string EscapeJsonString(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 8u);
  out.push_back('"');
  static constexpr char kHex[] = "0123456789abcdef";
  for (unsigned char c : input) {
    switch (c) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (c < 0x20u) {
          out.append("\\u00");
          out.push_back(kHex[(c >> 4u) & 0x0Fu]);
          out.push_back(kHex[c & 0x0Fu]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

// Escape Markdown table cell delimiters cleanly without em dashes.
std::string EscapeMarkdownCell(std::string_view input) {
  std::string clean = SanitizeProbeText(input, 256u);
  std::string out;
  out.reserve(clean.size());
  for (char c : clean) {
    if (c == '|') {
      out.append("\\|");
    } else if (c == '`') {
      out.push_back('\'');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string SanitizeProviderId(std::string_view raw) {
  const std::string lower = ToLowerAscii(TrimAscii(raw));
  if (lower == "quad9" || lower == "cloudflare" || lower == "mullvad" ||
      lower == "custom") {
    return lower;
  }
  return {};
}

// Minimal, strictly bounded, non-throwing recursive-descent JSON parser for
// flat key/value ProbeSnapshot objects. Zero regex engine, zero exceptions.
class BoundedJsonReader {
 public:
  explicit BoundedJsonReader(std::string_view src) : src_(src) {}

  bool ParseSnapshot(ProbeSnapshot* out) {
    SkipWs();
    if (!Consume('{')) {
      return false;
    }
    SkipWs();
    if (Consume('}')) {
      SkipWs();
      return pos_ == src_.size();
    }

    size_t field_count = 0u;
    constexpr size_t kMaxFields = 64u;
    while (pos_ < src_.size()) {
      if (++field_count > kMaxFields) {
        return false;
      }
      SkipWs();
      std::string key;
      if (!ParseString(&key, 64u)) {
        return false;
      }
      SkipWs();
      if (!Consume(':')) {
        return false;
      }
      SkipWs();
      if (!ParseKeyValue(key, out)) {
        return false;
      }
      SkipWs();
      if (Consume('}')) {
        SkipWs();
        return pos_ == src_.size();
      }
      if (!Consume(',')) {
        return false;
      }
    }
    return false;
  }

 private:
  void SkipWs() {
    while (pos_ < src_.size()) {
      const char c = src_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool Consume(char expected) {
    if (pos_ < src_.size() && src_[pos_] == expected) {
      ++pos_;
      return true;
    }
    return false;
  }

  bool ParseString(std::string* out, size_t max_chars) {
    if (!Consume('"')) {
      return false;
    }
    out->clear();
    while (pos_ < src_.size()) {
      const unsigned char c = static_cast<unsigned char>(src_[pos_++]);
      if (c == '"') {
        return true;
      }
      if (c < 0x20u) {
        return false;
      }
      if (c == '\\') {
        if (pos_ >= src_.size()) {
          return false;
        }
        const char esc = src_[pos_++];
        char decoded = '\0';
        switch (esc) {
          case '"':
            decoded = '"';
            break;
          case '\\':
            decoded = '\\';
            break;
          case '/':
            decoded = '/';
            break;
          case 'b':
            decoded = ' ';
            break;
          case 'f':
            decoded = ' ';
            break;
          case 'n':
            decoded = ' ';
            break;
          case 'r':
            decoded = ' ';
            break;
          case 't':
            decoded = ' ';
            break;
          case 'u': {
            if (pos_ + 4u > src_.size()) {
              return false;
            }
            uint32_t code = 0u;
            for (size_t i = 0; i < 4u; ++i) {
              const int hv = HexValue(src_[pos_++]);
              if (hv < 0) {
                return false;
              }
              code = (code << 4u) | static_cast<uint32_t>(hv);
            }
            if (code >= 0x20u && code < 0x7Fu) {
              decoded = static_cast<char>(code);
            } else {
              decoded = ' ';
            }
            break;
          }
          default:
            return false;
        }
        if (out->size() < max_chars) {
          out->push_back(decoded);
        }
      } else {
        if (out->size() < max_chars) {
          out->push_back(static_cast<char>(c));
        }
      }
    }
    return false;
  }

  bool ParseBool(bool* out) {
    if (src_.substr(pos_).starts_with("true")) {
      pos_ += 4u;
      *out = true;
      return true;
    }
    if (src_.substr(pos_).starts_with("false")) {
      pos_ += 5u;
      *out = false;
      return true;
    }
    return false;
  }

  bool ParseInt32(int32_t* out) {
    const size_t start = pos_;
    bool neg = false;
    if (pos_ < src_.size() && src_[pos_] == '-') {
      neg = true;
      ++pos_;
    }
    if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
      pos_ = start;
      return false;
    }
    int64_t val = 0;
    if (src_[pos_] == '0') {
      ++pos_;
    } else {
      while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
        if (val < 100000000LL) {
          val = val * 10 + (src_[pos_] - '0');
        }
        ++pos_;
      }
    }
    // Reject fractional or exponent syntax for integer fields unless valid JSON
    // number (truncate fractional part cleanly if present, reject malformed).
    if (pos_ < src_.size() && src_[pos_] == '.') {
      ++pos_;
      if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
        return false;
      }
      while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
      return false;
    }
    if (neg) {
      val = -val;
    }
    val = std::clamp<int64_t>(val, -1, 100000);
    *out = static_cast<int32_t>(val);
    return true;
  }

  bool ParseNull() {
    if (src_.substr(pos_).starts_with("null")) {
      pos_ += 4u;
      return true;
    }
    return false;
  }

  bool SkipUnknownValue(int depth) {
    if (depth > kMaxJsonNestingDepth || pos_ >= src_.size()) {
      return false;
    }
    SkipWs();
    if (pos_ >= src_.size()) {
      return false;
    }
    const char c = src_[pos_];
    if (c == '"') {
      std::string ignored;
      return ParseString(&ignored, 256u);
    }
    if (c == 't' || c == 'f') {
      bool b = false;
      return ParseBool(&b);
    }
    if (c == 'n') {
      return ParseNull();
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      if (src_[pos_] == '-') {
        ++pos_;
      }
      if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
        return false;
      }
      if (src_[pos_] == '0') {
        ++pos_;
      } else {
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
          ++pos_;
        }
      }
      if (pos_ < src_.size() && src_[pos_] == '.') {
        ++pos_;
        if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
          return false;
        }
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
          ++pos_;
        }
      }
      if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
        ++pos_;
        if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) {
          ++pos_;
        }
        if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
          return false;
        }
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
          ++pos_;
        }
      }
      return true;
    }
    if (c == '[') {
      ++pos_;
      SkipWs();
      if (Consume(']')) {
        return true;
      }
      size_t elems = 0u;
      while (pos_ < src_.size()) {
        if (++elems > 128u || !SkipUnknownValue(depth + 1)) {
          return false;
        }
        SkipWs();
        if (Consume(']')) {
          return true;
        }
        if (!Consume(',')) {
          return false;
        }
      }
      return false;
    }
    if (c == '{') {
      ++pos_;
      SkipWs();
      if (Consume('}')) {
        return true;
      }
      size_t fields = 0u;
      while (pos_ < src_.size()) {
        if (++fields > 64u) {
          return false;
        }
        SkipWs();
        std::string ignored_key;
        if (!ParseString(&ignored_key, 64u)) {
          return false;
        }
        SkipWs();
        if (!Consume(':')) {
          return false;
        }
        if (!SkipUnknownValue(depth + 1)) {
          return false;
        }
        SkipWs();
        if (Consume('}')) {
          return true;
        }
        if (!Consume(',')) {
          return false;
        }
      }
      return false;
    }
    return false;
  }

  bool ParseBoolOrNull(bool* dst) {
    if (ParseNull()) {
      return true;
    }
    return ParseBool(dst);
  }

  bool ParseIntOrNull(int32_t* dst) {
    if (ParseNull()) {
      return true;
    }
    return ParseInt32(dst);
  }

  bool ParseStringOrNull(std::string* dst) {
    if (ParseNull()) {
      dst->clear();
      return true;
    }
    std::string raw;
    if (!ParseString(&raw, kMaxAuditFieldLength * 2u)) {
      return false;
    }
    *dst = SanitizeProbeText(raw, kMaxAuditFieldLength);
    return true;
  }

  bool ParseKeyValue(std::string_view key, ProbeSnapshot* out) {
    if (key == "canvasAvailable") {
      return ParseBoolOrNull(&out->canvas_available);
    }
    if (key == "canvasProbeRan") {
      return ParseBoolOrNull(&out->canvas_probe_ran);
    }
    if (key == "canvasReadbackBlocked") {
      return ParseBoolOrNull(&out->canvas_readback_blocked);
    }
    if (key == "canvasNoiseDetected") {
      return ParseBoolOrNull(&out->canvas_noise_detected);
    }
    if (key == "webglAvailable") {
      return ParseBoolOrNull(&out->webgl_available);
    }
    if (key == "webglProbeRan") {
      return ParseBoolOrNull(&out->webgl_probe_ran);
    }
    if (key == "webglVendor") {
      return ParseStringOrNull(&out->webgl_vendor);
    }
    if (key == "webglRenderer") {
      return ParseStringOrNull(&out->webgl_renderer);
    }
    if (key == "webgpuAvailable") {
      return ParseBoolOrNull(&out->webgpu_available);
    }
    if (key == "webgpuInfoResolved") {
      return ParseBoolOrNull(&out->webgpu_info_resolved);
    }
    if (key == "webgpuVendor") {
      return ParseStringOrNull(&out->webgpu_vendor);
    }
    if (key == "webgpuArchitecture") {
      return ParseStringOrNull(&out->webgpu_architecture);
    }
    if (key == "audioAvailable") {
      return ParseBoolOrNull(&out->audio_available);
    }
    if (key == "audioProbeRan") {
      return ParseBoolOrNull(&out->audio_probe_ran);
    }
    if (key == "audioNoiseDetected") {
      return ParseBoolOrNull(&out->audio_noise_detected);
    }
    if (key == "fontProbeRan") {
      return ParseBoolOrNull(&out->font_probe_ran);
    }
    if (key == "fontMeasureNoiseDetected") {
      return ParseBoolOrNull(&out->font_measure_noise_detected);
    }
    if (key == "localFontAccessExposed") {
      return ParseBoolOrNull(&out->local_font_access_exposed);
    }
    if (key == "distinctFontMetricCount") {
      return ParseIntOrNull(&out->distinct_font_metric_count);
    }
    if (key == "hardwareProbeRan") {
      return ParseBoolOrNull(&out->hardware_probe_ran);
    }
    if (key == "hardwareConcurrency") {
      return ParseIntOrNull(&out->hardware_concurrency);
    }
    if (key == "maxTouchPoints") {
      return ParseIntOrNull(&out->max_touch_points);
    }
    if (key == "screenWidth") {
      return ParseIntOrNull(&out->screen_width);
    }
    if (key == "screenHeight") {
      return ParseIntOrNull(&out->screen_height);
    }
    if (key == "screenAvailWidth") {
      return ParseIntOrNull(&out->screen_avail_width);
    }
    if (key == "screenAvailHeight") {
      return ParseIntOrNull(&out->screen_avail_height);
    }
    if (key == "screenColorDepth") {
      return ParseIntOrNull(&out->screen_color_depth);
    }
    if (key == "webrtcProbeRan") {
      return ParseBoolOrNull(&out->webrtc_probe_ran);
    }
    if (key == "webrtcApiPresent") {
      return ParseBoolOrNull(&out->webrtc_api_present);
    }
    if (key == "webrtcLocalIpLeaked") {
      return ParseBoolOrNull(&out->webrtc_local_ip_leaked);
    }
    if (key == "refererProbeRan") {
      return ParseBoolOrNull(&out->referer_probe_ran);
    }
    if (key == "refererPresent") {
      return ParseBoolOrNull(&out->referer_present);
    }
    if (key == "refererCrossSiteHasPathOrQuery") {
      return ParseBoolOrNull(&out->referer_cross_site_has_path_or_query);
    }
    return SkipUnknownValue(1);
  }

  std::string_view src_;
  size_t pos_ = 0u;
};

AuditSurfaceResult MakeSurface(AuditSurfaceId id,
                               AuditStatus status,
                               bool probe_observed,
                               bool gpo_locked,
                               std::string detail) {
  AuditSurfaceResult r;
  r.id = id;
  r.status = status;
  r.probe_observed = probe_observed;
  r.gpo_locked = gpo_locked;
  r.key = std::string(AuditSurfaceIdToKey(id));
  r.label = std::string(AuditSurfaceIdToLabel(id));
  r.short_label = std::string(AuditSurfaceIdToShortLabel(id));
  r.detail = SanitizeProbeText(detail, 256u);
  return r;
}

}  // namespace

std::string SanitizeAuditHost(std::string_view raw_host_or_url) {
  std::string_view s = TrimAscii(raw_host_or_url);
  if (s.empty() || s.size() > kMaxUrlLength) {
    return {};
  }
  for (unsigned char c : s) {
    if (c <= 0x20u || c >= 0x7Fu) {
      return {};
    }
  }

  // Handle scheme if present: only allow http:// or https://.
  const size_t scheme_sep = s.find("://");
  if (scheme_sep != std::string_view::npos) {
    const std::string scheme = ToLowerAscii(s.substr(0u, scheme_sep));
    if (scheme != "http" && scheme != "https") {
      return {};
    }
    s.remove_prefix(scheme_sep + 3u);
  } else {
    // Reject non-URL schemes like "javascript:", "data:", "mailto:", "file:".
    const size_t first_colon = s.find(':');
    const size_t first_slash = s.find('/');
    if (first_colon != std::string_view::npos &&
        (first_slash == std::string_view::npos || first_colon < first_slash)) {
      // Allow bracketed IPv6 or host:port, reject scheme prefixes like "data:".
      if (s.front() != '[') {
        const std::string_view after_colon = s.substr(first_colon + 1u);
        const bool is_port_suffix =
            !after_colon.empty() &&
            std::all_of(after_colon.begin(), after_colon.end(),
                        [](char ch) { return ch >= '0' && ch <= '9'; });
        if (!is_port_suffix) {
          return {};
        }
      }
    }
  }

  // Strip path, query, fragment.
  const size_t cut = s.find_first_of("/?#\\");
  if (cut != std::string_view::npos) {
    s = s.substr(0u, cut);
  }

  // Strip userinfo/credentials (user:pass@host).
  const size_t at = s.rfind('@');
  if (at != std::string_view::npos) {
    s.remove_prefix(at + 1u);
  }
  if (s.empty()) {
    return {};
  }

  // Bracketed IPv6 literal: [2001:db8::1] or [::1]:8443.
  if (s.front() == '[') {
    const size_t close = s.find(']');
    if (close == std::string_view::npos || close <= 1u) {
      return {};
    }
    const std::string_view after = s.substr(close + 1u);
    if (!after.empty()) {
      if (after.front() != ':' || after.size() == 1u) {
        return {};
      }
      for (size_t i = 1u; i < after.size(); ++i) {
        if (after[i] < '0' || after[i] > '9') {
          return {};
        }
      }
    }
    std::string_view ipv6 = s.substr(1u, close - 1u);
    if (ipv6.size() > 64u || ipv6.find(':') == std::string_view::npos) {
      return {};
    }
    std::string out;
    out.reserve(ipv6.size());
    for (char c : ipv6) {
      if (IsHexDigit(c) || c == ':' || c == '.') {
        out.push_back(AsciiLower(c));
      } else {
        return {};
      }
    }
    return out;
  }

  // Strip optional :port on non-IPv6 host.
  const size_t colon = s.find(':');
  if (colon != std::string_view::npos) {
    const std::string_view port_str = s.substr(colon + 1u);
    if (port_str.empty() || port_str.size() > 5u) {
      return {};
    }
    uint32_t port = 0u;
    for (char c : port_str) {
      if (c < '0' || c > '9') {
        return {};
      }
      port = port * 10u + static_cast<uint32_t>(c - '0');
    }
    if (port == 0u || port > 65535u) {
      return {};
    }
    s = s.substr(0u, colon);
  }

  // Strip trailing root dot.
  while (!s.empty() && s.back() == '.') {
    s.remove_suffix(1);
  }
  if (s.empty() || s.size() > kMaxAuditHostLength) {
    return {};
  }

  // Validate RFC hostname labels (lowercase ASCII, digits, internal hyphens).
  std::string out;
  out.reserve(s.size());
  size_t label_len = 0u;
  char prev = '\0';
  for (size_t i = 0; i < s.size(); ++i) {
    const char c = AsciiLower(s[i]);
    if (c == '.') {
      if (label_len == 0u || label_len > 63u || prev == '-') {
        return {};
      }
      label_len = 0u;
      prev = '.';
      out.push_back('.');
      continue;
    }
    const bool ok =
        (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    if (!ok) {
      return {};
    }
    if (label_len == 0u && c == '-') {
      return {};
    }
    ++label_len;
    if (label_len > 63u) {
      return {};
    }
    prev = c;
    out.push_back(c);
  }
  if (label_len == 0u || prev == '-') {
    return {};
  }
  return out;
}

bool IsUniformScreenGeometry(int32_t width,
                             int32_t height,
                             int32_t avail_width,
                             int32_t avail_height) {
  if (width <= 0 || height <= 0 || avail_width != width ||
      avail_height != height) {
    return false;
  }
  for (const ScreenBucket& b : kUniformScreenBuckets) {
    if (b.width == width && b.height == height) {
      return true;
    }
  }
  return false;
}

bool IsNormalizedWebGlInfo(std::string_view vendor, std::string_view renderer) {
  if (HasGpuHardwareToken(vendor) || HasGpuHardwareToken(renderer)) {
    return false;
  }
  return IsGenericWebGlVendor(vendor) && IsGenericWebGlRenderer(renderer);
}

std::optional<ProbeSnapshot> ParseProbeSnapshotJson(std::string_view json) {
  if (json.empty() || json.size() > kMaxProbeJsonBytes) {
    return std::nullopt;
  }
  ProbeSnapshot snap;
  BoundedJsonReader reader(json);
  if (!reader.ParseSnapshot(&snap)) {
    return std::nullopt;
  }
  return snap;
}

AuditReport EvaluateFingerprintAudit(
    const AuditPostureInput& posture,
    const std::optional<ProbeSnapshot>& probe) {
  AuditReport report;
  report.schema_version = kAuditReportSchemaVersion;
  report.site_host = SanitizeAuditHost(posture.site_host);
  report.is_otr = posture.is_otr;
  report.has_probe_snapshot = probe.has_value();
  report.pending_bounce_count =
      posture.is_otr ? 0u : posture.pending_bounce_count;

  const bool fp_gpo_locked =
      (posture.gpo_locked_flags & kGpoLockFingerprintShield) != 0u;
  const bool js_gpo_locked =
      (posture.gpo_locked_flags & kGpoLockJavaScript) != 0u;
  const bool lna_gpo_locked =
      (posture.gpo_locked_flags & kGpoLockLocalNetwork) != 0u;
  const bool webrtc_gpo_locked = posture.webrtc_managed;
  const bool doh_gpo_locked = posture.doh_managed;
  report.has_gpo_locks = fp_gpo_locked || js_gpo_locked || lna_gpo_locked ||
                         webrtc_gpo_locked || doh_gpo_locked ||
                         posture.gpo_locked_flags != kGpoLockNone;

  const bool fp_active = posture.fingerprint_shield_global_enabled &&
                         !posture.fingerprint_allowlisted_for_site;
  const bool js_blocked = posture.js_blocked_for_site;

  report.surfaces.reserve(kAuditSurfaceCount);

  // 1. Canvas 2D readback noise
  {
    AuditStatus st = AuditStatus::kExposed;
    bool observed = false;
    std::string detail;
    if (js_blocked) {
      st = AuditStatus::kProtected;
      detail = "JavaScript is blocked on this site, preventing Canvas readback.";
    } else if (probe.has_value() && probe->canvas_probe_ran) {
      observed = true;
      if (!probe->canvas_available) {
        st = AuditStatus::kNotApplicable;
        detail = "Canvas 2D context is unavailable in this environment.";
      } else if (probe->canvas_readback_blocked ||
                 probe->canvas_noise_detected) {
        st = AuditStatus::kProtected;
        detail = probe->canvas_readback_blocked
                     ? "Canvas 2D readback blocked during local probe."
                     : "Canvas 2D readback perturbation observed locally.";
      } else if (fp_active) {
        st = AuditStatus::kCaution;
        detail =
            "Canvas noise flags are enabled, but repeated same-load readbacks "
            "were identical (per-session seed noise cannot be verified in one "
            "load).";
      } else {
        st = AuditStatus::kExposed;
        detail =
            "Canvas 2D readback returned unmodified deterministic pixels.";
      }
    } else if (fp_active) {
      st = AuditStatus::kProtected;
      detail =
          "Canvas image-data and measureText noise flags are active for this "
          "site.";
    } else {
      st = AuditStatus::kExposed;
      detail = posture.fingerprint_allowlisted_for_site
                   ? "Fingerprint Shield is paused for this site."
                   : "Fingerprint Shield is turned off globally.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kCanvas2dNoise, st,
                                          observed,
                                          fp_gpo_locked || js_gpo_locked,
                                          std::move(detail)));
  }

  // 2. WebGL vendor/renderer normalization
  {
    AuditStatus st = AuditStatus::kExposed;
    bool observed = false;
    std::string detail;
    if (js_blocked) {
      st = AuditStatus::kProtected;
      detail =
          "JavaScript is blocked on this site, preventing WebGL probing.";
    } else if (probe.has_value() && probe->webgl_probe_ran) {
      observed = true;
      if (!probe->webgl_available) {
        st = AuditStatus::kNotApplicable;
        detail = "WebGL context is unavailable in this environment.";
      } else if (IsNormalizedWebGlInfo(probe->webgl_vendor,
                                       probe->webgl_renderer)) {
        st = AuditStatus::kProtected;
        detail = "WebGL reports generic vendor and renderer strings.";
      } else if (!HasGpuHardwareToken(probe->webgl_renderer) &&
                 (IsGenericWebGlVendor(probe->webgl_vendor) ||
                  IsGenericWebGlRenderer(probe->webgl_renderer))) {
        st = AuditStatus::kCaution;
        detail = "WebGL metadata is only partially normalized.";
      } else {
        st = AuditStatus::kExposed;
        detail = "WebGL exposes concrete GPU vendor or renderer details.";
      }
    } else if (fp_active) {
      st = AuditStatus::kProtected;
      detail =
          "WebGL debug info is normalized to Google Inc. / ANGLE (generic).";
    } else {
      st = AuditStatus::kExposed;
      detail = posture.fingerprint_allowlisted_for_site
                   ? "WebGL GPU string normalization is paused for this site."
                   : "WebGL GPU string normalization is off globally.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kWebGlInfo, st,
                                          observed,
                                          fp_gpo_locked || js_gpo_locked,
                                          std::move(detail)));
  }

  // 3. WebGPU adapter normalization
  {
    AuditStatus st = AuditStatus::kExposed;
    bool observed = false;
    std::string detail;
    if (js_blocked) {
      st = AuditStatus::kProtected;
      detail =
          "JavaScript is blocked on this site, preventing WebGPU adapter "
          "inspection.";
    } else if (probe.has_value() && probe->webgpu_info_resolved) {
      observed = true;
      if (!probe->webgpu_available) {
        st = AuditStatus::kNotApplicable;
        detail = "WebGPU adapter API is unavailable in this environment.";
      } else if (probe->webgpu_vendor.empty() &&
                 probe->webgpu_architecture.empty()) {
        st = AuditStatus::kProtected;
        detail = "WebGPU adapter vendor and architecture are blanked.";
      } else {
        st = AuditStatus::kExposed;
        detail =
            "WebGPU adapter info exposes non-empty vendor or architecture.";
      }
    } else if (probe.has_value() && !probe->webgpu_available &&
               (probe->canvas_probe_ran || probe->webgl_probe_ran ||
                probe->hardware_probe_ran)) {
      observed = true;
      st = AuditStatus::kNotApplicable;
      detail = "WebGPU API is not exposed in this environment.";
    } else if (fp_active) {
      st = AuditStatus::kProtected;
      detail =
          "WebGPU adapter vendor and architecture strings are blanked while "
          "Fingerprint Shield is on.";
    } else {
      st = AuditStatus::kExposed;
      detail = posture.fingerprint_allowlisted_for_site
                   ? "WebGPU adapter blanking is paused for this site."
                   : "WebGPU adapter blanking is off globally.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kWebGpuAdapter, st,
                                          observed,
                                          fp_gpo_locked || js_gpo_locked,
                                          std::move(detail)));
  }

  // 4. AudioContext offline noise (strictly honest: never falsely claims
  //    kProtected unless audio noise is actually active or verified, or JS
  //    is blocked).
  {
    AuditStatus st = AuditStatus::kCaution;
    bool observed = false;
    std::string detail;
    if (js_blocked) {
      st = AuditStatus::kProtected;
      detail =
          "JavaScript is blocked on this site, preventing OfflineAudioContext "
          "probing.";
    } else if (probe.has_value() && probe->audio_probe_ran) {
      observed = true;
      if (!probe->audio_available) {
        st = AuditStatus::kNotApplicable;
        detail = "AudioContext API is unavailable in this environment.";
      } else if (probe->audio_noise_detected) {
        st = AuditStatus::kProtected;
        detail = "OfflineAudioContext readback perturbation verified locally.";
      } else if (posture.audio_noise_enabled || fp_active) {
        st = AuditStatus::kCaution;
        detail =
            "OfflineAudioContext rendered identical samples; audio DSP "
            "readback is not independently randomized.";
      } else {
        st = AuditStatus::kExposed;
        detail =
            "OfflineAudioContext is unhardened and Fingerprint Shield is off.";
      }
    } else if (posture.audio_noise_enabled && fp_active) {
      st = AuditStatus::kProtected;
      detail = "OfflineAudioContext readback noise is enabled.";
    } else if (fp_active) {
      st = AuditStatus::kCaution;
      detail =
          "Core fingerprint shield is on, but OfflineAudioContext DSP output "
          "is not independently randomized (block JS on untrusted sites for "
          "strict isolation).";
    } else {
      st = AuditStatus::kExposed;
      detail =
          "AudioContext surface is unhardened while Fingerprint Shield is off.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kAudioContextNoise,
                                          st, observed,
                                          fp_gpo_locked || js_gpo_locked,
                                          std::move(detail)));
  }

  // 5. Font enumeration surface
  {
    AuditStatus st = AuditStatus::kExposed;
    bool observed = false;
    std::string detail;
    if (js_blocked) {
      st = AuditStatus::kProtected;
      detail =
          "JavaScript is blocked on this site, preventing script-based font "
          "probing.";
    } else if (probe.has_value() && probe->font_probe_ran) {
      observed = true;
      if (probe->local_font_access_exposed) {
        st = fp_active ? AuditStatus::kCaution : AuditStatus::kExposed;
        detail =
            "Local Font Access API (queryLocalFonts) is exposed; grant "
            "permission only to trusted editors.";
      } else if (probe->font_measure_noise_detected) {
        st = AuditStatus::kProtected;
        detail =
            "Canvas measureText font-metric noise observed during local probe.";
      } else if (fp_active && probe->distinct_font_metric_count >= 0 &&
                 probe->distinct_font_metric_count <= 4) {
        st = AuditStatus::kProtected;
        detail =
            "Font measurement variance is bounded with measureText and "
            "ClientRects noise active.";
      } else if (fp_active) {
        st = AuditStatus::kCaution;
        detail =
            "measureText and ClientRects noise are active, but multiple "
            "distinct system font widths were measurable.";
      } else {
        st = AuditStatus::kExposed;
        detail =
            "Font metrics are unhardened while Fingerprint Shield is off.";
      }
    } else if (fp_active) {
      st = AuditStatus::kProtected;
      detail =
          "Canvas measureText and ClientRects noise flags mitigate metric "
          "font probing.";
    } else {
      st = AuditStatus::kExposed;
      detail = posture.fingerprint_allowlisted_for_site
                   ? "Font metric noise is paused for this site."
                   : "Font metric noise is off globally.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kFontEnumeration, st,
                                          observed,
                                          fp_gpo_locked || js_gpo_locked,
                                          std::move(detail)));
  }

  // 6. hardwareConcurrency / maxTouchPoints / Screen uniformity
  {
    AuditStatus st = AuditStatus::kExposed;
    bool observed = false;
    std::string detail;
    if (js_blocked) {
      st = AuditStatus::kProtected;
      detail =
          "JavaScript is blocked on this site, preventing navigator and screen "
          "reads.";
    } else if (probe.has_value() && probe->hardware_probe_ran) {
      observed = true;
      int checked = 0;
      int uniform = 0;
      if (probe->hardware_concurrency >= 0) {
        ++checked;
        if (probe->hardware_concurrency == kUniformHardwareConcurrency) {
          ++uniform;
        }
      }
      if (probe->max_touch_points >= 0) {
        ++checked;
        if (probe->max_touch_points == kUniformMaxTouchPoints) {
          ++uniform;
        }
      }
      if (probe->screen_width > 0 && probe->screen_height > 0) {
        ++checked;
        if (IsUniformScreenGeometry(probe->screen_width, probe->screen_height,
                                    probe->screen_avail_width,
                                    probe->screen_avail_height)) {
          ++uniform;
        }
      }
      if (checked == 0) {
        st = AuditStatus::kNotApplicable;
        detail =
            "Navigator hardware and screen metrics were absent in probe "
            "snapshot.";
      } else if (uniform == checked) {
        st = AuditStatus::kProtected;
        detail =
            "Uniform values verified: 8 cores, 0 touch points, and bucketed "
            "screen geometry with no taskbar height delta.";
      } else if (uniform > 0 && fp_active) {
        st = AuditStatus::kCaution;
        detail =
            "Some hardware or screen metrics are normalized, while others "
            "still expose real device dimensions or core/touch counts.";
      } else {
        st = AuditStatus::kExposed;
        detail =
            "Device core count, touch points, or exact screen/taskbar geometry "
            "is exposed.";
      }
    } else if (fp_active) {
      st = AuditStatus::kProtected;
      detail =
          "Uniform hardwareConcurrency (8), maxTouchPoints (0), and bucketed "
          "screen geometry are enforced.";
    } else {
      st = AuditStatus::kExposed;
      detail = posture.fingerprint_allowlisted_for_site
                   ? "Hardware and screen uniformity is paused for this site."
                   : "Hardware and screen uniformity is off globally.";
    }
    report.surfaces.push_back(MakeSurface(
        AuditSurfaceId::kHardwareScreenUniformity, st, observed,
        fp_gpo_locked || js_gpo_locked, std::move(detail)));
  }

  // 7. WebRTC RFC 1918 local-IP policy
  {
    AuditStatus st = AuditStatus::kCaution;
    const bool observed = probe.has_value() && probe->webrtc_probe_ran;
    std::string detail;
    const std::string policy = ToLowerAscii(TrimAscii(posture.webrtc_policy));

    if (observed && probe->webrtc_local_ip_leaked) {
      st = AuditStatus::kExposed;
      detail =
          "Local probe observed a private RFC 1918 or link-local WebRTC ICE "
          "candidate.";
    } else if (policy == "disable_non_proxied_udp") {
      st = AuditStatus::kProtected;
      detail =
          "WebRTC policy is disable_non_proxied_udp (blocks RFC 1918 local "
          "IPs and non-proxied UDP).";
    } else if (policy == "default_public_interface_only") {
      st = AuditStatus::kProtected;
      detail =
          "WebRTC policy is default_public_interface_only (hides RFC 1918 "
          "local network interfaces).";
    } else if (policy == "default_public_and_private_interfaces") {
      st = AuditStatus::kCaution;
      detail =
          "WebRTC policy allows the default private interface; switch to "
          "disable_non_proxied_udp or default_public_interface_only.";
    } else if (policy == "default") {
      st = AuditStatus::kExposed;
      detail =
          "WebRTC policy is default (may enumerate local RFC 1918 network "
          "addresses).";
    } else if (observed && !probe->webrtc_api_present) {
      st = AuditStatus::kNotApplicable;
      detail = "WebRTC API is not exposed in this environment.";
    } else {
      st = AuditStatus::kCaution;
      detail =
          "WebRTC IP policy is unspecified; confirm "
          "default_public_interface_only or disable_non_proxied_udp in "
          "Protection settings.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kWebRtcLocalIp, st,
                                          observed, webrtc_gpo_locked,
                                          std::move(detail)));
  }

  // 8. Cross-Site Referer trimming
  {
    AuditStatus st = AuditStatus::kExposed;
    const bool observed = probe.has_value() && probe->referer_probe_ran;
    std::string detail;
    if (observed && probe->referer_cross_site_has_path_or_query) {
      st = AuditStatus::kExposed;
      detail =
          "Document referrer contained a cross-site path or query string.";
    } else if (posture.referer_trimming_enabled) {
      st = AuditStatus::kProtected;
      switch (posture.referer_mode) {
        case RefererPolicyMode::kNeverSendReferer:
          detail = "Referer header is stripped on all navigations.";
          break;
        case RefererPolicyMode::kNoCrossSiteReferer:
          detail =
              "Cross-site Referer headers are stripped completely; same-site "
              "referers are sanitized.";
          break;
        case RefererPolicyMode::kStrictOriginCrossSite:
          detail =
              "Cross-site Referer is trimmed to origin only, tracker hops are "
              "stripped, and same-site tracking parameters are removed.";
          break;
      }
    } else {
      st = AuditStatus::kExposed;
      detail = "Cross-site Referer privacy trimming is disabled.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kCrossSiteReferer, st,
                                          observed, /*gpo_locked=*/false,
                                          std::move(detail)));
  }

  // 9. Local-Network-Access blocking
  {
    AuditStatus st = AuditStatus::kExposed;
    std::string detail;
    if (!posture.lna_blocking_enabled) {
      st = AuditStatus::kExposed;
      detail = "Local-Network-Access port-scan blocking is disabled.";
    } else if (posture.lna_allowlisted_for_site) {
      st = AuditStatus::kCaution;
      detail =
          "Local-Network-Access blocking is on globally, but this site is on "
          "your local network allowlist.";
    } else {
      st = AuditStatus::kProtected;
      detail =
          "Public websites are blocked from probing localhost, RFC 1918 LAN, "
          "and cloud metadata endpoints.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kLocalNetworkAccess,
                                          st, /*probe_observed=*/false,
                                          lna_gpo_locked, std::move(detail)));
  }

  // 10. Bounce-tracker & DoH posture
  {
    AuditStatus st = AuditStatus::kExposed;
    std::string detail;
    const std::string doh_mode = ToLowerAscii(TrimAscii(posture.doh_mode));
    const std::string provider = SanitizeProviderId(posture.doh_provider_id);
    const bool doh_secure = (doh_mode == "secure");
    const bool doh_auto = (doh_mode == "automatic");
    const bool bounce_on = posture.bounce_protection_enabled;

    if (bounce_on && doh_secure) {
      st = AuditStatus::kProtected;
      detail = "Bounce-tracker storage purge is active and Secure DNS is in "
               "strict secure mode";
      if (!provider.empty()) {
        detail += " (" + provider;
        if (posture.doh_filters_threats) {
          detail += ", threat-filtering";
        }
        detail += ")";
      }
      if (!posture.is_otr && report.pending_bounce_count > 0u) {
        detail += "; " + std::to_string(report.pending_bounce_count) +
                  " bounce tracker(s) queued for purge";
      }
      detail += ".";
    } else if (bounce_on || doh_secure || doh_auto) {
      st = AuditStatus::kCaution;
      if (!bounce_on && doh_secure) {
        detail =
            "Secure DNS is in strict mode, but bounce-tracker storage purge "
            "is off.";
      } else if (bounce_on && doh_auto) {
        detail =
            "Bounce-tracker purge is active, but Secure DNS is in automatic "
            "mode and can fall back to unencrypted system DNS.";
      } else if (bounce_on) {
        detail =
            "Bounce-tracker purge is active, but Secure DNS (DoH) is off.";
      } else {
        detail =
            "Secure DNS is in automatic mode and bounce-tracker purge is off.";
      }
    } else {
      st = AuditStatus::kExposed;
      detail =
          "Both bounce-tracker storage purge and Secure DNS (DoH) are off.";
    }
    report.surfaces.push_back(MakeSurface(AuditSurfaceId::kBounceAndDoh, st,
                                          /*probe_observed=*/false,
                                          doh_gpo_locked, std::move(detail)));
  }

  // Aggregate counts and honest score (0..100).
  uint32_t points = 0u;
  size_t applicable = 0u;
  for (const AuditSurfaceResult& s : report.surfaces) {
    switch (s.status) {
      case AuditStatus::kProtected:
        ++report.protected_count;
        ++applicable;
        points += 100u;
        break;
      case AuditStatus::kCaution:
        ++report.caution_count;
        ++applicable;
        points += 55u;
        break;
      case AuditStatus::kExposed:
        ++report.exposed_count;
        ++applicable;
        break;
      case AuditStatus::kNotApplicable:
        ++report.not_applicable_count;
        break;
    }
  }

  if (applicable == 0u) {
    report.overall_score = 100u;
  } else {
    report.overall_score = static_cast<uint32_t>(
        (points + static_cast<uint32_t>(applicable / 2u)) /
        static_cast<uint32_t>(applicable));
  }
  if (report.overall_score >= 85u) {
    report.grade = "Strong";
  } else if (report.overall_score >= 65u) {
    report.grade = "Good";
  } else if (report.overall_score >= 40u) {
    report.grade = "Fair";
  } else {
    report.grade = "Exposed";
  }

  return report;
}

std::string FormatAuditReportJson(const AuditReport& report) {
  std::string out;
  out.reserve(2048u);
  out.append("{\n");
  out.append("  \"schema_version\": ");
  out.append(std::to_string(report.schema_version));
  out.append(",\n");
  out.append("  \"site_host\": ");
  out.append(EscapeJsonString(SanitizeAuditHost(report.site_host)));
  out.append(",\n");
  out.append("  \"is_otr\": ");
  out.append(report.is_otr ? "true" : "false");
  out.append(",\n");
  out.append("  \"has_probe_snapshot\": ");
  out.append(report.has_probe_snapshot ? "true" : "false");
  out.append(",\n");
  out.append("  \"has_gpo_locks\": ");
  out.append(report.has_gpo_locks ? "true" : "false");
  out.append(",\n");
  out.append("  \"pending_bounce_count\": ");
  out.append(std::to_string(report.is_otr ? 0u : report.pending_bounce_count));
  out.append(",\n");
  out.append("  \"overall_score\": ");
  out.append(std::to_string(report.overall_score));
  out.append(",\n");
  out.append("  \"grade\": ");
  out.append(EscapeJsonString(SanitizeProbeText(report.grade, 32u)));
  out.append(",\n");
  out.append("  \"counts\": {\n");
  out.append("    \"protected\": ");
  out.append(std::to_string(report.protected_count));
  out.append(",\n");
  out.append("    \"caution\": ");
  out.append(std::to_string(report.caution_count));
  out.append(",\n");
  out.append("    \"exposed\": ");
  out.append(std::to_string(report.exposed_count));
  out.append(",\n");
  out.append("    \"not_applicable\": ");
  out.append(std::to_string(report.not_applicable_count));
  out.append("\n  },\n");
  out.append("  \"surfaces\": [\n");
  for (size_t i = 0; i < report.surfaces.size(); ++i) {
    const AuditSurfaceResult& s = report.surfaces[i];
    out.append("    {\n");
    out.append("      \"key\": ");
    out.append(EscapeJsonString(SanitizeProbeText(s.key, 64u)));
    out.append(",\n");
    out.append("      \"label\": ");
    out.append(EscapeJsonString(SanitizeProbeText(s.label, 128u)));
    out.append(",\n");
    out.append("      \"status\": ");
    out.append(EscapeJsonString(AuditStatusToString(s.status)));
    out.append(",\n");
    out.append("      \"probe_observed\": ");
    out.append(s.probe_observed ? "true" : "false");
    out.append(",\n");
    out.append("      \"gpo_locked\": ");
    out.append(s.gpo_locked ? "true" : "false");
    out.append(",\n");
    out.append("      \"detail\": ");
    out.append(EscapeJsonString(SanitizeProbeText(s.detail, 256u)));
    out.append("\n    }");
    if (i + 1u < report.surfaces.size()) {
      out.push_back(',');
    }
    out.push_back('\n');
  }
  out.append("  ]\n");
  out.append("}\n");
  return out;
}

std::string FormatAuditReportMarkdown(const AuditReport& report) {
  const std::string host = SanitizeAuditHost(report.site_host);
  std::string out;
  out.reserve(2048u);
  out.append("# Boring Browser Privacy & Fingerprint Proof Report\n\n");
  out.append("- Site (host only): `");
  out.append(host.empty() ? "none" : host);
  out.append("`\n");
  out.append("- Score: **");
  out.append(std::to_string(report.overall_score));
  out.append("/100 (");
  out.append(SanitizeProbeText(report.grade, 32u));
  out.append(")**\n");
  out.append("- Breakdown: ");
  out.append(std::to_string(report.protected_count));
  out.append(" protected, ");
  out.append(std::to_string(report.caution_count));
  out.append(" caution, ");
  out.append(std::to_string(report.exposed_count));
  out.append(" exposed, ");
  out.append(std::to_string(report.not_applicable_count));
  out.append(" not applicable\n");
  out.append("- Mode: ");
  out.append(report.is_otr ? "Private window (OTR, zero cross-session history)"
                           : "Standard profile");
  if (report.has_gpo_locks) {
    out.append(" | Enterprise policy locks active");
  }
  out.append("\n");
  out.append("- Evaluation source: ");
  out.append(report.has_probe_snapshot
                 ? "Local protection posture + offline JS API probe (0 network "
                   "requests)"
                 : "Local protection posture only (0 network requests)");
  out.append("\n\n");
  out.append("| Surface | Status | Source | Policy | Details |\n");
  out.append("| --- | --- | --- | --- | --- |\n");
  for (const AuditSurfaceResult& s : report.surfaces) {
    out.append("| ");
    out.append(EscapeMarkdownCell(s.label));
    out.append(" | ");
    out.append(AuditStatusToDisplayLabel(s.status));
    out.append(" | ");
    out.append(s.probe_observed ? "Probe + posture" : "Posture");
    out.append(" | ");
    out.append(s.gpo_locked ? "GPO locked" : "User");
    out.append(" | ");
    out.append(EscapeMarkdownCell(s.detail));
    out.append(" |\n");
  }
  return out;
}

std::string FormatCompactProofSummary(const AuditReport& report) {
  const std::string host = SanitizeAuditHost(report.site_host);
  std::string out;
  out.reserve(1024u);
  out.append("Boring Privacy & Fingerprint Proof (offline, host-only)\n");
  out.append("Site: ");
  out.append(host.empty() ? "none" : host);
  if (report.is_otr) {
    out.append(" [Private window]");
  }
  if (report.has_gpo_locks) {
    out.append(" [Policy managed]");
  }
  out.append("\n");
  out.append("Score: ");
  out.append(std::to_string(report.overall_score));
  out.append("/100 (");
  out.append(SanitizeProbeText(report.grade, 32u));
  out.append(") | Protected: ");
  out.append(std::to_string(report.protected_count));
  out.append(", Caution: ");
  out.append(std::to_string(report.caution_count));
  out.append(", Exposed: ");
  out.append(std::to_string(report.exposed_count));
  if (report.not_applicable_count > 0u) {
    out.append(", N/A: ");
    out.append(std::to_string(report.not_applicable_count));
  }
  out.append("\n");
  for (const AuditSurfaceResult& s : report.surfaces) {
    out.append("- ");
    out.append(SanitizeProbeText(s.short_label, 48u));
    out.append(": ");
    out.append(AuditStatusToDisplayLabel(s.status));
    if (s.gpo_locked) {
      out.append(" [GPO]");
    }
    out.append("\n");
  }
  return out;
}

std::string_view AuditSurfaceIdToKey(AuditSurfaceId id) {
  switch (id) {
    case AuditSurfaceId::kCanvas2dNoise:
      return "canvas_2d";
    case AuditSurfaceId::kWebGlInfo:
      return "webgl_info";
    case AuditSurfaceId::kWebGpuAdapter:
      return "webgpu_adapter";
    case AuditSurfaceId::kAudioContextNoise:
      return "audio_context";
    case AuditSurfaceId::kFontEnumeration:
      return "font_enumeration";
    case AuditSurfaceId::kHardwareScreenUniformity:
      return "hardware_screen";
    case AuditSurfaceId::kWebRtcLocalIp:
      return "webrtc_local_ip";
    case AuditSurfaceId::kCrossSiteReferer:
      return "cross_site_referer";
    case AuditSurfaceId::kLocalNetworkAccess:
      return "local_network_access";
    case AuditSurfaceId::kBounceAndDoh:
      return "bounce_and_doh";
  }
  return "unknown";
}

std::string_view AuditSurfaceIdToLabel(AuditSurfaceId id) {
  switch (id) {
    case AuditSurfaceId::kCanvas2dNoise:
      return "Canvas 2D readback noise";
    case AuditSurfaceId::kWebGlInfo:
      return "WebGL vendor/renderer normalization";
    case AuditSurfaceId::kWebGpuAdapter:
      return "WebGPU adapter normalization";
    case AuditSurfaceId::kAudioContextNoise:
      return "AudioContext offline noise";
    case AuditSurfaceId::kFontEnumeration:
      return "Font enumeration surface";
    case AuditSurfaceId::kHardwareScreenUniformity:
      return "Hardware & screen uniformity";
    case AuditSurfaceId::kWebRtcLocalIp:
      return "WebRTC local-IP policy";
    case AuditSurfaceId::kCrossSiteReferer:
      return "Cross-site Referer trimming";
    case AuditSurfaceId::kLocalNetworkAccess:
      return "Local-Network-Access blocking";
    case AuditSurfaceId::kBounceAndDoh:
      return "Bounce-tracker & DoH posture";
  }
  return "Unknown surface";
}

std::string_view AuditSurfaceIdToShortLabel(AuditSurfaceId id) {
  switch (id) {
    case AuditSurfaceId::kCanvas2dNoise:
      return "Canvas 2D";
    case AuditSurfaceId::kWebGlInfo:
      return "WebGL GPU";
    case AuditSurfaceId::kWebGpuAdapter:
      return "WebGPU";
    case AuditSurfaceId::kAudioContextNoise:
      return "AudioContext";
    case AuditSurfaceId::kFontEnumeration:
      return "Fonts";
    case AuditSurfaceId::kHardwareScreenUniformity:
      return "Hardware & Screen";
    case AuditSurfaceId::kWebRtcLocalIp:
      return "WebRTC IP";
    case AuditSurfaceId::kCrossSiteReferer:
      return "Referer";
    case AuditSurfaceId::kLocalNetworkAccess:
      return "Local Network";
    case AuditSurfaceId::kBounceAndDoh:
      return "Bounce & DoH";
  }
  return "Unknown";
}

std::string_view AuditStatusToString(AuditStatus status) {
  switch (status) {
    case AuditStatus::kProtected:
      return "protected";
    case AuditStatus::kCaution:
      return "caution";
    case AuditStatus::kExposed:
      return "exposed";
    case AuditStatus::kNotApplicable:
      return "not_applicable";
  }
  return "unknown";
}

std::string_view AuditStatusToDisplayLabel(AuditStatus status) {
  switch (status) {
    case AuditStatus::kProtected:
      return "Protected";
    case AuditStatus::kCaution:
      return "Caution";
    case AuditStatus::kExposed:
      return "Exposed";
    case AuditStatus::kNotApplicable:
      return "N/A";
  }
  return "Unknown";
}

}  // namespace boring::privacy
