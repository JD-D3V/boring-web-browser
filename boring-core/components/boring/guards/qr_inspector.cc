// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/qr_inspector.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/guards/qr_url_guard.h"
#include "components/boring/scam/lookalike_brands.h"

namespace boring::guards {

namespace {

using View = std::string_view;

constexpr int kMinQrVersion = 1;
constexpr int kMaxQrVersion = 10;
constexpr int kMinQrDimension = 21;

char ToLowerChar(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

std::string ToLowerAscii(View s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerChar(c));
  }
  return out;
}

View TrimAsciiWhitespace(View s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= 0x20) {
    s.remove_prefix(1);
  }
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= 0x20) {
    s.remove_suffix(1);
  }
  return s;
}

std::string StripUrlControlChars(View s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '\t' || c == '\r' || c == '\n') {
      continue;
    }
    out.push_back(c);
  }
  return out;
}

bool ExtractScheme(View input, std::string* scheme_out, View* rest_out) {
  if (input.empty() || !IsAsciiAlpha(input[0])) {
    return false;
  }
  for (size_t i = 1; i < input.size() && i < 40; ++i) {
    const char c = input[i];
    if (c == ':') {
      *scheme_out = ToLowerAscii(input.substr(0, i));
      *rest_out = input.substr(i + 1);
      return true;
    }
    if (!IsAsciiAlpha(c) && !IsAsciiDigit(c) && c != '+' && c != '-' &&
        c != '.') {
      return false;
    }
  }
  return false;
}

bool IsDangerousExtraScheme(View scheme) {
  static constexpr View kExtraDangerousSchemes[] = {
      "javascript",     "data",          "blob",
      "file",           "vbscript",      "filesystem",
      "view-source",    "chrome",        "chrome-extension",
      "ms-msdt",        "search-ms",     "cmd",
      "powershell",     "pwsh",          "ms-officecmd",
      "ms-appinstaller","ms-word",       "ms-excel",
      "ms-powerpoint",  "shell",         "jscript",
      "hcp",            "mhtml",
  };
  for (View s : kExtraDangerousSchemes) {
    if (scheme == s) {
      return true;
    }
  }
  return false;
}

bool IsPaymentScheme(View scheme) {
  static constexpr View kSchemes[] = {
      "upi", "payto", "venmo", "cashapp", "paypal", "alipay", "weixin",
  };
  for (View s : kSchemes) {
    if (scheme == s) {
      return true;
    }
  }
  return false;
}

bool IsCryptoScheme(View scheme) {
  static constexpr View kSchemes[] = {
      "bitcoin",     "ethereum", "solana",   "litecoin",
      "monero",      "tron",     "lightning","bitcoincash",
      "dogecoin",
  };
  for (View s : kSchemes) {
    if (scheme == s) {
      return true;
    }
  }
  return false;
}

bool LooksLikeEmvPaymentQr(View trimmed) {
  // EMVCo Merchant-Presented QR payloads start with Payload Format Indicator
  // "000201" (ID=00, len=02, value=01) and end with a CRC tag "6304XXXX".
  if (trimmed.size() < 24 || !trimmed.starts_with("000201")) {
    return false;
  }
  const size_t crc_tag = trimmed.rfind("6304");
  if (crc_tag == View::npos || crc_tag + 8 != trimmed.size()) {
    return false;
  }
  return true;
}

bool LooksLikeLightningInvoice(View lower_trimmed) {
  if (lower_trimmed.size() < 32) {
    return false;
  }
  if (!lower_trimmed.starts_with("lnbc") &&
      !lower_trimmed.starts_with("lntb") &&
      !lower_trimmed.starts_with("lnbcrt")) {
    return false;
  }
  for (char c : lower_trimmed) {
    if (!IsAsciiAlpha(c) && !IsAsciiDigit(c)) {
      return false;
    }
  }
  return true;
}

bool IsLocalhostHost(View host) {
  return host == "localhost" || host == "127.0.0.1" || host == "::1" ||
         host == "[::1]";
}

std::string RegistrableDomainForLookalike(View host) {
  if (host.empty()) {
    return {};
  }
  std::vector<View> parts;
  size_t start = 0;
  while (start <= host.size()) {
    const size_t dot = host.find('.', start);
    if (dot == View::npos) {
      parts.push_back(host.substr(start));
      break;
    }
    parts.push_back(host.substr(start, dot - start));
    start = dot + 1;
  }
  if (parts.size() <= 2) {
    return std::string(host);
  }
  const std::string last2 =
      std::string(parts[parts.size() - 2]) + "." + std::string(parts.back());
  static constexpr View kMultiPartTlds[] = {
      "co.uk", "org.uk", "ac.uk",  "gov.uk", "com.au", "net.au",
      "org.au", "co.jp", "ne.jp",  "com.br", "com.mx", "co.nz",
      "co.za", "co.in",  "com.sg", "com.hk", "gouv.fr", "co.kr",
  };
  for (View multi : kMultiPartTlds) {
    if (last2 == multi && parts.size() >= 3) {
      return std::string(parts[parts.size() - 3]) + "." + last2;
    }
  }
  return last2;
}

void PushUniqueReason(std::vector<std::string>* reasons, std::string reason) {
  if (reason.empty()) {
    return;
  }
  if (std::find(reasons->begin(), reasons->end(), reason) == reasons->end()) {
    reasons->push_back(std::move(reason));
  }
}

void EscalateVerdict(QrInspectionResult* result, QrRiskVerdict min_verdict) {
  if (static_cast<int>(min_verdict) > static_cast<int>(result->verdict)) {
    result->verdict = min_verdict;
  }
}

std::string VerdictLabelFor(QrRiskVerdict verdict) {
  switch (verdict) {
    case QrRiskVerdict::kSafe:
      return "Safe";
    case QrRiskVerdict::kCaution:
      return "Caution";
    case QrRiskVerdict::kDangerous:
      return "Dangerous";
  }
  return "Caution";
}

std::string PayloadKindLabelFor(QrPayloadKind kind) {
  switch (kind) {
    case QrPayloadKind::kEmpty:
      return "No QR code";
    case QrPayloadKind::kWebUrl:
      return "Web link";
    case QrPayloadKind::kDangerousScheme:
      return "Blocked action link";
    case QrPayloadKind::kWifiConfig:
      return "Wi-Fi network";
    case QrPayloadKind::kPhoneCall:
      return "Phone number";
    case QrPayloadKind::kSmsOrEmail:
      return "Message link";
    case QrPayloadKind::kPaymentOrUpi:
      return "Payment request";
    case QrPayloadKind::kCryptoAddress:
      return "Crypto payment";
    case QrPayloadKind::kContactOrEvent:
      return "Contact or event";
    case QrPayloadKind::kPlainText:
      return "Plain text";
  }
  return "QR content";
}

std::string ExtractWifiField(View payload, View key) {
  // WIFI:T:WPA;S:MyNetwork;P:secret;;
  size_t pos = 5;  // Skip "WIFI:".
  while (pos < payload.size()) {
    size_t end = pos;
    while (end < payload.size()) {
      if (payload[end] == '\\' && end + 1 < payload.size()) {
        end += 2;
        continue;
      }
      if (payload[end] == ';') {
        break;
      }
      ++end;
    }
    const View token = payload.substr(pos, end - pos);
    if (token.size() >= key.size() &&
        ToLowerAscii(token.substr(0, key.size())) == key) {
      std::string val;
      for (size_t i = key.size(); i < token.size(); ++i) {
        if (token[i] == '\\' && i + 1 < token.size()) {
          ++i;
        }
        val.push_back(token[i]);
      }
      return val;
    }
    if (end >= payload.size()) {
      break;
    }
    pos = end + 1;
  }
  return {};
}

// ============================================================================
// Pure C++20 ISO/IEC 18004 QR Code Decoder (Versions 1..10)
// ============================================================================

struct VersionSpec {
  int total_cw;
  int ec_per_block[4];  // L, M, Q, H
  int num_blocks[4];    // L, M, Q, H
};

constexpr VersionSpec kVersionSpecs[kMaxQrVersion + 1] = {
    {0, {0, 0, 0, 0}, {0, 0, 0, 0}},
    {26, {7, 10, 13, 17}, {1, 1, 1, 1}},
    {44, {10, 16, 22, 28}, {1, 1, 1, 1}},
    {70, {15, 26, 18, 22}, {1, 1, 2, 2}},
    {100, {20, 18, 26, 16}, {1, 2, 2, 4}},
    {134, {26, 24, 18, 22}, {1, 2, 4, 4}},
    {172, {18, 16, 24, 28}, {2, 4, 4, 4}},
    {196, {20, 18, 18, 26}, {2, 4, 6, 5}},
    {242, {24, 22, 22, 26}, {2, 4, 6, 6}},
    {292, {30, 22, 20, 24}, {2, 5, 8, 8}},
    {346, {18, 26, 24, 28}, {4, 5, 8, 8}},
};

constexpr int kEcFormatIndex[4] = {1, 0, 3, 2};  // 00=M, 01=L, 10=H, 11=Q
constexpr const char* kEcNames[4] = {"L", "M", "Q", "H"};
constexpr char kAlphanumericTable[] =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

struct GfTables {
  std::array<uint8_t, 512> exp{};
  std::array<uint8_t, 256> log{};
  std::array<uint16_t, 32> format_cw{};

  GfTables() {
    int x = 1;
    for (int i = 0; i < 255; ++i) {
      exp[static_cast<size_t>(i)] = static_cast<uint8_t>(x);
      log[static_cast<size_t>(x)] = static_cast<uint8_t>(i);
      x <<= 1;
      if ((x & 0x100) != 0) {
        x ^= 0x11D;
      }
    }
    for (int i = 255; i < 512; ++i) {
      exp[static_cast<size_t>(i)] = exp[static_cast<size_t>(i - 255)];
    }
    for (uint16_t d = 0; d < 32; ++d) {
      uint16_t rem = static_cast<uint16_t>(d << 10);
      for (int bit = 14; bit >= 10; --bit) {
        if (((rem >> bit) & 1U) != 0U) {
          rem = static_cast<uint16_t>(rem ^ (0x537U << (bit - 10)));
        }
      }
      format_cw[d] = static_cast<uint16_t>(((d << 10) | rem) ^ 0x5412U);
    }
  }
};

const GfTables& Tables() {
  static const GfTables kTables;
  return kTables;
}

uint8_t GfMul(uint8_t a, uint8_t b) {
  if (a == 0 || b == 0) {
    return 0;
  }
  const auto& t = Tables();
  return t.exp[static_cast<size_t>(t.log[a]) + static_cast<size_t>(t.log[b])];
}

uint8_t GfDiv(uint8_t a, uint8_t b) {
  if (a == 0 || b == 0) {
    return 0;
  }
  const auto& t = Tables();
  return t.exp[(static_cast<size_t>(t.log[a]) + 255U -
                static_cast<size_t>(t.log[b])) %
               255U];
}

int Popcount16(uint16_t v) {
  int c = 0;
  while (v != 0U) {
    v = static_cast<uint16_t>(v & (v - 1U));
    ++c;
  }
  return c;
}

struct FormatInfo {
  int ec_index = 0;
  int mask = 0;
  int distance = 99;
};

bool DecodeFormatBits(uint16_t raw_bits, FormatInfo* out) {
  const auto& t = Tables();
  int best_data = -1;
  int best_dist = 4;
  for (int d = 0; d < 32; ++d) {
    const int dist =
        Popcount16(static_cast<uint16_t>(raw_bits ^ t.format_cw[d]));
    if (dist < best_dist) {
      best_dist = dist;
      best_data = d;
      if (dist == 0) {
        break;
      }
    }
  }
  if (best_data < 0 || best_dist > 3) {
    return false;
  }
  out->ec_index = kEcFormatIndex[(best_data >> 3) & 3];
  out->mask = best_data & 7;
  out->distance = best_dist;
  return true;
}

int ComputeOtsuThreshold(const uint8_t* gray,
                         int width,
                         int height,
                         int stride) {
  std::array<uint32_t, 256> hist{};
  int min_val = 255;
  int max_val = 0;
  for (int y = 0; y < height; ++y) {
    const uint8_t* row =
        gray + static_cast<size_t>(y) * static_cast<size_t>(stride);
    for (int x = 0; x < width; ++x) {
      const uint8_t v = row[x];
      ++hist[v];
      if (v < min_val) {
        min_val = v;
      }
      if (v > max_val) {
        max_val = v;
      }
    }
  }
  if (max_val - min_val < 16) {
    return -1;
  }
  const double total = static_cast<double>(width) * static_cast<double>(height);
  double sum = 0.0;
  for (int t = 0; t < 256; ++t) {
    sum += static_cast<double>(t) * static_cast<double>(hist[t]);
  }
  double sum_b = 0.0;
  double w_b = 0.0;
  double best_var = -1.0;
  int threshold = (min_val + max_val) / 2;
  for (int t = min_val; t < max_val; ++t) {
    w_b += static_cast<double>(hist[t]);
    if (w_b <= 0.0) {
      continue;
    }
    const double w_f = total - w_b;
    if (w_f <= 0.0) {
      break;
    }
    sum_b += static_cast<double>(t) * static_cast<double>(hist[t]);
    const double m_b = sum_b / w_b;
    const double m_f = (sum - sum_b) / w_f;
    const double diff = m_b - m_f;
    const double between = w_b * w_f * diff * diff;
    if (between > best_var) {
      best_var = between;
      threshold = t;
    }
  }
  return threshold;
}

bool MatchesFinderRatio(int c0, int c1, int c2, int c3, int c4) {
  const int total = c0 + c1 + c2 + c3 + c4;
  if (total < 7) {
    return false;
  }
  const double unit = static_cast<double>(total) / 7.0;
  const double tol = std::max(unit * 0.55, 0.55);
  return std::fabs(c0 - unit) <= tol && std::fabs(c1 - unit) <= tol &&
         std::fabs(c2 - 3.0 * unit) <= 3.0 * tol &&
         std::fabs(c3 - unit) <= tol && std::fabs(c4 - unit) <= tol;
}

struct FinderCrossResult {
  double center = 0.0;
  int total = 0;
  bool ok = false;
};

FinderCrossResult CrossCheckVertical(const std::vector<uint8_t>& bits,
                                     int width,
                                     int height,
                                     int start_y,
                                     double center_x,
                                     int max_count,
                                     int orig_total) {
  FinderCrossResult res;
  const int x = static_cast<int>(std::floor(center_x));
  if (x < 0 || x >= width || start_y < 0 || start_y >= height) {
    return res;
  }
  const auto at = [&](int py) -> uint8_t {
    return bits[static_cast<size_t>(py) * static_cast<size_t>(width) +
                static_cast<size_t>(x)];
  };
  if (at(start_y) != 1) {
    return res;
  }

  int y = start_y;
  int c2 = 0;
  while (y >= 0 && at(y) == 1) {
    ++c2;
    --y;
  }
  if (y < 0) {
    return res;
  }
  int c1 = 0;
  while (y >= 0 && at(y) == 0 && c1 <= max_count) {
    ++c1;
    --y;
  }
  if (c1 == 0 || c1 > max_count || y < 0) {
    return res;
  }
  int c0 = 0;
  while (y >= 0 && at(y) == 1 && c0 <= max_count) {
    ++c0;
    --y;
  }
  if (c0 == 0 || c0 > max_count) {
    return res;
  }

  y = start_y + 1;
  while (y < height && at(y) == 1) {
    ++c2;
    ++y;
  }
  if (y >= height) {
    return res;
  }
  int c3 = 0;
  while (y < height && at(y) == 0 && c3 <= max_count) {
    ++c3;
    ++y;
  }
  if (c3 == 0 || c3 > max_count || y >= height) {
    return res;
  }
  int c4 = 0;
  while (y < height && at(y) == 1 && c4 <= max_count) {
    ++c4;
    ++y;
  }
  if (c4 == 0 || c4 > max_count) {
    return res;
  }

  const int total = c0 + c1 + c2 + c3 + c4;
  if (std::abs(total - orig_total) * 5 >= 2 * orig_total) {
    return res;
  }
  if (!MatchesFinderRatio(c0, c1, c2, c3, c4)) {
    return res;
  }
  res.ok = true;
  res.total = total;
  res.center = static_cast<double>(y - c4 - c3) - static_cast<double>(c2) / 2.0;
  return res;
}

FinderCrossResult CrossCheckHorizontal(const std::vector<uint8_t>& bits,
                                       int width,
                                       int height,
                                       int start_x,
                                       double center_y,
                                       int max_count,
                                       int orig_total) {
  FinderCrossResult res;
  const int y = static_cast<int>(std::floor(center_y));
  if (y < 0 || y >= height || start_x < 0 || start_x >= width) {
    return res;
  }
  const size_t row_off = static_cast<size_t>(y) * static_cast<size_t>(width);
  if (bits[row_off + static_cast<size_t>(start_x)] != 1) {
    return res;
  }

  int x = start_x;
  int c2 = 0;
  while (x >= 0 && bits[row_off + static_cast<size_t>(x)] == 1) {
    ++c2;
    --x;
  }
  if (x < 0) {
    return res;
  }
  int c1 = 0;
  while (x >= 0 && bits[row_off + static_cast<size_t>(x)] == 0 &&
         c1 <= max_count) {
    ++c1;
    --x;
  }
  if (c1 == 0 || c1 > max_count || x < 0) {
    return res;
  }
  int c0 = 0;
  while (x >= 0 && bits[row_off + static_cast<size_t>(x)] == 1 &&
         c0 <= max_count) {
    ++c0;
    --x;
  }
  if (c0 == 0 || c0 > max_count) {
    return res;
  }

  x = start_x + 1;
  while (x < width && bits[row_off + static_cast<size_t>(x)] == 1) {
    ++c2;
    ++x;
  }
  if (x >= width) {
    return res;
  }
  int c3 = 0;
  while (x < width && bits[row_off + static_cast<size_t>(x)] == 0 &&
         c3 <= max_count) {
    ++c3;
    ++x;
  }
  if (c3 == 0 || c3 > max_count || x >= width) {
    return res;
  }
  int c4 = 0;
  while (x < width && bits[row_off + static_cast<size_t>(x)] == 1 &&
         c4 <= max_count) {
    ++c4;
    ++x;
  }
  if (c4 == 0 || c4 > max_count) {
    return res;
  }

  const int total = c0 + c1 + c2 + c3 + c4;
  if (std::abs(total - orig_total) * 5 >= 2 * orig_total) {
    return res;
  }
  if (!MatchesFinderRatio(c0, c1, c2, c3, c4)) {
    return res;
  }
  res.ok = true;
  res.total = total;
  res.center = static_cast<double>(x - c4 - c3) - static_cast<double>(c2) / 2.0;
  return res;
}

struct FinderCluster {
  double x = 0.0;
  double y = 0.0;
  double mod_size = 0.0;
  int count = 0;
};

struct FinderTriple {
  FinderCluster tl;
  FinderCluster tr;
  FinderCluster bl;
  double mod_size = 0.0;
  double score = 0.0;
};

double Dist2D(const FinderCluster& a, const FinderCluster& b) {
  return std::hypot(a.x - b.x, a.y - b.y);
}

std::vector<FinderCluster> FindFinderPatterns(const std::vector<uint8_t>& bits,
                                              int width,
                                              int height) {
  std::vector<FinderCluster> clusters;
  const int step = height > 420 ? std::max(1, height / 320) : 1;

  auto add_candidate = [&](double cx, double cy, double mod_size) {
    for (auto& cl : clusters) {
      const double dist_limit = std::max(cl.mod_size * 1.6, 2.5);
      if (std::fabs(cl.x - cx) <= dist_limit &&
          std::fabs(cl.y - cy) <= dist_limit &&
          std::fabs(cl.mod_size - mod_size) <=
              std::max(cl.mod_size * 0.5, 1.0)) {
        const int n = cl.count + 1;
        cl.x = (cl.x * cl.count + cx) / n;
        cl.y = (cl.y * cl.count + cy) / n;
        cl.mod_size = (cl.mod_size * cl.count + mod_size) / n;
        cl.count = n;
        return;
      }
    }
    if (clusters.size() < 64) {
      clusters.push_back({cx, cy, mod_size, 1});
    }
  };

  auto check_segment = [&](const std::array<int, 5>& counts, int end_x, int y) {
    if (!MatchesFinderRatio(counts[0], counts[1], counts[2], counts[3],
                            counts[4])) {
      return;
    }
    const int total =
        counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
    const double cx0 = static_cast<double>(end_x - counts[4] - counts[3]) -
                       static_cast<double>(counts[2]) / 2.0;
    const int max_count = static_cast<int>(std::ceil(counts[2] * 1.5));
    const FinderCrossResult v =
        CrossCheckVertical(bits, width, height, y, cx0, max_count, total);
    if (!v.ok) {
      return;
    }
    const FinderCrossResult h = CrossCheckHorizontal(
        bits, width, height, static_cast<int>(std::floor(cx0)), v.center,
        max_count, v.total);
    if (!h.ok) {
      return;
    }
    const double mod_size =
        static_cast<double>(total + v.total + h.total) / 21.0;
    add_candidate(h.center, v.center, mod_size);
  };

  for (int y = 0; y < height; y += step) {
    const size_t row_off = static_cast<size_t>(y) * static_cast<size_t>(width);
    std::array<int, 5> counts = {0, 0, 0, 0, 0};
    int state = 0;
    for (int x = 0; x < width; ++x) {
      if (bits[row_off + static_cast<size_t>(x)] == 1) {
        if ((state & 1) == 1) {
          ++state;
        }
        ++counts[static_cast<size_t>(state)];
      } else {
        if ((state & 1) == 0) {
          if (state == 4) {
            check_segment(counts, x, y);
            counts[0] = counts[2];
            counts[1] = counts[3];
            counts[2] = counts[4];
            counts[3] = 1;
            counts[4] = 0;
            state = 3;
          } else {
            ++state;
            ++counts[static_cast<size_t>(state)];
          }
        } else {
          ++counts[static_cast<size_t>(state)];
        }
      }
    }
    if (state == 4) {
      check_segment(counts, width, y);
    }
  }

  std::sort(clusters.begin(), clusters.end(),
            [](const FinderCluster& a, const FinderCluster& b) {
              return a.count > b.count;
            });
  return clusters;
}

std::vector<FinderTriple> SelectFinderTriples(
    const std::vector<FinderCluster>& clusters) {
  const size_t limit = std::min<size_t>(clusters.size(), 10);
  std::vector<FinderTriple> triples;
  for (size_t i = 0; i < limit; ++i) {
    for (size_t j = i + 1; j < limit; ++j) {
      for (size_t k = j + 1; k < limit; ++k) {
        const FinderCluster& p0 = clusters[i];
        const FinderCluster& p1 = clusters[j];
        const FinderCluster& p2 = clusters[k];
        const double d01 = Dist2D(p0, p1);
        const double d12 = Dist2D(p1, p2);
        const double d20 = Dist2D(p2, p0);
        if (std::min({d01, d12, d20}) < 10.0) {
          continue;
        }

        FinderCluster tl;
        FinderCluster pa;
        FinderCluster pb;
        double leg1 = 0.0;
        double leg2 = 0.0;
        double hyp = 0.0;
        if (d12 >= d01 && d12 >= d20) {
          tl = p0;
          pa = p1;
          pb = p2;
          leg1 = d01;
          leg2 = d20;
          hyp = d12;
        } else if (d20 >= d01 && d20 >= d12) {
          tl = p1;
          pa = p0;
          pb = p2;
          leg1 = d01;
          leg2 = d12;
          hyp = d20;
        } else {
          tl = p2;
          pa = p0;
          pb = p1;
          leg1 = d20;
          leg2 = d12;
          hyp = d01;
        }

        const double leg_ratio =
            std::max(leg1, leg2) / std::max(1e-6, std::min(leg1, leg2));
        if (leg_ratio > 1.25) {
          continue;
        }
        const double expected_hyp = std::hypot(leg1, leg2);
        const double hyp_err = std::fabs(hyp - expected_hyp) / expected_hyp;
        if (hyp_err > 0.18) {
          continue;
        }

        const double avg_mod = (tl.mod_size + pa.mod_size + pb.mod_size) / 3.0;
        const double max_mod_diff =
            std::max({std::fabs(tl.mod_size - avg_mod),
                      std::fabs(pa.mod_size - avg_mod),
                      std::fabs(pb.mod_size - avg_mod)});
        if (max_mod_diff > std::max(avg_mod * 0.45, 1.0)) {
          continue;
        }

        const double cross =
            (pa.x - tl.x) * (pb.y - tl.y) - (pa.y - tl.y) * (pb.x - tl.x);
        const FinderCluster tr = cross > 0.0 ? pa : pb;
        const FinderCluster bl = cross > 0.0 ? pb : pa;
        const double score = hyp_err + (leg_ratio - 1.0) -
                             0.001 * (tl.count + tr.count + bl.count);
        triples.push_back({tl, tr, bl, avg_mod, score});
      }
    }
  }
  std::sort(triples.begin(), triples.end(),
            [](const FinderTriple& a, const FinderTriple& b) {
              return a.score < b.score;
            });
  return triples;
}

std::vector<int> AlignmentCenters(int version) {
  switch (version) {
    case 2: return {6, 18};
    case 3: return {6, 22};
    case 4: return {6, 26};
    case 5: return {6, 30};
    case 6: return {6, 34};
    case 7: return {6, 22, 38};
    case 8: return {6, 24, 42};
    case 9: return {6, 26, 46};
    case 10: return {6, 28, 50};
    default: return {};
  }
}

std::vector<uint8_t> BuildFunctionMask(int version) {
  const int dim = 17 + 4 * version;
  std::vector<uint8_t> fn(static_cast<size_t>(dim) * static_cast<size_t>(dim),
                          0);

  auto mark_rect = [&](int r0, int c0, int h, int w) {
    for (int r = r0; r < r0 + h; ++r) {
      if (r < 0 || r >= dim) {
        continue;
      }
      for (int c = c0; c < c0 + w; ++c) {
        if (c < 0 || c >= dim) {
          continue;
        }
        fn[static_cast<size_t>(r) * static_cast<size_t>(dim) +
           static_cast<size_t>(c)] = 1;
      }
    }
  };

  mark_rect(0, 0, 9, 9);
  mark_rect(0, dim - 8, 9, 8);
  mark_rect(dim - 8, 0, 8, 9);

  for (int i = 0; i < dim; ++i) {
    fn[6U * static_cast<size_t>(dim) + static_cast<size_t>(i)] = 1;
    fn[static_cast<size_t>(i) * static_cast<size_t>(dim) + 6U] = 1;
  }

  const std::vector<int> centers = AlignmentCenters(version);
  for (int cr : centers) {
    for (int cc : centers) {
      if ((cr < 9 && cc < 9) || (cr < 9 && cc >= dim - 8) ||
          (cr >= dim - 8 && cc < 9)) {
        continue;
      }
      mark_rect(cr - 2, cc - 2, 5, 5);
    }
  }

  if (version >= 7) {
    mark_rect(0, dim - 11, 6, 3);
    mark_rect(dim - 11, 0, 3, 6);
  }
  return fn;
}

bool MaskBit(int mask, int r, int c) {
  switch (mask) {
    case 0: return ((r + c) & 1) == 0;
    case 1: return (r & 1) == 0;
    case 2: return (c % 3) == 0;
    case 3: return ((r + c) % 3) == 0;
    case 4: return (((r / 2) + (c / 3)) & 1) == 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) == 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) == 0;
    case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) == 0;
    default: return false;
  }
}

bool RsCorrectBlock(std::vector<uint8_t>* codewords, int ec_count) {
  const size_t n = codewords->size();
  const auto& t = Tables();
  std::vector<uint8_t> syndromes(static_cast<size_t>(ec_count), 0);
  bool has_error = false;
  for (int i = 0; i < ec_count; ++i) {
    const uint8_t alpha_i = t.exp[static_cast<size_t>(i)];
    uint8_t s = 0;
    for (size_t j = 0; j < n; ++j) {
      s = static_cast<uint8_t>(GfMul(s, alpha_i) ^ (*codewords)[j]);
    }
    syndromes[static_cast<size_t>(i)] = s;
    if (s != 0) {
      has_error = true;
    }
  }
  if (!has_error) {
    return true;
  }

  std::vector<uint8_t> poly_c(static_cast<size_t>(ec_count + 1), 0);
  std::vector<uint8_t> poly_b(static_cast<size_t>(ec_count + 1), 0);
  poly_c[0] = 1;
  poly_b[0] = 1;
  int len = 0;
  int shift = 1;
  uint8_t prev_d = 1;

  for (int k = 0; k < ec_count; ++k) {
    uint8_t d = syndromes[static_cast<size_t>(k)];
    for (int i = 1; i <= len; ++i) {
      d = static_cast<uint8_t>(
          d ^ GfMul(poly_c[static_cast<size_t>(i)],
                    syndromes[static_cast<size_t>(k - i)]));
    }
    if (d == 0) {
      ++shift;
    } else {
      std::vector<uint8_t> temp = poly_c;
      const uint8_t coef = GfDiv(d, prev_d);
      for (int i = 0; i + shift <= ec_count; ++i) {
        if (poly_b[static_cast<size_t>(i)] != 0) {
          poly_c[static_cast<size_t>(i + shift)] = static_cast<uint8_t>(
              poly_c[static_cast<size_t>(i + shift)] ^
              GfMul(coef, poly_b[static_cast<size_t>(i)]));
        }
      }
      if (2 * len <= k) {
        len = k + 1 - len;
        poly_b = std::move(temp);
        prev_d = d;
        shift = 1;
      } else {
        ++shift;
      }
    }
  }

  if (len == 0 || len * 2 > ec_count) {
    return false;
  }

  std::vector<size_t> error_exps;
  for (size_t exp = 0; exp < n; ++exp) {
    const uint8_t x_inv = t.exp[(255U - (exp % 255U)) % 255U];
    uint8_t eval_val = poly_c[0];
    uint8_t x_pow = 1;
    for (int i = 1; i <= len; ++i) {
      x_pow = GfMul(x_pow, x_inv);
      eval_val = static_cast<uint8_t>(
          eval_val ^ GfMul(poly_c[static_cast<size_t>(i)], x_pow));
    }
    if (eval_val == 0) {
      error_exps.push_back(exp);
    }
  }
  if (static_cast<int>(error_exps.size()) != len) {
    return false;
  }

  std::vector<uint8_t> omega(static_cast<size_t>(ec_count), 0);
  for (int i = 0; i < ec_count; ++i) {
    uint8_t val = 0;
    for (int j = 0; j <= len && j <= i; ++j) {
      val = static_cast<uint8_t>(
          val ^ GfMul(poly_c[static_cast<size_t>(j)],
                      syndromes[static_cast<size_t>(i - j)]));
    }
    omega[static_cast<size_t>(i)] = val;
  }

  for (size_t exp : error_exps) {
    const uint8_t x_val = t.exp[exp % 255U];
    const uint8_t x_inv = t.exp[(255U - (exp % 255U)) % 255U];

    uint8_t num = 0;
    uint8_t x_pow = 1;
    for (int i = 0; i < ec_count; ++i) {
      num = static_cast<uint8_t>(num ^
                                 GfMul(omega[static_cast<size_t>(i)], x_pow));
      x_pow = GfMul(x_pow, x_inv);
    }

    uint8_t denom = 0;
    const uint8_t x_inv_sq = GfMul(x_inv, x_inv);
    uint8_t odd_pow = 1;
    for (int i = 1; i <= len; i += 2) {
      denom = static_cast<uint8_t>(
          denom ^ GfMul(poly_c[static_cast<size_t>(i)], odd_pow));
      odd_pow = GfMul(odd_pow, x_inv_sq);
    }
    if (denom == 0) {
      return false;
    }

    const uint8_t mag = GfMul(x_val, GfDiv(num, denom));
    (*codewords)[n - 1 - exp] =
        static_cast<uint8_t>((*codewords)[n - 1 - exp] ^ mag);
  }

  // Re-verify syndromes are all zero after correction.
  for (int i = 0; i < ec_count; ++i) {
    const uint8_t alpha_i = t.exp[static_cast<size_t>(i)];
    uint8_t s = 0;
    for (size_t j = 0; j < n; ++j) {
      s = static_cast<uint8_t>(GfMul(s, alpha_i) ^ (*codewords)[j]);
    }
    if (s != 0) {
      return false;
    }
  }
  return true;
}

bool DecodeDataBytes(const std::vector<uint8_t>& data_bytes,
                     int version,
                     std::string* payload_out,
                     std::string* mode_out) {
  const size_t total_bits = data_bytes.size() * 8U;
  size_t bit_pos = 0;

  auto read_bits = [&](size_t n) -> int {
    if (bit_pos + n > total_bits) {
      return -1;
    }
    int val = 0;
    for (size_t i = 0; i < n; ++i) {
      const size_t byte_idx = bit_pos >> 3;
      const size_t bit_idx = 7U - (bit_pos & 7U);
      val = (val << 1) | ((data_bytes[byte_idx] >> bit_idx) & 1);
      ++bit_pos;
    }
    return val;
  };

  std::string out;
  std::string first_mode;
  int segments = 0;

  while (bit_pos + 4 <= total_bits) {
    const int mode = read_bits(4);
    if (mode < 0) {
      return false;
    }
    if (mode == 0) {
      break;
    }
    ++segments;
    if (segments > 64) {
      return false;
    }

    if (mode == 1) {
      if (first_mode.empty()) {
        first_mode = "numeric";
      }
      const int count = read_bits(version <= 9 ? 10 : 12);
      if (count < 0) {
        return false;
      }
      int rem = count;
      while (rem >= 3) {
        const int v = read_bits(10);
        if (v < 0 || v >= 1000) {
          return false;
        }
        out.push_back(static_cast<char>('0' + (v / 100)));
        out.push_back(static_cast<char>('0' + ((v % 100) / 10)));
        out.push_back(static_cast<char>('0' + (v % 10)));
        rem -= 3;
      }
      if (rem == 2) {
        const int v = read_bits(7);
        if (v < 0 || v >= 100) {
          return false;
        }
        out.push_back(static_cast<char>('0' + (v / 10)));
        out.push_back(static_cast<char>('0' + (v % 10)));
      } else if (rem == 1) {
        const int v = read_bits(4);
        if (v < 0 || v >= 10) {
          return false;
        }
        out.push_back(static_cast<char>('0' + v));
      }
    } else if (mode == 2) {
      if (first_mode.empty()) {
        first_mode = "alphanumeric";
      }
      const int count = read_bits(version <= 9 ? 9 : 11);
      if (count < 0) {
        return false;
      }
      int rem = count;
      while (rem >= 2) {
        const int v = read_bits(11);
        if (v < 0 || v >= 45 * 45) {
          return false;
        }
        out.push_back(kAlphanumericTable[v / 45]);
        out.push_back(kAlphanumericTable[v % 45]);
        rem -= 2;
      }
      if (rem == 1) {
        const int v = read_bits(6);
        if (v < 0 || v >= 45) {
          return false;
        }
        out.push_back(kAlphanumericTable[v]);
      }
    } else if (mode == 4) {
      if (first_mode.empty()) {
        first_mode = "byte";
      }
      const int count = read_bits(version <= 9 ? 8 : 16);
      if (count < 0) {
        return false;
      }
      for (int i = 0; i < count; ++i) {
        const int b = read_bits(8);
        if (b < 0) {
          return false;
        }
        out.push_back(static_cast<char>(b));
      }
    } else if (mode == 7) {
      const int first = read_bits(8);
      if (first < 0) {
        return false;
      }
      if ((first & 0x80) != 0) {
        if ((first & 0xC0) == 0x80) {
          if (read_bits(8) < 0) {
            return false;
          }
        } else if ((first & 0xE0) == 0xC0) {
          if (read_bits(16) < 0) {
            return false;
          }
        } else {
          return false;
        }
      }
    } else {
      return false;
    }
  }

  if (out.empty()) {
    return false;
  }
  *payload_out = std::move(out);
  *mode_out = first_mode.empty() ? "byte" : std::move(first_mode);
  return true;
}

QrDecodeResult DecodeMatrix(const std::vector<uint8_t>& matrix, int version) {
  QrDecodeResult res;
  if (version < kMinQrVersion || version > kMaxQrVersion) {
    return res;
  }
  const int dim = 17 + 4 * version;
  const VersionSpec& spec = kVersionSpecs[version];

  static constexpr int kPrimaryCoords[15][2] = {
      {8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
      {7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
  };
  uint16_t fmt1 = 0;
  for (int i = 0; i < 15; ++i) {
    const size_t idx =
        static_cast<size_t>(kPrimaryCoords[i][0]) * static_cast<size_t>(dim) +
        static_cast<size_t>(kPrimaryCoords[i][1]);
    fmt1 = static_cast<uint16_t>((fmt1 << 1) | matrix[idx]);
  }

  uint16_t fmt2 = 0;
  for (int i = 0; i < 7; ++i) {
    const size_t idx =
        static_cast<size_t>(dim - 1 - i) * static_cast<size_t>(dim) + 8U;
    fmt2 = static_cast<uint16_t>((fmt2 << 1) | matrix[idx]);
  }
  for (int i = 0; i < 8; ++i) {
    const size_t idx = 8U * static_cast<size_t>(dim) +
                       static_cast<size_t>(dim - 8 + i);
    fmt2 = static_cast<uint16_t>((fmt2 << 1) | matrix[idx]);
  }

  FormatInfo d1;
  FormatInfo d2;
  const bool ok1 = DecodeFormatBits(fmt1, &d1);
  const bool ok2 = DecodeFormatBits(fmt2, &d2);
  if (!ok1 && !ok2) {
    return res;
  }
  const FormatInfo fmt =
      (ok1 && ok2) ? (d1.distance <= d2.distance ? d1 : d2) : (ok1 ? d1 : d2);

  const int total_cw = spec.total_cw;
  const int ec_per_block = spec.ec_per_block[fmt.ec_index];
  const int num_blocks = spec.num_blocks[fmt.ec_index];
  const std::vector<uint8_t> fn_mask = BuildFunctionMask(version);

  std::vector<uint8_t> raw_cw(static_cast<size_t>(total_cw), 0);
  int cw_idx = 0;
  uint8_t cur_byte = 0;
  int bit_count = 0;
  bool upward = true;

  for (int right_col = dim - 1; right_col >= 1; right_col -= 2) {
    if (right_col == 6) {
      right_col = 5;
    }
    for (int vert = 0; vert < dim; ++vert) {
      const int r = upward ? (dim - 1 - vert) : vert;
      for (int dx = 0; dx < 2; ++dx) {
        const int c = right_col - dx;
        const size_t idx =
            static_cast<size_t>(r) * static_cast<size_t>(dim) +
            static_cast<size_t>(c);
        if (fn_mask[idx] != 0) {
          continue;
        }
        uint8_t bit = matrix[idx];
        if (MaskBit(fmt.mask, r, c)) {
          bit ^= 1U;
        }
        cur_byte = static_cast<uint8_t>((cur_byte << 1) | bit);
        ++bit_count;
        if (bit_count == 8) {
          if (cw_idx < total_cw) {
            raw_cw[static_cast<size_t>(cw_idx++)] = cur_byte;
          }
          cur_byte = 0;
          bit_count = 0;
        }
      }
    }
    upward = !upward;
  }
  if (cw_idx < total_cw) {
    return res;
  }

  const int long_blocks = total_cw % num_blocks;
  const int short_blocks = num_blocks - long_blocks;
  const int short_total = total_cw / num_blocks;
  const int short_data = short_total - ec_per_block;

  std::vector<std::vector<uint8_t>> blocks(static_cast<size_t>(num_blocks));
  std::vector<int> data_lens(static_cast<size_t>(num_blocks), 0);
  for (int b = 0; b < num_blocks; ++b) {
    const int len = b < short_blocks ? short_total : (short_total + 1);
    blocks[static_cast<size_t>(b)].assign(static_cast<size_t>(len), 0);
    data_lens[static_cast<size_t>(b)] = len - ec_per_block;
  }

  size_t pos = 0;
  for (int i = 0; i < short_data; ++i) {
    for (int b = 0; b < num_blocks; ++b) {
      blocks[static_cast<size_t>(b)][static_cast<size_t>(i)] = raw_cw[pos++];
    }
  }
  for (int b = short_blocks; b < num_blocks; ++b) {
    blocks[static_cast<size_t>(b)][static_cast<size_t>(short_data)] =
        raw_cw[pos++];
  }
  for (int i = 0; i < ec_per_block; ++i) {
    for (int b = 0; b < num_blocks; ++b) {
      const size_t dlen =
          static_cast<size_t>(data_lens[static_cast<size_t>(b)]);
      blocks[static_cast<size_t>(b)][dlen + static_cast<size_t>(i)] =
          raw_cw[pos++];
    }
  }

  std::vector<uint8_t> data_stream;
  data_stream.reserve(static_cast<size_t>(total_cw));
  for (int b = 0; b < num_blocks; ++b) {
    if (!RsCorrectBlock(&blocks[static_cast<size_t>(b)], ec_per_block)) {
      return res;
    }
    const int dlen = data_lens[static_cast<size_t>(b)];
    for (int i = 0; i < dlen; ++i) {
      data_stream.push_back(
          blocks[static_cast<size_t>(b)][static_cast<size_t>(i)]);
    }
  }

  std::string payload;
  std::string mode;
  if (!DecodeDataBytes(data_stream, version, &payload, &mode)) {
    return res;
  }

  res.ok = true;
  res.payload = std::move(payload);
  res.version = version;
  res.ec_level = kEcNames[fmt.ec_index];
  res.mode = std::move(mode);
  return res;
}

QrDecodeResult SampleAndDecode(const std::vector<uint8_t>& bits,
                               int width,
                               int height,
                               const FinderTriple& triple) {
  const double d1 = Dist2D(triple.tl, triple.tr);
  const double d2 = Dist2D(triple.tl, triple.bl);
  const int est_dim =
      static_cast<int>(std::llround(((d1 + d2) / (2.0 * triple.mod_size)) + 7));
  const int est_version = std::clamp(
      static_cast<int>(std::llround((est_dim - 17) / 4.0)), kMinQrVersion,
      kMaxQrVersion);

  std::vector<int> candidates = {est_version};
  if (est_version - 1 >= kMinQrVersion) {
    candidates.push_back(est_version - 1);
  }
  if (est_version + 1 <= kMaxQrVersion) {
    candidates.push_back(est_version + 1);
  }

  for (int version : candidates) {
    const int dim = 17 + 4 * version;
    const double span = static_cast<double>(dim - 7);
    const double vx_x = (triple.tr.x - triple.tl.x) / span;
    const double vx_y = (triple.tr.y - triple.tl.y) / span;
    const double vy_x = (triple.bl.x - triple.tl.x) / span;
    const double vy_y = (triple.bl.y - triple.tl.y) / span;

    std::vector<uint8_t> matrix(
        static_cast<size_t>(dim) * static_cast<size_t>(dim), 0);
    bool valid_bounds = true;
    for (int r = 0; r < dim; ++r) {
      const double dr = static_cast<double>(r - 3);
      for (int c = 0; c < dim; ++c) {
        const double dc = static_cast<double>(c - 3);
        const int sx =
            static_cast<int>(std::floor(triple.tl.x + dc * vx_x + dr * vy_x));
        const int sy =
            static_cast<int>(std::floor(triple.tl.y + dc * vx_y + dr * vy_y));
        if (sx < 0 || sx >= width || sy < 0 || sy >= height) {
          valid_bounds = false;
          break;
        }
        matrix[static_cast<size_t>(r) * static_cast<size_t>(dim) +
               static_cast<size_t>(c)] =
            bits[static_cast<size_t>(sy) * static_cast<size_t>(width) +
                 static_cast<size_t>(sx)];
      }
      if (!valid_bounds) {
        break;
      }
    }
    if (!valid_bounds) {
      continue;
    }

    QrDecodeResult decoded = DecodeMatrix(matrix, version);
    if (decoded.ok) {
      return decoded;
    }
  }
  return {};
}

}  // namespace

std::string FormatQrPayloadForDisplay(std::string_view raw_payload,
                                      size_t max_chars) {
  const View trimmed = TrimAsciiWhitespace(raw_payload);
  std::string out;
  out.reserve(std::min(trimmed.size(), max_chars + 3));

  size_t emitted_chars = 0;
  bool truncated = false;
  for (size_t i = 0; i < trimmed.size();) {
    const unsigned char b0 = static_cast<unsigned char>(trimmed[i]);
    if (b0 < 0x80) {
      ++i;
      if (b0 < 0x20 || b0 == 0x7F) {
        if (!out.empty() && out.back() != ' ') {
          if (emitted_chars >= max_chars) {
            truncated = true;
            break;
          }
          out.push_back(' ');
          ++emitted_chars;
        }
        continue;
      }
      if (emitted_chars >= max_chars) {
        truncated = true;
        break;
      }
      out.push_back(static_cast<char>(b0));
      ++emitted_chars;
      continue;
    }

    size_t len = 1;
    uint32_t cp = 0;
    if ((b0 & 0xE0) == 0xC0) {
      len = 2;
      cp = b0 & 0x1F;
    } else if ((b0 & 0xF0) == 0xE0) {
      len = 3;
      cp = b0 & 0x0F;
    } else if ((b0 & 0xF8) == 0xF0) {
      len = 4;
      cp = b0 & 0x07;
    } else {
      ++i;
      continue;
    }
    if (i + len > trimmed.size()) {
      break;
    }
    bool valid_utf8 = true;
    for (size_t k = 1; k < len; ++k) {
      const unsigned char bk = static_cast<unsigned char>(trimmed[i + k]);
      if ((bk & 0xC0) != 0x80) {
        valid_utf8 = false;
        break;
      }
      cp = (cp << 6) | (bk & 0x3F);
    }
    if (!valid_utf8) {
      ++i;
      continue;
    }
    // Strip invisible bidi overrides and zero-width format characters.
    const bool is_bidi_or_invisible =
        cp == 0x00AD || cp == 0x034F || (cp >= 0x200B && cp <= 0x200F) ||
        (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x2069) ||
        cp == 0xFEFF;
    if (!is_bidi_or_invisible) {
      if (emitted_chars >= max_chars) {
        truncated = true;
        break;
      }
      out.append(trimmed.data() + i, len);
      ++emitted_chars;
    }
    i += len;
  }

  if (truncated) {
    out.append("...");
  }
  return out;
}

QrInspectionResult InspectDecodedQrPayload(std::string_view raw_payload,
                                           const QrInspectionContext& ctx) {
  QrInspectionResult result;
  const View trimmed = TrimAsciiWhitespace(raw_payload);
  result.raw_payload.assign(trimmed.data(), trimmed.size());
  result.display_payload = FormatQrPayloadForDisplay(trimmed);

  if (trimmed.empty()) {
    result.payload_kind = QrPayloadKind::kEmpty;
    result.verdict = QrRiskVerdict::kCaution;
    result.verdict_label = VerdictLabelFor(result.verdict);
    result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
    result.summary = "No readable QR code was found in this image.";
    return result;
  }

  const std::string control_stripped = StripUrlControlChars(trimmed);
  const std::string lower_head = ToLowerAscii(
      View(control_stripped)
          .substr(0, std::min<size_t>(control_stripped.size(), 24)));

  // 1. Standard non-URL QR structured payloads checked before scheme parsing.
  if (lower_head.starts_with("wifi:")) {
    result.payload_kind = QrPayloadKind::kWifiConfig;
    result.scheme = "wifi";
    const std::string auth = ToLowerAscii(ExtractWifiField(trimmed, "t:"));
    const std::string ssid =
        FormatQrPayloadForDisplay(ExtractWifiField(trimmed, "s:"), 64);
    if (auth.empty() || auth == "nopass") {
      result.verdict = QrRiskVerdict::kCaution;
      PushUniqueReason(
          &result.reasons,
          "This QR code joins an unencrypted Wi-Fi network" +
              (ssid.empty() ? std::string(".") : (" (" + ssid + ").")));
    } else {
      result.verdict = QrRiskVerdict::kSafe;
      PushUniqueReason(
          &result.reasons,
          "This QR code contains Wi-Fi network settings" +
              (ssid.empty() ? std::string(".") : (" for " + ssid + ".")));
    }
    result.verdict_label = VerdictLabelFor(result.verdict);
    result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
    result.summary = result.reasons.front();
    return result;
  }

  if (lower_head.starts_with("begin:vcard") ||
      lower_head.starts_with("mecard:") ||
      lower_head.starts_with("begin:vevent")) {
    result.payload_kind = QrPayloadKind::kContactOrEvent;
    result.verdict = QrRiskVerdict::kSafe;
    PushUniqueReason(
        &result.reasons,
        "This QR code contains contact or calendar details, not a website link.");
    result.verdict_label = VerdictLabelFor(result.verdict);
    result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
    result.summary = result.reasons.front();
    return result;
  }

  if (LooksLikeEmvPaymentQr(trimmed)) {
    result.payload_kind = QrPayloadKind::kPaymentOrUpi;
    result.verdict = QrRiskVerdict::kCaution;
    PushUniqueReason(
        &result.reasons,
        "This QR code contains a merchant payment payload. Verify the recipient "
        "and amount directly before paying.");
    result.verdict_label = VerdictLabelFor(result.verdict);
    result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
    result.summary = result.reasons.front();
    return result;
  }

  if (LooksLikeLightningInvoice(ToLowerAscii(trimmed))) {
    result.payload_kind = QrPayloadKind::kCryptoAddress;
    result.verdict = QrRiskVerdict::kCaution;
    PushUniqueReason(
        &result.reasons,
        "This QR code contains a cryptocurrency Lightning payment invoice. "
        "Transfers cannot be reversed once sent.");
    result.verdict_label = VerdictLabelFor(result.verdict);
    result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
    result.summary = result.reasons.front();
    return result;
  }

  // 2. Scheme-based analysis.
  std::string scheme;
  View after_colon;
  const bool has_scheme =
      ExtractScheme(control_stripped, &scheme, &after_colon);
  if (has_scheme) {
    result.scheme = scheme;

    // 2a. Dangerous non-web and OS command/handler schemes.
    if (IsDangerousExtraScheme(scheme)) {
      const DestinationRiskReport base_report = AnalyzeQrPayload(trimmed);
      result.payload_kind = QrPayloadKind::kDangerousScheme;
      result.verdict = QrRiskVerdict::kDangerous;
      result.open_allowed = false;
      result.open_blocked = true;
      result.url_risk_flags =
          base_report.flags |
          static_cast<uint32_t>(DestinationRiskFlag::kDangerousScheme);
      for (const std::string& reason : base_report.reasons) {
        PushUniqueReason(&result.reasons, reason);
      }
      if (result.reasons.empty()) {
        PushUniqueReason(
            &result.reasons,
            "This QR code uses the '" + scheme +
                ":' scheme, which can launch local tools or commands instead "
                "of opening a normal web page.");
      }
      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      result.summary = result.reasons.front();
      return result;
    }

    // 2b. HTTP(S) web URL inspection via AnalyzeQrPayload + Lookalike + Scam.
    if (scheme == "http" || scheme == "https") {
      result.raw_payload = control_stripped;
      const DestinationRiskReport base_report =
          AnalyzeQrPayload(control_stripped);
      result.payload_kind = QrPayloadKind::kWebUrl;
      result.is_navigable_web_url = true;
      result.open_allowed = true;
      result.host = base_report.host;
      result.embedded_target = base_report.embedded_target;
      result.url_risk_flags = base_report.flags;

      if (base_report.level == DestinationRiskLevel::kDanger) {
        EscalateVerdict(&result, QrRiskVerdict::kDangerous);
      } else if (base_report.level == DestinationRiskLevel::kCaution) {
        EscalateVerdict(&result, QrRiskVerdict::kCaution);
      }
      for (const std::string& reason : base_report.reasons) {
        PushUniqueReason(&result.reasons, reason);
      }

      if (ctx.scam_list_matched) {
        EscalateVerdict(&result, QrRiskVerdict::kDangerous);
        PushUniqueReason(
            &result.reasons,
            "This website is on Boring Browser's scam and phishing blocklist.");
      }

      std::string lookalike = ctx.lookalike_brand;
      if (lookalike.empty() && !result.host.empty() &&
          !HasRiskFlag(base_report, DestinationRiskFlag::kRawIpHost)) {
        const std::string reg = RegistrableDomainForLookalike(result.host);
        lookalike = boring::FindLookalikeBrandInAddress(result.host, reg);
      }
      if (!lookalike.empty()) {
        result.lookalike_brand = lookalike;
        EscalateVerdict(&result, QrRiskVerdict::kDangerous);
        PushUniqueReason(
            &result.reasons,
            "This web address looks like an imitation of " + lookalike + ".");
      }

      // Also scan redirect query params for extra dangerous OS schemes that
      // AnalyzeQrPayload does not unpack (e.g. ms-msdt:, search-ms:, cmd:).
      if (result.embedded_target.empty()) {
        const size_t hash_pos = control_stripped.find('#');
        const View before_hash =
            hash_pos == View::npos
                ? View(control_stripped)
                : View(control_stripped).substr(0, hash_pos);
        const size_t q_pos = before_hash.find('?');
        if (q_pos != View::npos && q_pos + 1 < before_hash.size()) {
          const View query = before_hash.substr(q_pos + 1);
          size_t pos = 0;
          while (pos < query.size()) {
            const size_t amp = query.find('&', pos);
            const View pair = amp == View::npos
                                  ? query.substr(pos)
                                  : query.substr(pos, amp - pos);
            pos = (amp == View::npos) ? query.size() : amp + 1;
            const size_t eq = pair.find('=');
            if (eq == View::npos || eq == 0 || eq + 1 >= pair.size()) {
              continue;
            }
            const View raw_val = pair.substr(eq + 1);
            auto percent_decode = [](View in) -> std::string {
              auto hex_val = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
                if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
                return -1;
              };
              std::string out;
              out.reserve(in.size());
              for (size_t i = 0; i < in.size(); ++i) {
                if (in[i] == '%' && i + 2 < in.size()) {
                  const int hi = hex_val(in[i + 1]);
                  const int lo = hex_val(in[i + 2]);
                  if (hi >= 0 && lo >= 0) {
                    out.push_back(static_cast<char>((hi << 4) | lo));
                    i += 2;
                    continue;
                  }
                }
                out.push_back(in[i]);
              }
              return out;
            };
            std::string decoded_val = percent_decode(raw_val);
            if (decoded_val.find('%') != std::string::npos) {
              decoded_val = percent_decode(decoded_val);
            }
            const std::string cand =
                StripUrlControlChars(TrimAsciiWhitespace(decoded_val));
            std::string cand_scheme;
            View cand_rest;
            if (ExtractScheme(cand, &cand_scheme, &cand_rest) &&
                IsDangerousExtraScheme(cand_scheme)) {
              result.embedded_target = cand;
              break;
            }
          }
        }
      }

      // Inspect open-redirect embedded targets for dangerous schemes and
      // phishing lookalike brands so redirect wrappers cannot downgrade
      // Dangerous destinations to Caution.
      if (!result.embedded_target.empty()) {
        const std::string emb_clean =
            StripUrlControlChars(TrimAsciiWhitespace(result.embedded_target));
        std::string emb_scheme;
        View emb_rest;
        if (ExtractScheme(emb_clean, &emb_scheme, &emb_rest)) {
          if (IsDangerousExtraScheme(emb_scheme)) {
            result.url_risk_flags |=
                static_cast<uint32_t>(DestinationRiskFlag::kDangerousScheme);
            EscalateVerdict(&result, QrRiskVerdict::kDangerous);
            PushUniqueReason(
                &result.reasons,
                "The redirect target uses the '" + emb_scheme +
                    ":' scheme, which can launch local tools or scripts "
                    "instead of opening a web page.");
          } else if (emb_scheme == "http" || emb_scheme == "https") {
            const DestinationRiskReport emb_report =
                AnalyzeQrPayload(emb_clean);
            if (!emb_report.host.empty() &&
                !HasRiskFlag(emb_report, DestinationRiskFlag::kRawIpHost)) {
              const std::string emb_reg =
                  RegistrableDomainForLookalike(emb_report.host);
              const std::string emb_lookalike =
                  boring::FindLookalikeBrandInAddress(emb_report.host, emb_reg);
              if (!emb_lookalike.empty()) {
                if (result.lookalike_brand.empty()) {
                  result.lookalike_brand = emb_lookalike;
                }
                EscalateVerdict(&result, QrRiskVerdict::kDangerous);
                PushUniqueReason(
                    &result.reasons,
                    "The redirect target looks like an imitation of " +
                        emb_lookalike + ".");
              }
            }
          }
        }
      }

      if (scheme == "http" && !result.host.empty() &&
          !IsLocalhostHost(result.host)) {
        EscalateVerdict(&result, QrRiskVerdict::kCaution);
        PushUniqueReason(
            &result.reasons,
            "This link uses unencrypted HTTP instead of HTTPS.");
      }

      if (result.verdict == QrRiskVerdict::kDangerous) {
        result.requires_extra_confirm = true;
      }

      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      if (result.reasons.empty()) {
        result.summary =
            "No destination risks detected. Confirm the web address before "
            "opening.";
      } else if (result.reasons.size() == 1) {
        result.summary = result.reasons.front();
      } else {
        result.summary = result.reasons.front() + " (" +
                         std::to_string(result.reasons.size()) +
                         " risk signals found.)";
      }
      return result;
    }

    // 2c. Phone call links.
    if (scheme == "tel" || scheme == "callto") {
      result.payload_kind = QrPayloadKind::kPhoneCall;
      result.verdict = QrRiskVerdict::kCaution;
      PushUniqueReason(
          &result.reasons,
          "This QR code starts a phone call. Verify the number independently "
          "before dialing, as support scams often use QR codes.");
      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      result.summary = result.reasons.front();
      return result;
    }

    // 2d. Payment / UPI links.
    if (IsPaymentScheme(scheme)) {
      result.payload_kind = QrPayloadKind::kPaymentOrUpi;
      result.verdict = QrRiskVerdict::kCaution;
      PushUniqueReason(
          &result.reasons,
          "This QR code requests a payment transfer. Confirm the recipient and "
          "amount directly before paying.");
      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      result.summary = result.reasons.front();
      return result;
    }

    // 2e. Crypto payment links.
    if (IsCryptoScheme(scheme)) {
      result.payload_kind = QrPayloadKind::kCryptoAddress;
      result.verdict = QrRiskVerdict::kCaution;
      PushUniqueReason(
          &result.reasons,
          "This QR code contains a cryptocurrency payment request. Transfers "
          "cannot be reversed once sent.");
      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      result.summary = result.reasons.front();
      return result;
    }

    // 2f. SMS / Email links.
    if (scheme == "mailto" || scheme == "matmsg") {
      result.payload_kind = QrPayloadKind::kSmsOrEmail;
      result.verdict = QrRiskVerdict::kSafe;
      PushUniqueReason(&result.reasons,
                       "This QR code prepares an email message draft.");
      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      result.summary = result.reasons.front();
      return result;
    }
    if (scheme == "sms" || scheme == "smsto") {
      result.payload_kind = QrPayloadKind::kSmsOrEmail;
      result.verdict = QrRiskVerdict::kCaution;
      PushUniqueReason(
          &result.reasons,
          "This QR code prepares an SMS text message. Check the recipient "
          "before sending.");
      result.verdict_label = VerdictLabelFor(result.verdict);
      result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
      result.summary = result.reasons.front();
      return result;
    }
  }

  // 3. Plain text fallback.
  result.payload_kind = QrPayloadKind::kPlainText;
  result.verdict = QrRiskVerdict::kSafe;
  PushUniqueReason(
      &result.reasons,
      "This QR code contains plain text, not a clickable website link.");
  result.verdict_label = VerdictLabelFor(result.verdict);
  result.payload_kind_label = PayloadKindLabelFor(result.payload_kind);
  result.summary = result.reasons.front();
  return result;
}

QrDecodeResult DecodeQrFromGrayscale(const uint8_t* gray,
                                     int width,
                                     int height,
                                     int stride) {
  QrDecodeResult err;
  if (!gray) {
    err.error = "null_buffer";
    return err;
  }
  if (width < kMinQrDimension || height < kMinQrDimension ||
      width > kMaxQrDecodeDimension || height > kMaxQrDecodeDimension) {
    err.error = "dimension_out_of_bounds";
    return err;
  }
  if (stride == 0) {
    stride = width;
  }
  if (stride < width || stride > kMaxQrDecodeDimension * 4) {
    err.error = "invalid_stride";
    return err;
  }

  const int threshold = ComputeOtsuThreshold(gray, width, height, stride);
  if (threshold < 0) {
    err.error = "low_contrast";
    return err;
  }

  const size_t pixel_count =
      static_cast<size_t>(width) * static_cast<size_t>(height);
  std::vector<uint8_t> bits(pixel_count, 0);

  for (int invert = 0; invert < 2; ++invert) {
    for (int y = 0; y < height; ++y) {
      const uint8_t* src_row =
          gray + static_cast<size_t>(y) * static_cast<size_t>(stride);
      uint8_t* dst_row =
          bits.data() + static_cast<size_t>(y) * static_cast<size_t>(width);
      if (invert == 0) {
        for (int x = 0; x < width; ++x) {
          dst_row[x] = src_row[x] <= threshold ? 1U : 0U;
        }
      } else {
        for (int x = 0; x < width; ++x) {
          dst_row[x] = src_row[x] > threshold ? 1U : 0U;
        }
      }
    }

    const std::vector<FinderCluster> clusters =
        FindFinderPatterns(bits, width, height);
    if (clusters.size() < 3) {
      continue;
    }
    const std::vector<FinderTriple> triples = SelectFinderTriples(clusters);
    const size_t max_triples = std::min<size_t>(triples.size(), 6);
    for (size_t t = 0; t < max_triples; ++t) {
      QrDecodeResult decoded = SampleAndDecode(bits, width, height, triples[t]);
      if (decoded.ok) {
        return decoded;
      }
    }
  }

  err.error = "no_qr_found";
  return err;
}

QrDecodeResult DecodeQrFromGrayscale(const std::vector<uint8_t>& gray,
                                     int width,
                                     int height) {
  QrDecodeResult err;
  if (width < kMinQrDimension || height < kMinQrDimension ||
      width > kMaxQrDecodeDimension || height > kMaxQrDecodeDimension) {
    err.error = "dimension_out_of_bounds";
    return err;
  }
  const size_t needed =
      static_cast<size_t>(width) * static_cast<size_t>(height);
  if (gray.size() < needed) {
    err.error = "buffer_too_small";
    return err;
  }
  return DecodeQrFromGrayscale(gray.data(), width, height, width);
}

}  // namespace boring::guards
