// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production screenshot geometry,
// HiDPI scaling, drag-rect normalization, bounded full-page tile planner, and
// safe default PNG filename sanitizer in screenshot_geometry.cc.
// See boring-core/tools/tests/test_screenshot.py.

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/screenshot/screenshot_geometry.h"

namespace ss = boring::screenshot;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string FromHexStr(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  std::string out;
  out.reserve(s.size() * 2);
  char buf[3];
  for (unsigned char c : s) {
    std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(c));
    out.append(buf, 2);
  }
  return out;
}

double ParseDoubleToken(const std::string& token) {
  if (token == "nan" || token == "NaN") {
    return std::numeric_limits<double>::quiet_NaN();
  }
  if (token == "inf" || token == "+inf" || token == "Inf") {
    return std::numeric_limits<double>::infinity();
  }
  if (token == "-inf" || token == "-Inf") {
    return -std::numeric_limits<double>::infinity();
  }
  return std::strtod(token.c_str(), nullptr);
}

std::string RectJson(const ss::Rect& r) {
  std::ostringstream os;
  os << "{\"x\":" << r.x << ",\"y\":" << r.y << ",\"width\":" << r.width
     << ",\"height\":" << r.height << "}";
  return os.str();
}

std::string SizeJson(const ss::Size& s) {
  std::ostringstream os;
  os << "{\"width\":" << s.width << ",\"height\":" << s.height << "}";
  return os.str();
}

std::string PlanToJson(const ss::FullPagePlan& plan) {
  std::ostringstream os;
  os << "{\"ok\":" << (plan.ok ? "true" : "false")
     << ",\"document_dip\":" << SizeJson(plan.document_dip)
     << ",\"viewport_dip\":" << SizeJson(plan.viewport_dip)
     << ",\"device_scale_factor\":" << plan.device_scale_factor
     << ",\"planned_dip\":" << SizeJson(plan.planned_dip)
     << ",\"output_px\":" << SizeJson(plan.output_px)
     << ",\"estimated_buffer_bytes\":" << plan.estimated_buffer_bytes
     << ",\"truncated\":" << (plan.truncated ? "true" : "false")
     << ",\"truncation_reason\":\""
     << ss::TruncationReasonToString(plan.truncation_reason)
     << "\",\"tiles\":[";
  for (size_t i = 0; i < plan.tiles.size(); ++i) {
    if (i > 0) os << ",";
    const ss::CaptureTile& t = plan.tiles[i];
    os << "{\"index\":" << t.index << ",\"scroll_x_dip\":" << t.scroll_x_dip
       << ",\"scroll_y_dip\":" << t.scroll_y_dip
       << ",\"src_rect_dip\":" << RectJson(t.src_rect_dip)
       << ",\"src_rect_px\":" << RectJson(t.src_rect_px)
       << ",\"dst_origin_px\":{\"x\":" << t.dst_origin_px.x
       << ",\"y\":" << t.dst_origin_px.y << "}"
       << ",\"dst_size_px\":" << SizeJson(t.dst_size_px) << "}";
  }
  os << "]}";
  return os.str();
}

}  // namespace

int main() {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);

  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) {
      continue;
    }
    std::istringstream in(line);
    std::string cmd;
    in >> cmd;

    if (cmd == "SCALE_VALID") {
      std::string tok;
      in >> tok;
      const double s = ParseDoubleToken(tok);
      std::cout << (ss::IsValidDeviceScaleFactor(s) ? 1 : 0) << " "
                << ss::SanitizeDeviceScaleFactor(s) << "\n";
    } else if (cmd == "DIP_TO_PX") {
      int32_t x = 0, y = 0, w = 0, h = 0, bw = 0, bh = 0;
      std::string scale_tok;
      in >> x >> y >> w >> h >> scale_tok >> bw >> bh;
      const ss::Rect out = ss::DipRectToPhysicalPx(
          ss::Rect{x, y, w, h}, ParseDoubleToken(scale_tok), ss::Size{bw, bh});
      std::cout << out.x << " " << out.y << " " << out.width << " "
                << out.height << "\n";
    } else if (cmd == "PX_TO_DIP") {
      int32_t x = 0, y = 0, w = 0, h = 0, bw = 0, bh = 0;
      std::string scale_tok;
      in >> x >> y >> w >> h >> scale_tok >> bw >> bh;
      const ss::Rect out = ss::PhysicalPxRectToDip(
          ss::Rect{x, y, w, h}, ParseDoubleToken(scale_tok), ss::Size{bw, bh});
      std::cout << out.x << " " << out.y << " " << out.width << " "
                << out.height << "\n";
    } else if (cmd == "ROUNDTRIP") {
      int32_t x = 0, y = 0, w = 0, h = 0;
      std::string scale_tok;
      in >> x >> y >> w >> h >> scale_tok;
      const double s = ParseDoubleToken(scale_tok);
      const ss::Rect px = ss::DipRectToPhysicalPx(ss::Rect{x, y, w, h}, s);
      const ss::Rect back = ss::PhysicalPxRectToDip(px, s);
      std::cout << px.x << " " << px.y << " " << px.width << " " << px.height
                << " " << back.x << " " << back.y << " " << back.width << " "
                << back.height << "\n";
    } else if (cmd == "DRAG") {
      std::string sx_t, sy_t, ex_t, ey_t;
      int32_t vw = 0, vh = 0, min_side = 1;
      in >> sx_t >> sy_t >> ex_t >> ey_t >> vw >> vh >> min_side;
      const ss::DragSelectionResult res = ss::NormalizeAndClampDragRect(
          ParseDoubleToken(sx_t), ParseDoubleToken(sy_t),
          ParseDoubleToken(ex_t), ParseDoubleToken(ey_t), ss::Size{vw, vh},
          min_side);
      std::cout << (res.valid ? 1 : 0) << " " << res.rect.x << " "
                << res.rect.y << " " << res.rect.width << " "
                << res.rect.height << " " << (res.was_inverted_x ? 1 : 0)
                << " " << (res.was_inverted_y ? 1 : 0) << " "
                << (res.was_clamped ? 1 : 0) << "\n";
    } else if (cmd == "CLAMP") {
      int32_t x = 0, y = 0, w = 0, h = 0, bw = 0, bh = 0;
      in >> x >> y >> w >> h >> bw >> bh;
      const ss::Rect out =
          ss::ClampRectToBounds(ss::Rect{x, y, w, h}, ss::Size{bw, bh});
      std::cout << out.x << " " << out.y << " " << out.width << " "
                << out.height << "\n";
    } else if (cmd == "BUFFER_BYTES") {
      int32_t w = 0, h = 0;
      in >> w >> h;
      const std::optional<uint64_t> bytes =
          ss::ComputeDecodedBufferBytes(ss::Size{w, h});
      const bool exceeds = ss::ExceedsCaptureLimits(ss::Size{w, h});
      if (bytes.has_value()) {
        std::cout << "1 " << *bytes << " " << (exceeds ? 1 : 0) << "\n";
      } else {
        std::cout << "0 0 " << (exceeds ? 1 : 0) << "\n";
      }
    } else if (cmd == "PLAN") {
      int32_t doc_w = 0, doc_h = 0, vp_w = 0, vp_h = 0;
      std::string scale_tok;
      int32_t max_w = 0, max_h = 0;
      uint64_t max_bytes = 0;
      uint32_t max_tiles = 0;
      in >> doc_w >> doc_h >> vp_w >> vp_h >> scale_tok >> max_w >> max_h >>
          max_bytes >> max_tiles;
      ss::CaptureLimits limits;
      limits.max_width_px = max_w;
      limits.max_height_px = max_h;
      limits.max_buffer_bytes = max_bytes;
      limits.max_tiles = max_tiles;
      const ss::FullPagePlan plan = ss::PlanFullPageCapture(
          ss::Size{doc_w, doc_h}, ss::Size{vp_w, vp_h},
          ParseDoubleToken(scale_tok), limits);
      std::cout << ToHexStr(PlanToJson(plan)) << "\n";
    } else if (cmd == "SANITIZE_HOST") {
      std::string hex_raw;
      size_t max_len = ss::kMaxSanitizedHostLength;
      in >> hex_raw >> max_len;
      const std::string sanitized =
          ss::SanitizeHostForFilename(FromHexStr(hex_raw), max_len);
      std::cout << ToHexStr(sanitized) << "\n";
    } else if (cmd == "FILENAME") {
      ss::Timestamp ts;
      std::string hex_raw;
      in >> ts.year >> ts.month >> ts.day >> ts.hour >> ts.minute >>
          ts.second >> hex_raw;
      const std::string name =
          ss::BuildDefaultScreenshotFilename(ts, FromHexStr(hex_raw));
      std::cout << ToHexStr(name) << " "
                << (ss::IsSafeScreenshotFilename(name) ? 1 : 0) << "\n";
    } else if (cmd == "IS_SAFE_NAME") {
      std::string hex_name;
      in >> hex_name;
      const std::string name = FromHexStr(hex_name);
      std::cout << (ss::IsSafeScreenshotFilename(name) ? 1 : 0) << " "
                << (ss::IsWindowsReservedDeviceName(name) ? 1 : 0) << "\n";
    } else {
      std::cerr << "Unknown command: " << cmd << "\n";
      return 2;
    }
  }
  return 0;
}
