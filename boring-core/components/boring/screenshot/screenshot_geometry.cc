// Copyright 2026 boring. BSD style license.

#include "components/boring/screenshot/screenshot_geometry.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>

namespace boring::screenshot {

namespace {

constexpr int32_t kInt32Max = std::numeric_limits<int32_t>::max();
constexpr int32_t kInt32Min = std::numeric_limits<int32_t>::min();

int32_t ClampDoubleToInt32(double value) {
  if (!std::isfinite(value)) {
    return 0;
  }
  const double clamped = std::clamp(value, static_cast<double>(kInt32Min),
                                    static_cast<double>(kInt32Max));
  return static_cast<int32_t>(std::llround(clamped));
}

int32_t ClampInt64ToInt32(int64_t value) {
  if (value > static_cast<int64_t>(kInt32Max)) {
    return kInt32Max;
  }
  if (value < static_cast<int64_t>(kInt32Min)) {
    return kInt32Min;
  }
  return static_cast<int32_t>(value);
}

int32_t RoundScaledCoordinate(int64_t coord, double scale) {
  const double scaled = static_cast<double>(coord) * scale;
  return ClampDoubleToInt32(scaled);
}

int32_t RoundUnscaledCoordinate(int64_t coord, double scale) {
  const double unscaled = static_cast<double>(coord) / scale;
  return ClampDoubleToInt32(unscaled);
}

CaptureLimits SanitizeLimits(const CaptureLimits& raw) {
  CaptureLimits out;
  out.max_width_px =
      raw.max_width_px > 0
          ? std::min(raw.max_width_px, kMaxCaptureDimensionPx)
          : kMaxCaptureDimensionPx;
  out.max_height_px =
      raw.max_height_px > 0
          ? std::min(raw.max_height_px, kMaxCaptureDimensionPx)
          : kMaxCaptureDimensionPx;
  out.max_buffer_bytes =
      raw.max_buffer_bytes >= kBytesPerPixel
          ? std::min(raw.max_buffer_bytes, kMaxDecodedBufferBytes)
          : kMaxDecodedBufferBytes;
  out.max_tiles =
      raw.max_tiles > 0 ? std::min(raw.max_tiles, kMaxFullPageTiles)
                        : kMaxFullPageTiles;
  return out;
}

char AsciiLower(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

bool AsciiEqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiLower(a[i]) != AsciiLower(b[i])) {
      return false;
    }
  }
  return true;
}

bool IsUrlSchemeChar(char c) {
  return IsAsciiAlnum(c) || c == '+' || c == '-' || c == '.';
}

// Extracts the host-like authority slice when `raw` looks like a URL
// (scheme://...). For non-authority schemes (about:, data:, javascript:,
// blob:, mailto:, file:///...), returns an empty string_view so local paths or
// payloads never leak into default screenshot filenames.
std::string_view ExtractHostCandidate(std::string_view raw) {
  // Trim leading/trailing ASCII whitespace first.
  while (!raw.empty() && static_cast<unsigned char>(raw.front()) <= 0x20) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() && static_cast<unsigned char>(raw.back()) <= 0x20) {
    raw.remove_suffix(1);
  }
  if (raw.empty()) {
    return {};
  }

  // Check for "scheme://..." form.
  const size_t scheme_sep = raw.find("://");
  if (scheme_sep != std::string_view::npos && scheme_sep > 0 &&
      IsAsciiAlpha(raw[0])) {
    bool valid_scheme = true;
    for (size_t i = 1; i < scheme_sep; ++i) {
      if (!IsUrlSchemeChar(raw[i])) {
        valid_scheme = false;
        break;
      }
    }
    if (valid_scheme) {
      const std::string_view scheme = raw.substr(0, scheme_sep);
      if (AsciiEqualsIgnoreCase(scheme, "file") ||
          AsciiEqualsIgnoreCase(scheme, "data") ||
          AsciiEqualsIgnoreCase(scheme, "javascript") ||
          AsciiEqualsIgnoreCase(scheme, "about") ||
          AsciiEqualsIgnoreCase(scheme, "blob")) {
        return {};
      }
      std::string_view rest = raw.substr(scheme_sep + 3);
      // Slice authority up to first '/', '\\', '?', or '#'.
      size_t auth_end = rest.size();
      for (size_t i = 0; i < rest.size(); ++i) {
        const char ch = rest[i];
        if (ch == '/' || ch == '\\' || ch == '?' || ch == '#') {
          auth_end = i;
          break;
        }
      }
      std::string_view authority = rest.substr(0, auth_end);
      // Strip userinfo (user:pass@) so credentials never enter filenames.
      const size_t at_pos = authority.rfind('@');
      if (at_pos != std::string_view::npos) {
        authority.remove_prefix(at_pos + 1);
      }
      // Strip bracketed IPv6 literal + optional :port, or host:port.
      if (!authority.empty() && authority.front() == '[') {
        const size_t close_bracket = authority.find(']');
        if (close_bracket != std::string_view::npos) {
          return authority.substr(1, close_bracket - 1);
        }
        return authority;
      }
      const size_t colon_pos = authority.rfind(':');
      if (colon_pos != std::string_view::npos) {
        // Verify everything after ':' looks like a numeric port before stripping.
        const std::string_view maybe_port = authority.substr(colon_pos + 1);
        bool all_digits = !maybe_port.empty();
        for (char c : maybe_port) {
          if (!IsAsciiDigit(c)) {
            all_digits = false;
            break;
          }
        }
        if (all_digits) {
          authority = authority.substr(0, colon_pos);
        }
      }
      return authority;
    }
  }

  // Non-authority special schemes without "://" (e.g., about:blank,
  // data:text/html, javascript:alert(1), mailto:a@b, file:/C:/...).
  const size_t colon = raw.find(':');
  if (colon != std::string_view::npos && colon > 0 && IsAsciiAlpha(raw[0])) {
    const std::string_view prefix = raw.substr(0, colon);
    if (AsciiEqualsIgnoreCase(prefix, "about") ||
        AsciiEqualsIgnoreCase(prefix, "data") ||
        AsciiEqualsIgnoreCase(prefix, "javascript") ||
        AsciiEqualsIgnoreCase(prefix, "blob") ||
        AsciiEqualsIgnoreCase(prefix, "mailto") ||
        AsciiEqualsIgnoreCase(prefix, "file") ||
        AsciiEqualsIgnoreCase(prefix, "view-source")) {
      return {};
    }
  }

  return raw;
}

bool IsTrimEdgeChar(char c) {
  return c == '.' || c == '-' || c == '_';
}

void TrimEdgePunctuation(std::string* text) {
  size_t start = 0;
  while (start < text->size() && IsTrimEdgeChar((*text)[start])) {
    ++start;
  }
  size_t end = text->size();
  while (end > start && IsTrimEdgeChar((*text)[end - 1])) {
    --end;
  }
  if (start == 0 && end == text->size()) {
    return;
  }
  *text = text->substr(start, end - start);
}

bool HasForbiddenWindowsFilenameChar(char c) {
  const unsigned char uc = static_cast<unsigned char>(c);
  if (uc < 0x20 || uc == 0x7F) {
    return true;
  }
  switch (c) {
    case '<':
    case '>':
    case ':':
    case '"':
    case '/':
    case '\\':
    case '|':
    case '?':
    case '*':
      return true;
    default:
      return false;
  }
}

}  // namespace

bool IsValidDeviceScaleFactor(double scale) {
  return std::isfinite(scale) && scale >= kMinDeviceScaleFactor &&
         scale <= kMaxDeviceScaleFactor;
}

double SanitizeDeviceScaleFactor(double scale) {
  if (!std::isfinite(scale) || scale <= 0.0) {
    return kDefaultDeviceScaleFactor;
  }
  return std::clamp(scale, kMinDeviceScaleFactor, kMaxDeviceScaleFactor);
}

std::optional<uint64_t> ComputeDecodedBufferBytes(Size physical_size) {
  if (physical_size.IsEmpty()) {
    return std::nullopt;
  }
  const uint64_t w = static_cast<uint64_t>(physical_size.width);
  const uint64_t h = static_cast<uint64_t>(physical_size.height);
  constexpr uint64_t kMaxUint64 = std::numeric_limits<uint64_t>::max();
  if (w > kMaxUint64 / h) {
    return std::nullopt;
  }
  const uint64_t pixels = w * h;
  if (pixels > kMaxUint64 / kBytesPerPixel) {
    return std::nullopt;
  }
  return pixels * kBytesPerPixel;
}

bool ExceedsCaptureLimits(Size physical_size, const CaptureLimits& limits) {
  if (physical_size.IsEmpty()) {
    return true;
  }
  const CaptureLimits safe = SanitizeLimits(limits);
  if (physical_size.width > safe.max_width_px ||
      physical_size.height > safe.max_height_px) {
    return true;
  }
  const std::optional<uint64_t> bytes =
      ComputeDecodedBufferBytes(physical_size);
  return !bytes.has_value() || *bytes > safe.max_buffer_bytes;
}

Size DipSizeToPhysicalPx(Size dip_size, double device_scale_factor) {
  if (dip_size.IsEmpty()) {
    return Size{};
  }
  const double scale = SanitizeDeviceScaleFactor(device_scale_factor);
  const int32_t w =
      std::max<int32_t>(1, RoundScaledCoordinate(dip_size.width, scale));
  const int32_t h =
      std::max<int32_t>(1, RoundScaledCoordinate(dip_size.height, scale));
  return Size{w, h};
}

Rect DipRectToPhysicalPx(Rect dip_rect,
                         double device_scale_factor,
                         Size physical_bounds) {
  if (dip_rect.IsEmpty()) {
    return Rect{};
  }
  const double scale = SanitizeDeviceScaleFactor(device_scale_factor);
  const int32_t left = RoundScaledCoordinate(dip_rect.x, scale);
  const int32_t top = RoundScaledCoordinate(dip_rect.y, scale);
  int32_t right = RoundScaledCoordinate(dip_rect.right(), scale);
  int32_t bottom = RoundScaledCoordinate(dip_rect.bottom(), scale);

  if (right <= left) {
    right = ClampInt64ToInt32(static_cast<int64_t>(left) + 1);
  }
  if (bottom <= top) {
    bottom = ClampInt64ToInt32(static_cast<int64_t>(top) + 1);
  }

  Rect out{
      left,
      top,
      ClampInt64ToInt32(static_cast<int64_t>(right) -
                        static_cast<int64_t>(left)),
      ClampInt64ToInt32(static_cast<int64_t>(bottom) -
                        static_cast<int64_t>(top)),
  };
  if (!physical_bounds.IsEmpty()) {
    out = ClampRectToBounds(out, physical_bounds);
  }
  return out;
}

Rect PhysicalPxRectToDip(Rect physical_rect,
                         double device_scale_factor,
                         Size dip_bounds) {
  if (physical_rect.IsEmpty()) {
    return Rect{};
  }
  const double scale = SanitizeDeviceScaleFactor(device_scale_factor);
  const int32_t left = RoundUnscaledCoordinate(physical_rect.x, scale);
  const int32_t top = RoundUnscaledCoordinate(physical_rect.y, scale);
  int32_t right = RoundUnscaledCoordinate(physical_rect.right(), scale);
  int32_t bottom = RoundUnscaledCoordinate(physical_rect.bottom(), scale);

  if (right <= left) {
    right = ClampInt64ToInt32(static_cast<int64_t>(left) + 1);
  }
  if (bottom <= top) {
    bottom = ClampInt64ToInt32(static_cast<int64_t>(top) + 1);
  }

  Rect out{
      left,
      top,
      ClampInt64ToInt32(static_cast<int64_t>(right) -
                        static_cast<int64_t>(left)),
      ClampInt64ToInt32(static_cast<int64_t>(bottom) -
                        static_cast<int64_t>(top)),
  };
  if (!dip_bounds.IsEmpty()) {
    out = ClampRectToBounds(out, dip_bounds);
  }
  return out;
}

Rect ClampRectToBounds(Rect rect, Size bounds) {
  if (rect.IsEmpty() || bounds.IsEmpty()) {
    return Rect{};
  }
  const int64_t left =
      std::clamp<int64_t>(rect.x, 0, static_cast<int64_t>(bounds.width));
  const int64_t top =
      std::clamp<int64_t>(rect.y, 0, static_cast<int64_t>(bounds.height));
  const int64_t right =
      std::clamp<int64_t>(rect.right(), 0, static_cast<int64_t>(bounds.width));
  const int64_t bottom = std::clamp<int64_t>(
      rect.bottom(), 0, static_cast<int64_t>(bounds.height));

  if (right <= left || bottom <= top) {
    return Rect{};
  }
  return Rect{
      static_cast<int32_t>(left),
      static_cast<int32_t>(top),
      static_cast<int32_t>(right - left),
      static_cast<int32_t>(bottom - top),
  };
}

DragSelectionResult NormalizeAndClampDragRect(double start_x,
                                              double start_y,
                                              double end_x,
                                              double end_y,
                                              Size viewport_dip,
                                              int32_t min_side_dip) {
  DragSelectionResult result;
  if (viewport_dip.IsEmpty() || !std::isfinite(start_x) ||
      !std::isfinite(start_y) || !std::isfinite(end_x) ||
      !std::isfinite(end_y)) {
    return result;
  }

  const int32_t effective_min = std::max<int32_t>(1, min_side_dip);
  result.was_inverted_x = end_x < start_x;
  result.was_inverted_y = end_y < start_y;

  const double raw_left = std::min(start_x, end_x);
  const double raw_right = std::max(start_x, end_x);
  const double raw_top = std::min(start_y, end_y);
  const double raw_bottom = std::max(start_y, end_y);

  const double max_w = static_cast<double>(viewport_dip.width);
  const double max_h = static_cast<double>(viewport_dip.height);

  result.was_clamped = raw_left < 0.0 || raw_top < 0.0 || raw_right > max_w ||
                       raw_bottom > max_h;

  // Clamp in floating-point before integer rounding so huge out-of-bounds
  // values (e.g. 1e30 or -1e30) can never overflow int32/int64.
  const double clamped_left = std::clamp(raw_left, 0.0, max_w);
  const double clamped_right = std::clamp(raw_right, 0.0, max_w);
  const double clamped_top = std::clamp(raw_top, 0.0, max_h);
  const double clamped_bottom = std::clamp(raw_bottom, 0.0, max_h);

  const int32_t left = std::clamp<int32_t>(
      static_cast<int32_t>(std::llround(clamped_left)), 0, viewport_dip.width);
  const int32_t right = std::clamp<int32_t>(
      static_cast<int32_t>(std::llround(clamped_right)), 0, viewport_dip.width);
  const int32_t top = std::clamp<int32_t>(
      static_cast<int32_t>(std::llround(clamped_top)), 0, viewport_dip.height);
  const int32_t bottom =
      std::clamp<int32_t>(static_cast<int32_t>(std::llround(clamped_bottom)), 0,
                          viewport_dip.height);

  const int32_t width = right - left;
  const int32_t height = bottom - top;
  if (width < effective_min || height < effective_min) {
    return result;
  }

  result.rect = Rect{left, top, width, height};
  result.valid = true;
  return result;
}

FullPagePlan PlanFullPageCapture(Size document_dip,
                                 Size viewport_dip,
                                 double device_scale_factor,
                                 const CaptureLimits& limits) {
  FullPagePlan plan;
  if (document_dip.IsEmpty() || viewport_dip.IsEmpty()) {
    return plan;
  }

  const double scale = SanitizeDeviceScaleFactor(device_scale_factor);
  const CaptureLimits safe_limits = SanitizeLimits(limits);

  plan.document_dip = document_dip;
  plan.viewport_dip = viewport_dip;
  plan.device_scale_factor = scale;

  // Vertical full-page capture spans the viewport width (clamped to document
  // width only when document width is smaller than the viewport) and scrolls
  // vertically down the document height.
  const int32_t desired_w_dip = std::min(viewport_dip.width, document_dip.width);
  const int32_t desired_h_dip = document_dip.height;
  if (desired_w_dip <= 0 || desired_h_dip <= 0) {
    return plan;
  }

  // Compute ideal physical dimensions using double arithmetic to prevent
  // 32-bit overflow when malicious pages report gigantic dimensions.
  const double raw_w_px_d =
      std::max(1.0, std::round(static_cast<double>(desired_w_dip) * scale));
  const double raw_h_px_d =
      std::max(1.0, std::round(static_cast<double>(desired_h_dip) * scale));

  bool hit_width_cap = false;
  bool hit_height_cap = false;
  bool hit_memory_cap = false;
  bool hit_tiles_cap = false;

  int32_t bounded_w_px = 0;
  if (raw_w_px_d > static_cast<double>(safe_limits.max_width_px)) {
    bounded_w_px = safe_limits.max_width_px;
    hit_width_cap = true;
  } else {
    bounded_w_px = static_cast<int32_t>(raw_w_px_d);
  }

  int32_t bounded_h_px = 0;
  if (raw_h_px_d > static_cast<double>(safe_limits.max_height_px)) {
    bounded_h_px = safe_limits.max_height_px;
    hit_height_cap = true;
  } else {
    bounded_h_px = static_cast<int32_t>(raw_h_px_d);
  }

  // Enforce the decoded pixel memory budget (width * height * 4 <= max_bytes).
  const uint64_t row_bytes =
      static_cast<uint64_t>(bounded_w_px) * kBytesPerPixel;
  if (row_bytes == 0 || row_bytes > safe_limits.max_buffer_bytes) {
    // Even a single row exceeds the byte budget; clamp width down to fit at
    // least one pixel row safely.
    const uint64_t max_row_px = safe_limits.max_buffer_bytes / kBytesPerPixel;
    if (max_row_px == 0) {
      return plan;
    }
    bounded_w_px = static_cast<int32_t>(
        std::min<uint64_t>(static_cast<uint64_t>(bounded_w_px), max_row_px));
    hit_memory_cap = true;
  }

  const uint64_t effective_row_bytes =
      static_cast<uint64_t>(bounded_w_px) * kBytesPerPixel;
  const uint64_t max_rows_for_memory =
      safe_limits.max_buffer_bytes / effective_row_bytes;
  if (max_rows_for_memory == 0) {
    return plan;
  }
  if (static_cast<uint64_t>(bounded_h_px) > max_rows_for_memory) {
    bounded_h_px = static_cast<int32_t>(max_rows_for_memory);
    hit_memory_cap = true;
  }

  // Convert bounded physical dimensions back into planned DIP bounds without
  // exceeding the desired DIP area.
  int32_t planned_w_dip = desired_w_dip;
  if (hit_width_cap || hit_memory_cap) {
    planned_w_dip = std::clamp<int32_t>(
        static_cast<int32_t>(
            std::floor(static_cast<double>(bounded_w_px) / scale)),
        1, desired_w_dip);
  }

  int32_t planned_h_dip = desired_h_dip;
  if (hit_height_cap || hit_memory_cap) {
    planned_h_dip = std::clamp<int32_t>(
        static_cast<int32_t>(
            std::floor(static_cast<double>(bounded_h_px) / scale)),
        1, desired_h_dip);
  }

  // Enforce max tile count cap so a pathological tiny viewport cannot cause
  // thousands of scroll + compositor round-trips.
  const int64_t tile_step_dip = static_cast<int64_t>(viewport_dip.height);
  const int64_t max_dip_from_tiles =
      static_cast<int64_t>(safe_limits.max_tiles) * tile_step_dip;
  if (static_cast<int64_t>(planned_h_dip) > max_dip_from_tiles) {
    planned_h_dip = ClampInt64ToInt32(max_dip_from_tiles);
    hit_tiles_cap = true;
    const int32_t tile_capped_px =
        std::max<int32_t>(1, RoundScaledCoordinate(planned_h_dip, scale));
    bounded_h_px = std::min(bounded_h_px, tile_capped_px);
  }

  // Final safeguard: output_px must strictly match the planned DIP extent
  // without ever exceeding any cap.
  const int32_t final_w_px = std::clamp<int32_t>(
      bounded_w_px, 1, safe_limits.max_width_px);
  const int32_t final_h_px = std::clamp<int32_t>(
      bounded_h_px, 1, safe_limits.max_height_px);
  const std::optional<uint64_t> final_bytes =
      ComputeDecodedBufferBytes(Size{final_w_px, final_h_px});
  if (!final_bytes.has_value() || *final_bytes > safe_limits.max_buffer_bytes) {
    return plan;
  }

  const Size viewport_px = DipSizeToPhysicalPx(viewport_dip, scale);
  const int32_t max_scroll_y_dip =
      std::max<int32_t>(0, document_dip.height - viewport_dip.height);

  plan.planned_dip = Size{planned_w_dip, planned_h_dip};
  plan.output_px = Size{final_w_px, final_h_px};
  plan.estimated_buffer_bytes = *final_bytes;

  int32_t doc_y_dip = 0;
  int32_t next_dst_y_px = 0;
  uint32_t tile_index = 0;

  while (doc_y_dip < planned_h_dip && next_dst_y_px < final_h_px &&
         tile_index < safe_limits.max_tiles) {
    const int32_t remaining_dip = planned_h_dip - doc_y_dip;
    const int32_t tile_h_dip = std::min(viewport_dip.height, remaining_dip);
    const int32_t scroll_y_dip = std::min(doc_y_dip, max_scroll_y_dip);
    const int32_t src_y_dip = doc_y_dip - scroll_y_dip;

    const bool is_last_tile = (doc_y_dip + tile_h_dip >= planned_h_dip) ||
                              (tile_index + 1 >= safe_limits.max_tiles);

    int32_t dst_end_y_px =
        is_last_tile
            ? final_h_px
            : std::min<int32_t>(
                  final_h_px,
                  RoundScaledCoordinate(
                      static_cast<int64_t>(doc_y_dip) +
                          static_cast<int64_t>(tile_h_dip),
                      scale));
    if (dst_end_y_px <= next_dst_y_px) {
      dst_end_y_px = std::min<int32_t>(final_h_px, next_dst_y_px + 1);
    }
    const int32_t dst_h_px = dst_end_y_px - next_dst_y_px;

    // Ensure src_rect_px fits cleanly inside the viewport's physical bitmap.
    const int32_t clamped_src_h_px = std::min(dst_h_px, viewport_px.height);
    const int32_t max_src_y_px =
        std::max<int32_t>(0, viewport_px.height - clamped_src_h_px);
    const int32_t src_y_px = std::clamp<int32_t>(
        RoundScaledCoordinate(src_y_dip, scale), 0, max_src_y_px);
    const int32_t clamped_src_w_px = std::min(final_w_px, viewport_px.width);

    CaptureTile tile;
    tile.index = tile_index;
    tile.scroll_x_dip = 0;
    tile.scroll_y_dip = scroll_y_dip;
    tile.src_rect_dip = Rect{0, src_y_dip, planned_w_dip, tile_h_dip};
    tile.src_rect_px = Rect{0, src_y_px, clamped_src_w_px, clamped_src_h_px};
    tile.dst_origin_px = Point{0, next_dst_y_px};
    tile.dst_size_px = Size{final_w_px, dst_h_px};
    plan.tiles.push_back(tile);

    doc_y_dip += tile_h_dip;
    next_dst_y_px = dst_end_y_px;
    ++tile_index;
  }

  const int caps_triggered = static_cast<int>(hit_width_cap) +
                             static_cast<int>(hit_height_cap) +
                             static_cast<int>(hit_memory_cap) +
                             static_cast<int>(hit_tiles_cap);
  plan.truncated = caps_triggered > 0;
  if (caps_triggered == 0) {
    plan.truncation_reason = TruncationReason::kNone;
  } else if (caps_triggered > 1) {
    plan.truncation_reason = TruncationReason::kMultipleLimitsExceeded;
  } else if (hit_width_cap) {
    plan.truncation_reason = TruncationReason::kMaxWidthExceeded;
  } else if (hit_height_cap) {
    plan.truncation_reason = TruncationReason::kMaxHeightExceeded;
  } else if (hit_memory_cap) {
    plan.truncation_reason = TruncationReason::kMaxMemoryExceeded;
  } else {
    plan.truncation_reason = TruncationReason::kMaxTilesExceeded;
  }

  plan.ok = !plan.tiles.empty();
  return plan;
}

bool IsWindowsReservedDeviceName(std::string_view stem) {
  // Trim trailing dots/spaces because Windows treats "CON   " and "CON." as
  // the reserved CON device.
  while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) {
    stem.remove_suffix(1);
  }
  if (stem.empty()) {
    return false;
  }
  // Windows reserves base names even with extensions (e.g. "CON.txt").
  const size_t dot_pos = stem.find('.');
  const std::string_view base =
      dot_pos == std::string_view::npos ? stem : stem.substr(0, dot_pos);

  if (AsciiEqualsIgnoreCase(base, "con") ||
      AsciiEqualsIgnoreCase(base, "prn") ||
      AsciiEqualsIgnoreCase(base, "aux") ||
      AsciiEqualsIgnoreCase(base, "nul") ||
      AsciiEqualsIgnoreCase(base, "clock$") ||
      AsciiEqualsIgnoreCase(base, "conin$") ||
      AsciiEqualsIgnoreCase(base, "conout$")) {
    return true;
  }

  if (base.size() == 4) {
    const std::string_view prefix = base.substr(0, 3);
    const char digit = base[3];
    if ((AsciiEqualsIgnoreCase(prefix, "com") ||
         AsciiEqualsIgnoreCase(prefix, "lpt")) &&
        IsAsciiDigit(digit)) {
      return true;
    }
  }
  return false;
}

std::string SanitizeHostForFilename(std::string_view raw_host_or_url,
                                    size_t max_length) {
  const size_t effective_max =
      max_length == 0
          ? kMaxSanitizedHostLength
          : std::min(max_length, kMaxSanitizedHostLength);

  const std::string_view candidate = ExtractHostCandidate(raw_host_or_url);
  if (candidate.empty()) {
    return std::string(kDefaultHostFallback);
  }

  std::string out;
  out.reserve(std::min(candidate.size(), effective_max));

  bool last_was_sep = false;
  bool last_was_dot = false;
  int consecutive_dashes = 0;

  for (size_t i = 0; i < candidate.size(); ++i) {
    const unsigned char uc = static_cast<unsigned char>(candidate[i]);
    const char c = static_cast<char>(uc);

    // Explicitly collapse any traversal sequence ("..") into a safe separator
    // so dot-dot can never appear anywhere in the sanitized host.
    if (c == '.' && i + 1 < candidate.size() && candidate[i + 1] == '.') {
      while (i + 1 < candidate.size() && candidate[i + 1] == '.') {
        ++i;
      }
      if (!out.empty() && !last_was_sep && out.back() != '_') {
        out.push_back('_');
      }
      last_was_sep = true;
      last_was_dot = false;
      consecutive_dashes = 0;
      continue;
    }

    if (IsAsciiAlnum(c)) {
      out.push_back(AsciiLower(c));
      last_was_sep = false;
      last_was_dot = false;
      consecutive_dashes = 0;
    } else if (c == '-') {
      // Preserve up to two consecutive hyphens so valid punycode labels
      // ("xn--...") survive intact while long dash runs collapse cleanly.
      if (!out.empty() && !last_was_dot && out.back() != '_' &&
          consecutive_dashes < 2) {
        out.push_back('-');
        ++consecutive_dashes;
        last_was_sep = true;
        last_was_dot = false;
      }
    } else if (c == '.') {
      if (!out.empty() && !last_was_dot && out.back() != '_') {
        out.push_back('.');
        last_was_dot = true;
        last_was_sep = false;
        consecutive_dashes = 0;
      }
    } else if (uc < 0x20 || uc == 0x7F) {
      // Strip ASCII control characters completely rather than replacing with
      // separators so embedded NUL/CR/LF bytes cannot alter structure.
      continue;
    } else {
      // Replace path separators, Windows forbidden chars, whitespace, symbols,
      // and non-ASCII/UTF-8 bytes (including Unicode bidi overrides) with '_'.
      if (!out.empty() && !last_was_sep && !last_was_dot) {
        out.push_back('_');
        last_was_sep = true;
        last_was_dot = false;
        consecutive_dashes = 0;
      }
    }
  }

  TrimEdgePunctuation(&out);

  // Guard against any accidental consecutive dots or underscores after edge
  // trimming while preserving valid punycode double-hyphens ("xn--").
  std::string deduped;
  deduped.reserve(out.size());
  int dedup_dashes = 0;
  for (char c : out) {
    if (c == '.' && !deduped.empty() && deduped.back() == '.') {
      continue;
    }
    if (c == '_' && !deduped.empty() &&
        (deduped.back() == '_' || deduped.back() == '-')) {
      continue;
    }
    if (c == '-') {
      if (dedup_dashes >= 2 || (!deduped.empty() && deduped.back() == '_')) {
        continue;
      }
      ++dedup_dashes;
    } else {
      dedup_dashes = 0;
    }
    deduped.push_back(c);
  }
  out = std::move(deduped);
  TrimEdgePunctuation(&out);

  if (out.empty()) {
    return std::string(kDefaultHostFallback);
  }

  // Neutralize Windows reserved device names both as bare names ("CON",
  // "PRN", "NUL", "COM1") and as leading dot-stems ("CON.txt", "nul.example").
  if (IsWindowsReservedDeviceName(out)) {
    const size_t dot_pos = out.find('.');
    if (dot_pos == std::string::npos) {
      return std::string(kDefaultHostFallback);
    }
    out = "site_" + out;
  }

  if (out.size() > effective_max) {
    out.resize(effective_max);
    TrimEdgePunctuation(&out);
  }

  if (out.empty() || IsWindowsReservedDeviceName(out)) {
    return std::string(kDefaultHostFallback);
  }

  return out;
}

std::string BuildDefaultScreenshotFilename(const Timestamp& timestamp,
                                           std::string_view raw_host_or_url) {
  const int32_t year = std::clamp<int32_t>(timestamp.year, 1970, 9999);
  const int32_t month = std::clamp<int32_t>(timestamp.month, 1, 12);
  const int32_t day = std::clamp<int32_t>(timestamp.day, 1, 31);
  const int32_t hour = std::clamp<int32_t>(timestamp.hour, 0, 23);
  const int32_t minute = std::clamp<int32_t>(timestamp.minute, 0, 59);
  const int32_t second = std::clamp<int32_t>(timestamp.second, 0, 59);

  char stamp_buf[32];
  std::snprintf(stamp_buf, sizeof(stamp_buf), "%04d-%02d-%02d_%02d%02d%02d",
                year, month, day, hour, minute, second);

  const std::string host = SanitizeHostForFilename(raw_host_or_url);

  std::string filename;
  filename.reserve(kDefaultFilenamePrefix.size() + 18 + host.size() + 4);
  filename.append(kDefaultFilenamePrefix);
  filename.append(stamp_buf);
  filename.push_back('_');
  filename.append(host);
  filename.append(".png");
  return filename;
}

bool IsSafeScreenshotFilename(std::string_view filename) {
  if (filename.empty() || filename.size() > kMaxFilenameLength) {
    return false;
  }
  if (filename.size() <= 4 ||
      !AsciiEqualsIgnoreCase(filename.substr(filename.size() - 4), ".png")) {
    return false;
  }
  if (filename.front() == ' ' || filename.front() == '.' ||
      filename.back() == ' ' || filename.back() == '.') {
    return false;
  }
  if (filename.find("..") != std::string_view::npos) {
    return false;
  }
  for (char c : filename) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc >= 0x80 || HasForbiddenWindowsFilenameChar(c)) {
      return false;
    }
  }
  if (IsWindowsReservedDeviceName(filename)) {
    return false;
  }
  return true;
}

std::string_view TruncationReasonToString(TruncationReason reason) {
  switch (reason) {
    case TruncationReason::kNone:
      return "none";
    case TruncationReason::kMaxWidthExceeded:
      return "max_width_exceeded";
    case TruncationReason::kMaxHeightExceeded:
      return "max_height_exceeded";
    case TruncationReason::kMaxMemoryExceeded:
      return "max_memory_exceeded";
    case TruncationReason::kMaxTilesExceeded:
      return "max_tiles_exceeded";
    case TruncationReason::kMultipleLimitsExceeded:
      return "multiple_limits_exceeded";
  }
  return "unknown";
}

}  // namespace boring::screenshot
