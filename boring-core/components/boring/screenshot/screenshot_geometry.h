// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCREENSHOT_SCREENSHOT_GEOMETRY_H_
#define COMPONENTS_BORING_SCREENSHOT_SCREENSHOT_GEOMETRY_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::screenshot {

// Pure C++20 geometry, HiDPI conversion, drag-rect normalization, bounded
// full-page tile capture planning, and safe default PNG filename sanitization.
//
// Kept completely free of Chromium headers so standalone C++20 unit probes and
// warning-strict clang-cl syntax checks can exercise the exact production code
// offline.

// Hard security and memory DoS bounds for capture operations.
inline constexpr double kMinDeviceScaleFactor = 0.25;
inline constexpr double kMaxDeviceScaleFactor = 8.0;
inline constexpr double kDefaultDeviceScaleFactor = 1.0;

inline constexpr int32_t kMaxCaptureDimensionPx = 16384;
inline constexpr uint64_t kBytesPerPixel = 4;
inline constexpr uint64_t kMaxDecodedBufferBytes = 128ull * 1024ull * 1024ull;
inline constexpr uint32_t kMaxFullPageTiles = 128;

// Filename sanitization limits.
inline constexpr size_t kMaxSanitizedHostLength = 64;
inline constexpr size_t kMaxFilenameLength = 128;
inline constexpr std::string_view kDefaultFilenamePrefix = "Boring_Screenshot_";
inline constexpr std::string_view kDefaultHostFallback = "page";

struct Point {
  int32_t x = 0;
  int32_t y = 0;

  constexpr bool operator==(const Point&) const = default;
};

struct Size {
  int32_t width = 0;
  int32_t height = 0;

  constexpr bool IsEmpty() const { return width <= 0 || height <= 0; }
  constexpr bool operator==(const Size&) const = default;
};

struct Rect {
  int32_t x = 0;
  int32_t y = 0;
  int32_t width = 0;
  int32_t height = 0;

  constexpr int64_t right() const {
    return static_cast<int64_t>(x) + static_cast<int64_t>(width);
  }
  constexpr int64_t bottom() const {
    return static_cast<int64_t>(y) + static_cast<int64_t>(height);
  }
  constexpr bool IsEmpty() const { return width <= 0 || height <= 0; }
  constexpr bool operator==(const Rect&) const = default;
};

struct DragSelectionResult {
  Rect rect;
  bool valid = false;
  bool was_inverted_x = false;
  bool was_inverted_y = false;
  bool was_clamped = false;

  constexpr bool operator==(const DragSelectionResult&) const = default;
};

struct CaptureLimits {
  int32_t max_width_px = kMaxCaptureDimensionPx;
  int32_t max_height_px = kMaxCaptureDimensionPx;
  uint64_t max_buffer_bytes = kMaxDecodedBufferBytes;
  uint32_t max_tiles = kMaxFullPageTiles;
};

enum class TruncationReason {
  kNone = 0,
  kMaxWidthExceeded,
  kMaxHeightExceeded,
  kMaxMemoryExceeded,
  kMaxTilesExceeded,
  kMultipleLimitsExceeded,
};

struct CaptureTile {
  uint32_t index = 0;
  // Scroll position (in CSS/DIP) to set the page to before capturing this tile.
  int32_t scroll_x_dip = 0;
  int32_t scroll_y_dip = 0;
  // Sub-rectangle inside the visible viewport (in DIP) to copy from surface.
  // On the final tile when Blink clamps scrollY to (doc_height - view_height),
  // src_rect_dip.y > 0 so only the remaining non-overlapping bottom strip is
  // copied.
  Rect src_rect_dip;
  // Corresponding source rectangle in physical viewport pixels.
  Rect src_rect_px;
  // Destination top-left offset in the stitched output bitmap (physical px).
  Point dst_origin_px;
  // Physical pixel dimensions contributed by this tile to the stitched output.
  Size dst_size_px;

  constexpr bool operator==(const CaptureTile&) const = default;
};

struct FullPagePlan {
  bool ok = false;
  Size document_dip;
  Size viewport_dip;
  double device_scale_factor = kDefaultDeviceScaleFactor;
  Size planned_dip;
  Size output_px;
  uint64_t estimated_buffer_bytes = 0;
  bool truncated = false;
  TruncationReason truncation_reason = TruncationReason::kNone;
  std::vector<CaptureTile> tiles;
};

struct Timestamp {
  int32_t year = 1970;
  int32_t month = 1;
  int32_t day = 1;
  int32_t hour = 0;
  int32_t minute = 0;
  int32_t second = 0;
};

// Returns true iff `scale` is finite and within [kMinDeviceScaleFactor,
// kMaxDeviceScaleFactor].
bool IsValidDeviceScaleFactor(double scale);

// Returns a finite, bounded device scale factor. Non-finite or non-positive
// values fall back to 1.0; out-of-range positive values are clamped.
double SanitizeDeviceScaleFactor(double scale);

// Computes width * height * 4 (BGRA/N32) with overflow checking.
// Returns std::nullopt if either dimension is <= 0 or multiplication overflows.
std::optional<uint64_t> ComputeDecodedBufferBytes(Size physical_size);

// Returns true if `physical_size` is empty or exceeds width, height, or decoded
// memory limits.
bool ExceedsCaptureLimits(Size physical_size,
                          const CaptureLimits& limits = CaptureLimits{});

// Converts a positive DIP size to physical pixels at `device_scale_factor`.
Size DipSizeToPhysicalPx(Size dip_size, double device_scale_factor);

// Converts a DIP rectangle to physical pixels using rounded edge coordinates
// (exact lossless round-trip for integer DIP rects at 100%, 125%, 150%, 200%
// and any scale >= 1.0). When `physical_bounds` is non-empty, clamps the result
// to [0, physical_bounds].
Rect DipRectToPhysicalPx(Rect dip_rect,
                         double device_scale_factor,
                         Size physical_bounds = Size{});

// Inverse of DipRectToPhysicalPx: converts physical pixel coordinates back to
// DIP coordinates. When `dip_bounds` is non-empty, clamps the result to
// [0, dip_bounds].
Rect PhysicalPxRectToDip(Rect physical_rect,
                         double device_scale_factor,
                         Size dip_bounds = Size{});

// Clamps an arbitrary rectangle against [0, bounds]. Returns an empty Rect when
// there is no positive overlap.
Rect ClampRectToBounds(Rect rect, Size bounds);

// Normalizes a pointer drag from (start_x, start_y) to (end_x, end_y) in DIP
// space, handling inverted drags, sub-pixel values, negative/out-of-bounds
// coordinates, and non-finite inputs. Clamps to [0, viewport_dip] and requires
// both width and height to be at least max(1, min_side_dip).
DragSelectionResult NormalizeAndClampDragRect(double start_x,
                                              double start_y,
                                              double end_x,
                                              double end_y,
                                              Size viewport_dip,
                                              int32_t min_side_dip = 1);

// Plans a bounded full-page vertical scrolling capture for `document_dip`
// inside `viewport_dip` at `device_scale_factor`, strictly enforcing max width,
// max height, max decoded pixel buffer bytes, and max tile count caps.
FullPagePlan PlanFullPageCapture(Size document_dip,
                                 Size viewport_dip,
                                 double device_scale_factor,
                                 const CaptureLimits& limits = CaptureLimits{});

// Returns true if `stem` (case-insensitive) matches a Windows reserved DOS
// device name (CON, PRN, AUX, NUL, COM0..COM9, LPT0..LPT9, CLOCK$, CONIN$,
// CONOUT$).
bool IsWindowsReservedDeviceName(std::string_view stem);

// Extracts and sanitizes a hostname (from either a bare host or full URL) for
// safe inclusion in a Windows and POSIX filename. Strips traversal, path
// separators, control bytes, Windows forbidden characters, non-ASCII/bidi
// characters, Windows reserved device names, and excessive length.
std::string SanitizeHostForFilename(
    std::string_view raw_host_or_url,
    size_t max_length = kMaxSanitizedHostLength);

// Builds a safe default screenshot filename in the format:
//   Boring_Screenshot_YYYY-MM-DD_HHMMSS_<sanitized_host>.png
std::string BuildDefaultScreenshotFilename(const Timestamp& timestamp,
                                           std::string_view raw_host_or_url);

// Validates a candidate basename (not a full path) for safe PNG creation on
// Windows and POSIX filesystems.
bool IsSafeScreenshotFilename(std::string_view filename);

// Returns a short ASCII token describing `reason`.
std::string_view TruncationReasonToString(TruncationReason reason);

}  // namespace boring::screenshot

#endif  // COMPONENTS_BORING_SCREENSHOT_SCREENSHOT_GEOMETRY_H_
