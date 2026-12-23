// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCREENSHOT_PII_REDACTOR_H_
#define COMPONENTS_BORING_SCREENSHOT_PII_REDACTOR_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace boring::screenshot {

// Pure C++20 offline PII span detector and irreversible RGBA pixel redactor.
//
// Design and security invariants:
//   - Zero Chromium, //chrome, //content, or network dependencies so standalone
//     C++20 tests and strict clang-cl /Zs /WX checks exercise production code
//     directly.
//   - Linear deterministic scanning with zero std::regex backtracking (zero
//     ReDoS risk on hostile page text).
//   - Irreversible pixel destruction (block-averaged mosaic pixelation and
//     opaque matte blackout) with strict integer-overflow clamping, buffer
//     bounds checks, and a hard cap of 256 redaction rectangles per call.

inline constexpr size_t kMaxPiiScanBytes = 256u * 1024u;
inline constexpr size_t kMaxPiiSpans = 1024u;
inline constexpr size_t kMaxRedactionRects = 256u;

inline constexpr int kDefaultPixelateBlockSize = 12;
inline constexpr int kMinPixelateBlockSize = 2;
inline constexpr int kMaxPixelateBlockSize = 256;

inline constexpr int kDefaultHighlightBorderPx = 3;
inline constexpr int kMinHighlightBorderPx = 1;
inline constexpr int kMaxHighlightBorderPx = 64;

inline constexpr int kMaxRedactionBufferDim = 16384;

enum class PiiKind {
  kEmail = 0,
  kPhone,
  kPaymentCard,
  kSsn,
  kApiKeyOrToken,
};

struct PiiSpan {
  PiiKind kind = PiiKind::kEmail;
  size_t start = 0;
  size_t length = 0;

  constexpr size_t end() const { return start + length; }
  constexpr bool operator==(const PiiSpan&) const = default;
};

enum class RedactionMode {
  kPixelate = 0,
  kBlackout,
  kHighlightBox,
};

struct RgbaColor {
  uint8_t r = 15;
  uint8_t g = 23;
  uint8_t b = 42;
  uint8_t a = 255;

  constexpr bool operator==(const RgbaColor&) const = default;
};

inline constexpr RgbaColor kDefaultBlackoutColor{15, 23, 42, 255};
inline constexpr RgbaColor kDefaultHighlightColor{245, 158, 11, 255};

struct RedactionRect {
  int x = 0;
  int y = 0;
  int width = 0;
  int height = 0;
  RedactionMode mode = RedactionMode::kPixelate;
  // Mosaic block edge length in pixels for kPixelate (clamped to [2, 256]).
  int block_size = kDefaultPixelateBlockSize;
  // Border thickness in pixels for kHighlightBox (clamped to [1, 64]).
  int border_px = kDefaultHighlightBorderPx;
  // Fill color for kBlackout or border color for kHighlightBox.
  // Alpha is forced to 255 (opaque) on kBlackout and kHighlightBox so redacted
  // pixels are irreversibly overwritten.
  RgbaColor color = kDefaultBlackoutColor;

  constexpr bool operator==(const RedactionRect&) const = default;
};

struct RedactionApplyStats {
  bool ok = false;
  size_t rects_requested = 0;
  size_t rects_processed = 0;
  size_t rects_applied = 0;
  size_t rects_truncated = 0;
  uint64_t pixels_modified = 0;

  constexpr bool operator==(const RedactionApplyStats&) const = default;
};

// Returns true iff `candidate` contains 13 to 19 ASCII digits (optionally
// separated by single spaces or hyphens), is not all zeros, and passes the
// standard Luhn mod-10 checksum.
bool PassesLuhnCheck(std::string_view candidate);

// Deterministically scans `text` (up to kMaxPiiScanBytes) in linear time with
// zero regex backtracking and returns sorted, non-overlapping spans for:
//   - Email addresses
//   - Formatted phone numbers (North American & international)
//   - Luhn-validated 13-19 digit payment card numbers
//   - US SSN-shaped NNN-NN-NNNN tokens
//   - Common secret/API keys and Bearer tokens (sk_live_, ghp_, AKIA, Bearer )
std::vector<PiiSpan> DetectPiiSpans(std::string_view text);

// Applies up to kMaxRedactionRects (256) redaction/annotation rects in-place to
// an RGBA8888 pixel buffer (`rgba`, `width` x `height` pixels, `stride` bytes
// per row). Clamps negative and out-of-bounds coordinates safely with 64-bit
// arithmetic and never writes past `height * stride`.
RedactionApplyStats ApplyRedactionsToRgbaBuffer(
    uint8_t* rgba,
    int width,
    int height,
    int stride,
    std::span<const RedactionRect> rects);

// Short ASCII labels for diagnostics and telemetry.
std::string_view PiiKindToString(PiiKind kind);
std::string_view RedactionModeToString(RedactionMode mode);

}  // namespace boring::screenshot

#endif  // COMPONENTS_BORING_SCREENSHOT_PII_REDACTOR_H_
