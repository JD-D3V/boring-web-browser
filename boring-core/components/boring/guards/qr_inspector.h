// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_QR_INSPECTOR_H_
#define COMPONENTS_BORING_GUARDS_QR_INSPECTOR_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::guards {

// Pure C++20 offline QR code pixel decoder and destination risk inspector.
// Zero network dependencies and zero //chrome/ or //content/ dependencies so
// tools/tests can compile and exercise it standalone without a Chromium tree.

inline constexpr int kMaxQrDecodeDimension = 2048;

enum class QrRiskVerdict {
  kSafe,
  kCaution,
  kDangerous,
};

enum class QrPayloadKind {
  kEmpty,
  kWebUrl,
  kDangerousScheme,
  kWifiConfig,
  kPhoneCall,
  kSmsOrEmail,
  kPaymentOrUpi,
  kCryptoAddress,
  kContactOrEvent,
  kPlainText,
};

struct QrInspectionContext {
  // Optional host of the page where the QR code image appeared.
  std::string source_page_host;
  // True when ScamService matched the decoded destination URL.
  bool scam_list_matched = false;
  // Optional precomputed lookalike brand (if empty, InspectDecodedQrPayload
  // computes it locally via boring::FindLookalikeBrandInAddress).
  std::string lookalike_brand;
};

struct QrInspectionResult {
  QrRiskVerdict verdict = QrRiskVerdict::kSafe;
  QrPayloadKind payload_kind = QrPayloadKind::kEmpty;
  std::string raw_payload;
  std::string display_payload;
  std::string scheme;
  std::string host;
  std::string embedded_target;
  std::string lookalike_brand;
  bool is_navigable_web_url = false;
  bool open_allowed = false;
  bool requires_extra_confirm = false;
  bool open_blocked = false;
  uint32_t url_risk_flags = 0;
  std::string verdict_label;
  std::string payload_kind_label;
  std::string summary;
  std::vector<std::string> reasons;
};

struct QrDecodeResult {
  bool ok = false;
  std::string payload;
  int version = 0;
  std::string ec_level;
  std::string mode;
  std::string error;
};

// Truncates and sanitizes untrusted QR text for safe UI display (strips ASCII
// control characters and Unicode bidi overrides without splitting UTF-8).
std::string FormatQrPayloadForDisplay(std::string_view raw_payload,
                                      size_t max_chars = 180);

// Inspects a decoded QR payload offline using AnalyzeQrPayload, dangerous
// scheme checks (including Windows protocol handlers), lookalike brand
// detection, scam blocklist signal, and non-URL payload classification.
QrInspectionResult InspectDecodedQrPayload(
    std::string_view raw_payload,
    const QrInspectionContext& ctx = {});

// Pure C++20 offline ISO/IEC 18004 QR decoder from an 8-bit grayscale buffer.
// Supports QR Versions 1-10 (Numeric, Alphanumeric, Byte, and ECI modes) with
// finder-pattern detection, BCH(15,5) format decoding, unmasking, and GF(256)
// Reed-Solomon error correction. Enforces 21 <= width, height <= 2048.
QrDecodeResult DecodeQrFromGrayscale(const uint8_t* gray,
                                     int width,
                                     int height,
                                     int stride = 0);

// Convenience overload for a contiguous width * height grayscale buffer.
QrDecodeResult DecodeQrFromGrayscale(const std::vector<uint8_t>& gray,
                                     int width,
                                     int height);

}  // namespace boring::guards

#endif  // COMPONENTS_BORING_GUARDS_QR_INSPECTOR_H_
