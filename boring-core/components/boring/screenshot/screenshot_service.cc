// Copyright 2026 boring. BSD style license.

#include "components/boring/screenshot/screenshot_service.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/containers/span.h"
#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_view_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/bind_post_task.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/values.h"
#if defined(__has_include)
#if __has_include("components/boring/screenshot/screenshot_scripts.h")
#include "components/boring/screenshot/screenshot_scripts.h"
#define BORING_HAS_SCREENSHOT_SCRIPTS 1
#endif
#endif
#if defined(BORING_REQUIRE_EMBEDDED_SCRIPTS) && \
    !defined(BORING_HAS_SCREENSHOT_SCRIPTS)
#error "Expected generated components/boring/screenshot/screenshot_scripts.h"
#endif
#include "components/viz/common/frame_sinks/copy_output_result.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/render_widget_host_view.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "third_party/skia/include/core/SkCanvas.h"
#include "third_party/skia/include/core/SkColor.h"
#include "third_party/skia/include/core/SkColorSpace.h"
#include "third_party/skia/include/core/SkImage.h"
#include "third_party/skia/include/core/SkImageInfo.h"
#include "third_party/skia/include/core/SkPixmap.h"
#include "third_party/skia/include/core/SkRect.h"
#include "third_party/skia/include/core/SkSamplingOptions.h"
#include "ui/base/clipboard/clipboard_buffer.h"
#include "ui/base/clipboard/scoped_clipboard_writer.h"
#include "ui/gfx/codec/png_codec.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/size.h"

namespace boring_screenshot_annotation_fallback {
inline constexpr std::string_view kScreenshotAnnotationEditorScript{};
}  // namespace boring_screenshot_annotation_fallback

namespace boring {
namespace screenshot_annotation_lookup {
using namespace ::boring_screenshot_annotation_fallback;
inline constexpr std::string_view GetAnnotationEditorScript() {
  return kScreenshotAnnotationEditorScript;
}
}  // namespace screenshot_annotation_lookup
}  // namespace boring

#if defined(BORING_REQUIRE_ANNOTATION_SCRIPT)
static_assert(
    !boring::screenshot_annotation_lookup::GetAnnotationEditorScript().empty(),
    "Expected generated kScreenshotAnnotationEditorScript in "
    "components/boring/screenshot/screenshot_scripts.h");
#endif

namespace boring::screenshot {

namespace {

// Isolated world shared by Boring Browser helper scripts so page scripts never
// observe or tamper with capture measurements or scroll restoration.
constexpr int32_t kBoringScreenshotWorldId =
    content::ISOLATED_WORLD_ID_CONTENT_END + 3;

constexpr base::TimeDelta kSurfaceCopyTimeout = base::Seconds(10);
constexpr base::TimeDelta kInteractiveRegionPollInterval =
    base::Milliseconds(50);
constexpr base::TimeDelta kInteractiveRegionTimeout = base::Seconds(120);

// Pure DOM metric reader for full-page scrolling capture. Makes zero network
// calls and touches no global window properties.
constexpr char16_t kMeasureFullPageScript[] = uR"((function() {
  var docEl = document.documentElement;
  var body = document.body;
  var viewW = Math.max(0, Math.round(window.innerWidth || 0));
  var viewH = Math.max(0, Math.round(window.innerHeight || 0));
  var docW = Math.max(
    viewW,
    docEl ? Math.round(docEl.scrollWidth || 0) : 0,
    body ? Math.round(body.scrollWidth || 0) : 0
  );
  var docH = Math.max(
    viewH,
    docEl ? Math.round(docEl.scrollHeight || 0) : 0,
    body ? Math.round(body.scrollHeight || 0) : 0
  );
  return {
    docWidth: docW,
    docHeight: docH,
    viewWidth: viewW,
    viewHeight: viewH,
    scrollX: Math.max(0, Math.round(window.scrollX || 0)),
    scrollY: Math.max(0, Math.round(window.scrollY || 0))
  };
})())";

struct EncodeAndSaveOutcome {
  CaptureStatus status = CaptureStatus::kFileWriteFailed;
  size_t encoded_bytes = 0;
  std::string error_detail;
};

bool NeedsFileSave(CaptureDestination destination) {
  return destination == CaptureDestination::kSavePng ||
         destination == CaptureDestination::kClipboardAndSavePng;
}

bool NeedsClipboard(CaptureDestination destination) {
  return destination == CaptureDestination::kClipboard ||
         destination == CaptureDestination::kClipboardAndSavePng;
}

int32_t ClampPositiveMetric(std::optional<double> value) {
  if (!value.has_value() || !std::isfinite(*value) || *value <= 0.0) {
    return 0;
  }
  const double capped = std::min(
      *value, static_cast<double>(std::numeric_limits<int32_t>::max()));
  return static_cast<int32_t>(std::llround(capped));
}

int32_t ClampNonNegativeMetric(std::optional<double> value) {
  if (!value.has_value() || !std::isfinite(*value) || *value < 0.0) {
    return 0;
  }
  const double capped = std::min(
      *value, static_cast<double>(std::numeric_limits<int32_t>::max()));
  return static_cast<int32_t>(std::llround(capped));
}

std::string CopyErrorToString(content::CopyFromSurfaceError error) {
  switch (error) {
    case content::CopyFromSurfaceError::kUnknown:
      return "unknown_surface_copy_error";
    case content::CopyFromSurfaceError::kNotImplemented:
      return "surface_copy_not_implemented";
    case content::CopyFromSurfaceError::kFrameGone:
      return "frame_gone";
    case content::CopyFromSurfaceError::kTimeout:
      return "surface_copy_timeout";
    case content::CopyFromSurfaceError::kEmbeddingTokenChanged:
      return "embedding_token_changed";
    case content::CopyFromSurfaceError::kVizSentEmptyBitmap:
      return "viz_sent_empty_bitmap";
    case content::CopyFromSurfaceError::kUnknownVizError:
      return "unknown_viz_error";
  }
  return "surface_copy_failed";
}

// Validates and resolves the target PNG file path on the UI thread without
// performing any filesystem I/O.
base::FilePath ResolveValidatedOutputPath(const CaptureRequest& request,
                                          const GURL& page_url) {
  if (!request.output_path.empty()) {
    if (request.output_path.ReferencesParent() ||
        request.output_path.EndsWithSeparator()) {
      return base::FilePath();
    }
    const std::string base_name =
        request.output_path.BaseName().AsUTF8Unsafe();
    if (!IsSafeScreenshotFilename(base_name)) {
      return base::FilePath();
    }
    return request.output_path;
  }
  return ScreenshotService::BuildDefaultOutputPath(request.output_directory,
                                                   page_url, base::Time::Now());
}

// Executes exclusively on a base::ThreadPool worker with base::MayBlock().
// Encodes the captured SkBitmap as PNG and writes it via an atomic sibling
// temporary file rename using base::ImportantFileWriter::WriteFileAtomically().
EncodeAndSaveOutcome EncodePngAndSaveAtomicallyOnWorker(
    SkBitmap bitmap,
    base::FilePath target_path,
    bool discard_transparency) {
  EncodeAndSaveOutcome outcome;
  if (bitmap.drawsNothing()) {
    outcome.status = CaptureStatus::kCopyFailed;
    outcome.error_detail = "captured_bitmap_empty";
    return outcome;
  }
  if (target_path.empty() || target_path.ReferencesParent()) {
    outcome.status = CaptureStatus::kInvalidRequest;
    outcome.error_detail = "invalid_output_path";
    return outcome;
  }

  std::optional<std::vector<uint8_t>> png_bytes =
      gfx::PNGCodec::EncodeBGRASkBitmap(bitmap, discard_transparency);
  if (!png_bytes.has_value() || png_bytes->empty()) {
    outcome.status = CaptureStatus::kEncodingFailed;
    outcome.error_detail = "png_encoding_failed";
    return outcome;
  }

  const base::FilePath parent_dir = target_path.DirName();
  if (!parent_dir.empty() && !base::CreateDirectory(parent_dir)) {
    outcome.status = CaptureStatus::kFileWriteFailed;
    outcome.error_detail = "create_directory_failed";
    return outcome;
  }

  const std::string_view png_view =
      base::as_string_view(base::span<const uint8_t>(*png_bytes));
  if (!base::ImportantFileWriter::WriteFileAtomically(target_path, png_view)) {
    outcome.status = CaptureStatus::kFileWriteFailed;
    outcome.error_detail = "atomic_file_write_failed";
    return outcome;
  }

  outcome.status = CaptureStatus::kOk;
  outcome.encoded_bytes = png_bytes->size();
  return outcome;
}

std::u16string BuildScrollToScript(int32_t scroll_x_dip, int32_t scroll_y_dip) {
  const int32_t safe_x = std::max<int32_t>(0, scroll_x_dip);
  const int32_t safe_y = std::max<int32_t>(0, scroll_y_dip);
  std::string script = "(function(){window.scrollTo({left:";
  script += base::NumberToString(safe_x);
  script += ",top:";
  script += base::NumberToString(safe_y);
  script += ",behavior:'instant'});return true;})()";
  return base::UTF8ToUTF16(script);
}

std::u16string BuildStartRegionSelectorScript() {
#if defined(BORING_HAS_SCREENSHOT_SCRIPTS)
  std::string script = base::StrCat({
      "(function(){\n"
      "  try {\n"
      "    if (globalThis.__boringRegionHandle && "
      "typeof globalThis.__boringRegionHandle.destroy === 'function') {\n"
      "      globalThis.__boringRegionHandle.destroy('replaced');\n"
      "    }\n"
      "    globalThis.__boringRegionResult = null;\n"
      "    if (!globalThis.__boringRegionApi) {\n"
      "      globalThis.__boringRegionApi = ",
      boring::kScreenshotRegionSelectorScript,
      ";\n"
      "    }\n"
      "    var api = globalThis.__boringRegionApi;\n"
      "    if (!api || typeof api.createRegionSelector !== 'function') {\n"
      "      return false;\n"
      "    }\n"
      "    var handle = api.createRegionSelector({confirmOnDragEnd: false});\n"
      "    globalThis.__boringRegionHandle = handle;\n"
      "    handle.promise.then(\n"
      "      function(res) {\n"
      "        globalThis.__boringRegionResult = res || {status: 'cancelled'};\n"
      "      },\n"
      "      function() {\n"
      "        globalThis.__boringRegionResult = {status: 'cancelled'};\n"
      "      }\n"
      "    );\n"
      "    return true;\n"
      "  } catch (_err) {\n"
      "    globalThis.__boringRegionResult = {status: 'cancelled'};\n"
      "    return false;\n"
      "  }\n"
      "})()",
  });
  return base::UTF8ToUTF16(script);
#else
  return std::u16string();
#endif
}

constexpr char16_t kPollRegionSelectorScript[] = uR"((function() {
  var res = globalThis.__boringRegionResult;
  if (!res) {
    return null;
  }
  globalThis.__boringRegionResult = null;
  globalThis.__boringRegionHandle = null;
  return res;
})())";

constexpr char16_t kDestroyRegionSelectorScript[] = uR"((function() {
  try {
    if (globalThis.__boringRegionHandle &&
        typeof globalThis.__boringRegionHandle.destroy === 'function') {
      globalThis.__boringRegionHandle.destroy('cancelled');
    }
  } catch (_err) {
  }
  globalThis.__boringRegionHandle = null;
  globalThis.__boringRegionResult = null;
  return true;
})())";

std::u16string BuildStartAnnotationEditorScript() {
  constexpr std::string_view kEmbedded =
      boring::screenshot_annotation_lookup::GetAnnotationEditorScript();
  if constexpr (kEmbedded.empty()) {
    return std::u16string();
  } else {
    std::string script = base::StrCat({
        "(function(){\n"
        "  try {\n"
        "    if (globalThis.__boringAnnotationHandle && "
        "typeof globalThis.__boringAnnotationHandle.destroy === 'function') {\n"
        "      globalThis.__boringAnnotationHandle.destroy('replaced');\n"
        "    }\n"
        "    globalThis.__boringAnnotationResult = null;\n"
        "    if (!globalThis.__boringAnnotationApi) {\n"
        "      globalThis.__boringAnnotationApi = ",
        kEmbedded,
        ";\n"
        "    }\n"
        "    var api = globalThis.__boringAnnotationApi;\n"
        "    if (!api || typeof api.createAnnotationEditor !== 'function') {\n"
        "      return false;\n"
        "    }\n"
        "    var handle = api.createAnnotationEditor({});\n"
        "    globalThis.__boringAnnotationHandle = handle;\n"
        "    handle.promise.then(\n"
        "      function(res) {\n"
        "        globalThis.__boringAnnotationResult = res || {status: 'cancelled'};\n"
        "      },\n"
        "      function() {\n"
        "        globalThis.__boringAnnotationResult = {status: 'cancelled'};\n"
        "      }\n"
        "    );\n"
        "    return true;\n"
        "  } catch (_err) {\n"
        "    globalThis.__boringAnnotationResult = {status: 'cancelled'};\n"
        "    return false;\n"
        "  }\n"
        "})()",
    });
    return base::UTF8ToUTF16(script);
  }
}

constexpr char16_t kPollAnnotationEditorScript[] = uR"((function() {
  var res = globalThis.__boringAnnotationResult;
  if (!res) {
    return null;
  }
  globalThis.__boringAnnotationResult = null;
  globalThis.__boringAnnotationHandle = null;
  return res;
})())";

constexpr char16_t kDestroyAnnotationEditorScript[] = uR"((function() {
  try {
    if (globalThis.__boringAnnotationHandle &&
        typeof globalThis.__boringAnnotationHandle.destroy === 'function') {
      globalThis.__boringAnnotationHandle.destroy('cancelled');
    }
  } catch (_err) {
  }
  globalThis.__boringAnnotationHandle = null;
  globalThis.__boringAnnotationResult = null;
  return true;
})())";

RedactionMode ParseRedactionMode(const std::string* mode_str) {
  if (!mode_str) {
    return RedactionMode::kPixelate;
  }
  if (*mode_str == "blackout") {
    return RedactionMode::kBlackout;
  }
  if (*mode_str == "highlight") {
    return RedactionMode::kHighlightBox;
  }
  return RedactionMode::kPixelate;
}

}  // namespace

struct ScreenshotService::ActiveCapture {
  uint64_t id = 0;
  CaptureRequest request;
  CaptureCallback callback;
  base::FilePath resolved_output_path;
  double device_scale_factor = kDefaultDeviceScaleFactor;
  // Exact clamped region passed to CopyFromSurface in kRegion mode so DIP
  // redaction origins align 1:1 with the captured surface even when the caller
  // supplied negative or out-of-bounds region_dip coordinates.
  Rect effective_region_dip;

  // Full-page state.
  FullPagePlan full_page_plan;
  int32_t original_scroll_x_dip = 0;
  int32_t original_scroll_y_dip = 0;
  bool should_restore_scroll = false;
  uint32_t next_tile_index = 0;
  uint32_t tiles_captured = 0;
  SkBitmap stitched_bitmap;

  // Output metadata carried across async background save.
  Size captured_size_px;
  bool copied_to_clipboard = false;
  size_t redactions_applied = 0;
};

struct ScreenshotService::InteractiveRegionSession {
  uint64_t id = 0;
  CaptureRequest request;
  CaptureCallback callback;
  base::TimeTicks started_at;
  bool poll_in_flight = false;
  bool waiting_overlay_clear = false;
};

struct ScreenshotService::InteractiveAnnotationSession {
  uint64_t id = 0;
  CaptureRequest request;
  CaptureCallback callback;
  base::TimeTicks started_at;
  bool poll_in_flight = false;
  bool waiting_overlay_clear = false;
};

ScreenshotService::ScreenshotService(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<ScreenshotService>(*web_contents) {}

ScreenshotService::~ScreenshotService() {
  CancelActiveCapture();
}

// static
base::FilePath ScreenshotService::BuildDefaultOutputPath(
    const base::FilePath& output_directory,
    const GURL& page_url,
    base::Time now) {
  if (output_directory.empty() || output_directory.ReferencesParent()) {
    return base::FilePath();
  }
  base::Time::Exploded exploded = {};
  now.LocalExplode(&exploded);

  Timestamp ts;
  if (exploded.HasValidValues()) {
    ts.year = exploded.year;
    ts.month = exploded.month;
    ts.day = exploded.day_of_month;
    ts.hour = exploded.hour;
    ts.minute = exploded.minute;
    ts.second = exploded.second;
  }

  const std::string raw_host =
      page_url.is_valid() ? page_url.spec() : std::string();
  const std::string filename = BuildDefaultScreenshotFilename(ts, raw_host);
  if (!IsSafeScreenshotFilename(filename)) {
    return base::FilePath();
  }
  return output_directory.AppendASCII(filename);
}

// static
SkBitmap ScreenshotService::ApplyRedactionsToSkBitmap(
    const SkBitmap& source,
    std::span<const RedactionRect> redactions,
    RedactionApplyStats* out_stats) {
  RedactionApplyStats local_stats;
  local_stats.rects_requested = redactions.size();
  if (source.drawsNothing() || source.width() <= 0 || source.height() <= 0 ||
      source.width() > kMaxRedactionBufferDim ||
      source.height() > kMaxRedactionBufferDim) {
    if (out_stats) {
      *out_stats = local_stats;
    }
    return SkBitmap();
  }

  const int width = source.width();
  const int height = source.height();
  const std::optional<uint64_t> total_bytes =
      ComputeDecodedBufferBytes(Size{width, height});
  if (!total_bytes.has_value() || *total_bytes > kMaxDecodedBufferBytes ||
      static_cast<uint64_t>(width) * 4ull >
          static_cast<uint64_t>(std::numeric_limits<int>::max())) {
    if (out_stats) {
      *out_stats = local_stats;
    }
    return SkBitmap();
  }

  const SkAlphaType alpha_type = (source.alphaType() == kOpaque_SkAlphaType)
                                     ? kOpaque_SkAlphaType
                                     : kPremul_SkAlphaType;
  sk_sp<SkColorSpace> color_space = source.refColorSpace();
  const SkImageInfo rgba_info = SkImageInfo::Make(
      width, height, kRGBA_8888_SkColorType, alpha_type, color_space);
  const int rgba_stride = width * 4;

  std::vector<uint8_t> rgba_pixels(static_cast<size_t>(*total_bytes));
  if (!source.readPixels(rgba_info, rgba_pixels.data(),
                         static_cast<size_t>(rgba_stride), 0, 0)) {
    if (out_stats) {
      *out_stats = local_stats;
    }
    return SkBitmap();
  }

  local_stats = ApplyRedactionsToRgbaBuffer(rgba_pixels.data(), width, height,
                                            rgba_stride, redactions);
  if (!local_stats.ok) {
    if (out_stats) {
      *out_stats = local_stats;
    }
    return SkBitmap();
  }

  SkBitmap redacted;
  const SkImageInfo dst_info =
      SkImageInfo::MakeN32(width, height, alpha_type, color_space);
  if (!redacted.tryAllocPixels(dst_info)) {
    local_stats.ok = false;
    if (out_stats) {
      *out_stats = local_stats;
    }
    return SkBitmap();
  }

  const SkPixmap rgba_pixmap(rgba_info, rgba_pixels.data(),
                             static_cast<size_t>(rgba_stride));
  if (!redacted.writePixels(rgba_pixmap)) {
    local_stats.ok = false;
    if (out_stats) {
      *out_stats = local_stats;
    }
    return SkBitmap();
  }

  if (out_stats) {
    *out_stats = local_stats;
  }
  return redacted;
}

void ScreenshotService::Capture(CaptureRequest request,
                                CaptureCallback callback) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!callback) {
    return;
  }

  if (active_capture_ || interactive_region_ || interactive_annotation_) {
    CaptureResult busy;
    busy.status = CaptureStatus::kCaptureInProgress;
    busy.mode = request.mode;
    busy.error_detail = "capture_already_in_progress";
    std::move(callback).Run(std::move(busy));
    return;
  }

  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    CaptureResult invalid;
    invalid.status = CaptureStatus::kInvalidWebContents;
    invalid.mode = request.mode;
    invalid.error_detail = "web_contents_unavailable";
    std::move(callback).Run(std::move(invalid));
    return;
  }

  base::FilePath resolved_path;
  if (NeedsFileSave(request.destination)) {
    resolved_path =
        ResolveValidatedOutputPath(request, contents->GetLastCommittedURL());
    if (resolved_path.empty()) {
      CaptureResult bad_path;
      bad_path.status = CaptureStatus::kInvalidRequest;
      bad_path.mode = request.mode;
      bad_path.error_detail = "invalid_output_path";
      std::move(callback).Run(std::move(bad_path));
      return;
    }
  }

  auto state = std::make_unique<ActiveCapture>();
  state->id = next_capture_id_++;
  state->request = std::move(request);
  state->callback = std::move(callback);
  state->resolved_output_path = std::move(resolved_path);
  active_capture_ = std::move(state);

  switch (active_capture_->request.mode) {
    case CaptureMode::kVisibleViewport:
    case CaptureMode::kRegion:
      StartSingleSurfaceCapture();
      break;
    case CaptureMode::kFullPage:
      StartFullPageCapture();
      break;
  }
}

void ScreenshotService::CaptureWithRedactions(
    CaptureRequest request,
    std::vector<RedactionRect> redactions,
    CaptureCallback callback) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (redactions.size() > kMaxRedactionRects) {
    redactions.resize(kMaxRedactionRects);
  }
  request.redactions = std::move(redactions);
  Capture(std::move(request), std::move(callback));
}

void ScreenshotService::StartInteractiveRegionCapture(
    CaptureRequest request,
    CaptureCallback callback) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!callback) {
    return;
  }
  request.mode = CaptureMode::kRegion;

  if (active_capture_ || interactive_region_ || interactive_annotation_) {
    CaptureResult busy;
    busy.status = CaptureStatus::kCaptureInProgress;
    busy.mode = CaptureMode::kRegion;
    busy.error_detail = "capture_already_in_progress";
    std::move(callback).Run(std::move(busy));
    return;
  }

  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    CaptureResult invalid;
    invalid.status = CaptureStatus::kInvalidWebContents;
    invalid.mode = CaptureMode::kRegion;
    invalid.error_detail = "web_contents_unavailable";
    std::move(callback).Run(std::move(invalid));
    return;
  }

  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  content::RenderWidgetHostView* view = contents->GetRenderWidgetHostView();
  if (!rfh || !rfh->IsRenderFrameLive() || !view ||
      !view->IsSurfaceAvailableForCopy()) {
    CaptureResult unavailable;
    unavailable.status = CaptureStatus::kSurfaceUnavailable;
    unavailable.mode = CaptureMode::kRegion;
    unavailable.error_detail = "surface_or_frame_unavailable";
    std::move(callback).Run(std::move(unavailable));
    return;
  }

  const std::u16string script = BuildStartRegionSelectorScript();
  if (script.empty()) {
    CaptureResult unavailable;
    unavailable.status = CaptureStatus::kSurfaceUnavailable;
    unavailable.mode = CaptureMode::kRegion;
    unavailable.error_detail = "region_selector_script_unavailable";
    std::move(callback).Run(std::move(unavailable));
    return;
  }

  auto session = std::make_unique<InteractiveRegionSession>();
  session->id = next_capture_id_++;
  session->request = std::move(request);
  session->callback = std::move(callback);
  session->started_at = base::TimeTicks::Now();
  const uint64_t session_id = session->id;
  interactive_region_ = std::move(session);

  rfh->ExecuteJavaScriptInIsolatedWorld(
      script,
      base::BindOnce(&ScreenshotService::OnInteractiveRegionInjected,
                     weak_factory_.GetWeakPtr(), session_id),
      kBoringScreenshotWorldId);
}

void ScreenshotService::OnInteractiveRegionInjected(uint64_t session_id,
                                                    base::Value value) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_region_ || interactive_region_->id != session_id) {
    return;
  }
  if (!value.GetIfBool().value_or(false)) {
    CancelInteractiveRegion(CaptureStatus::kCopyFailed,
                            "region_selector_injection_failed",
                            /*destroy_overlay=*/false);
    return;
  }

  // ExecuteJavaScriptInIsolatedWorld does not await JS Promises in Blink
  // (PromiseResultOption::kDoNotWait), so poll the isolated-world completion
  // slot with a single-in-flight guard and a strict timeout.
  interactive_region_poll_timer_.Start(
      FROM_HERE, kInteractiveRegionPollInterval,
      base::BindRepeating(&ScreenshotService::PollInteractiveRegionResult,
                          weak_factory_.GetWeakPtr(), session_id));
}

void ScreenshotService::PollInteractiveRegionResult(uint64_t session_id) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_region_ || interactive_region_->id != session_id ||
      interactive_region_->waiting_overlay_clear) {
    interactive_region_poll_timer_.Stop();
    return;
  }
  if (base::TimeTicks::Now() - interactive_region_->started_at >
      kInteractiveRegionTimeout) {
    CancelInteractiveRegion(CaptureStatus::kCancelled,
                            "region_selection_timed_out",
                            /*destroy_overlay=*/true);
    return;
  }
  if (interactive_region_->poll_in_flight) {
    return;
  }

  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive()) {
    CancelInteractiveRegion(CaptureStatus::kSurfaceUnavailable,
                            "frame_unavailable_during_region_select",
                            /*destroy_overlay=*/false);
    return;
  }

  interactive_region_->poll_in_flight = true;
  rfh->ExecuteJavaScriptInIsolatedWorld(
      std::u16string(kPollRegionSelectorScript),
      base::BindOnce(&ScreenshotService::OnInteractiveRegionPolled,
                     weak_factory_.GetWeakPtr(), session_id),
      kBoringScreenshotWorldId);
}

void ScreenshotService::OnInteractiveRegionPolled(uint64_t session_id,
                                                  base::Value value) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_region_ || interactive_region_->id != session_id) {
    return;
  }
  interactive_region_->poll_in_flight = false;
  if (interactive_region_->waiting_overlay_clear || !value.is_dict()) {
    return;
  }

  interactive_region_poll_timer_.Stop();
  const base::DictValue& dict = value.GetDict();
  const std::string* status = dict.FindString("status");
  if (!status || *status != "confirmed") {
    CancelInteractiveRegion(CaptureStatus::kCancelled,
                            "region_selection_cancelled",
                            /*destroy_overlay=*/false);
    return;
  }

  const base::DictValue* selection = dict.FindDict("selection");
  if (!selection) {
    CancelInteractiveRegion(CaptureStatus::kInvalidRequest,
                            "region_selection_missing_bounds",
                            /*destroy_overlay=*/false);
    return;
  }

  const Rect region_dip{
      ClampNonNegativeMetric(selection->FindDouble("x")),
      ClampNonNegativeMetric(selection->FindDouble("y")),
      ClampPositiveMetric(selection->FindDouble("width")),
      ClampPositiveMetric(selection->FindDouble("height")),
  };
  if (region_dip.IsEmpty()) {
    CancelInteractiveRegion(CaptureStatus::kInvalidRequest,
                            "region_selection_empty",
                            /*destroy_overlay=*/false);
    return;
  }

  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive()) {
    CancelInteractiveRegion(CaptureStatus::kSurfaceUnavailable,
                            "frame_unavailable_after_region_select",
                            /*destroy_overlay=*/false);
    return;
  }

  // Wait for one compositor visual state commit so the removed selector overlay
  // is guaranteed gone from the surface before CopyFromSurface runs.
  interactive_region_->waiting_overlay_clear = true;
  rfh->InsertVisualStateCallback(base::BindOnce(
      &ScreenshotService::OnInteractiveRegionOverlayCleared,
      weak_factory_.GetWeakPtr(), session_id, region_dip));
}

void ScreenshotService::OnInteractiveRegionOverlayCleared(uint64_t session_id,
                                                          Rect region_dip,
                                                          bool visual_state_ok) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_region_ || interactive_region_->id != session_id) {
    return;
  }
  if (!visual_state_ok) {
    CancelInteractiveRegion(CaptureStatus::kCopyFailed,
                            "region_overlay_visual_state_failed",
                            /*destroy_overlay=*/false);
    return;
  }

  std::unique_ptr<InteractiveRegionSession> completed =
      std::move(interactive_region_);
  completed->request.mode = CaptureMode::kRegion;
  completed->request.region_dip = region_dip;
  Capture(std::move(completed->request), std::move(completed->callback));
}

void ScreenshotService::CancelInteractiveRegion(CaptureStatus status,
                                                std::string error_detail,
                                                bool destroy_overlay) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  interactive_region_poll_timer_.Stop();
  if (!interactive_region_) {
    return;
  }
  if (destroy_overlay) {
    DestroyInteractiveRegionOverlay();
  }
  std::unique_ptr<InteractiveRegionSession> cancelled =
      std::move(interactive_region_);
  if (cancelled->callback) {
    CaptureResult res;
    res.status = status;
    res.mode = CaptureMode::kRegion;
    res.error_detail = std::move(error_detail);
    std::move(cancelled->callback).Run(std::move(res));
  }
}

void ScreenshotService::DestroyInteractiveRegionOverlay() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  if (!rfh || !rfh->IsRenderFrameLive()) {
    return;
  }
  rfh->ExecuteJavaScriptInIsolatedWorld(
      std::u16string(kDestroyRegionSelectorScript), base::NullCallback(),
      kBoringScreenshotWorldId);
}

void ScreenshotService::StartInteractiveAnnotationCapture(
    CaptureRequest request,
    CaptureCallback callback) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!callback) {
    return;
  }
  // annotation_editor.js is a position:fixed viewport-only overlay, so
  // interactive annotation captures always operate on the visible viewport
  // (or an explicit non-empty region within it), never scrolled full-page.
  if (request.mode == CaptureMode::kFullPage ||
      (request.mode == CaptureMode::kRegion && request.region_dip.IsEmpty())) {
    request.mode = CaptureMode::kVisibleViewport;
  }

  if (active_capture_ || interactive_region_ || interactive_annotation_) {
    CaptureResult busy;
    busy.status = CaptureStatus::kCaptureInProgress;
    busy.mode = request.mode;
    busy.error_detail = "capture_already_in_progress";
    std::move(callback).Run(std::move(busy));
    return;
  }

  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    CaptureResult invalid;
    invalid.status = CaptureStatus::kInvalidWebContents;
    invalid.mode = request.mode;
    invalid.error_detail = "web_contents_unavailable";
    std::move(callback).Run(std::move(invalid));
    return;
  }

  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  content::RenderWidgetHostView* view = contents->GetRenderWidgetHostView();
  if (!rfh || !rfh->IsRenderFrameLive() || !view ||
      !view->IsSurfaceAvailableForCopy()) {
    CaptureResult unavailable;
    unavailable.status = CaptureStatus::kSurfaceUnavailable;
    unavailable.mode = request.mode;
    unavailable.error_detail = "surface_or_frame_unavailable";
    std::move(callback).Run(std::move(unavailable));
    return;
  }

  const std::u16string script = BuildStartAnnotationEditorScript();
  if (script.empty()) {
    CaptureResult unavailable;
    unavailable.status = CaptureStatus::kSurfaceUnavailable;
    unavailable.mode = request.mode;
    unavailable.error_detail = "annotation_editor_script_unavailable";
    std::move(callback).Run(std::move(unavailable));
    return;
  }

  auto session = std::make_unique<InteractiveAnnotationSession>();
  session->id = next_capture_id_++;
  session->request = std::move(request);
  session->callback = std::move(callback);
  session->started_at = base::TimeTicks::Now();
  const uint64_t session_id = session->id;
  interactive_annotation_ = std::move(session);

  rfh->ExecuteJavaScriptInIsolatedWorld(
      script,
      base::BindOnce(&ScreenshotService::OnInteractiveAnnotationInjected,
                     weak_factory_.GetWeakPtr(), session_id),
      kBoringScreenshotWorldId);
}

void ScreenshotService::OnInteractiveAnnotationInjected(uint64_t session_id,
                                                        base::Value value) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_annotation_ || interactive_annotation_->id != session_id) {
    return;
  }
  if (!value.GetIfBool().value_or(false)) {
    CancelInteractiveAnnotation(CaptureStatus::kCopyFailed,
                                "annotation_editor_injection_failed",
                                /*destroy_overlay=*/false);
    return;
  }

  interactive_annotation_poll_timer_.Start(
      FROM_HERE, kInteractiveRegionPollInterval,
      base::BindRepeating(&ScreenshotService::PollInteractiveAnnotationResult,
                          weak_factory_.GetWeakPtr(), session_id));
}

void ScreenshotService::PollInteractiveAnnotationResult(uint64_t session_id) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_annotation_ || interactive_annotation_->id != session_id ||
      interactive_annotation_->waiting_overlay_clear) {
    interactive_annotation_poll_timer_.Stop();
    return;
  }
  if (base::TimeTicks::Now() - interactive_annotation_->started_at >
      kInteractiveRegionTimeout) {
    CancelInteractiveAnnotation(CaptureStatus::kCancelled,
                                "annotation_session_timed_out",
                                /*destroy_overlay=*/true);
    return;
  }
  if (interactive_annotation_->poll_in_flight) {
    return;
  }

  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive()) {
    CancelInteractiveAnnotation(CaptureStatus::kSurfaceUnavailable,
                                "frame_unavailable_during_annotation",
                                /*destroy_overlay=*/false);
    return;
  }

  interactive_annotation_->poll_in_flight = true;
  rfh->ExecuteJavaScriptInIsolatedWorld(
      std::u16string(kPollAnnotationEditorScript),
      base::BindOnce(&ScreenshotService::OnInteractiveAnnotationPolled,
                     weak_factory_.GetWeakPtr(), session_id),
      kBoringScreenshotWorldId);
}

void ScreenshotService::OnInteractiveAnnotationPolled(uint64_t session_id,
                                                      base::Value value) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_annotation_ || interactive_annotation_->id != session_id) {
    return;
  }
  interactive_annotation_->poll_in_flight = false;
  if (interactive_annotation_->waiting_overlay_clear || !value.is_dict()) {
    return;
  }

  interactive_annotation_poll_timer_.Stop();
  const base::DictValue& dict = value.GetDict();
  const std::string* status = dict.FindString("status");
  if (!status || *status != "confirmed") {
    CancelInteractiveAnnotation(CaptureStatus::kCancelled,
                                "annotation_session_cancelled",
                                /*destroy_overlay=*/false);
    return;
  }

  std::vector<RedactionRect> redactions;
  if (const base::ListValue* list = dict.FindList("annotations")) {
    const size_t count = std::min(list->size(), kMaxRedactionRects);
    redactions.reserve(count);
    for (size_t i = 0; i < count; ++i) {
      const base::DictValue* item = (*list)[i].GetIfDict();
      if (!item) {
        continue;
      }
      const int32_t width = ClampPositiveMetric(item->FindDouble("width"));
      const int32_t height = ClampPositiveMetric(item->FindDouble("height"));
      if (width <= 0 || height <= 0) {
        continue;
      }
      RedactionRect rect;
      rect.x = ClampNonNegativeMetric(item->FindDouble("x"));
      rect.y = ClampNonNegativeMetric(item->FindDouble("y"));
      rect.width = width;
      rect.height = height;
      rect.mode = ParseRedactionMode(item->FindString("mode"));
      const int32_t raw_block =
          ClampPositiveMetric(item->FindDouble("blockSize"));
      rect.block_size =
          raw_block > 0 ? raw_block : kDefaultPixelateBlockSize;
      const int32_t raw_border =
          ClampPositiveMetric(item->FindDouble("borderPx"));
      rect.border_px =
          raw_border > 0 ? raw_border : kDefaultHighlightBorderPx;
      rect.color = (rect.mode == RedactionMode::kHighlightBox)
                       ? kDefaultHighlightColor
                       : kDefaultBlackoutColor;
      redactions.push_back(rect);
    }
  }

  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive()) {
    CancelInteractiveAnnotation(CaptureStatus::kSurfaceUnavailable,
                                "frame_unavailable_after_annotation",
                                /*destroy_overlay=*/false);
    return;
  }

  interactive_annotation_->waiting_overlay_clear = true;
  rfh->InsertVisualStateCallback(base::BindOnce(
      &ScreenshotService::OnInteractiveAnnotationOverlayCleared,
      weak_factory_.GetWeakPtr(), session_id, std::move(redactions)));
}

void ScreenshotService::OnInteractiveAnnotationOverlayCleared(
    uint64_t session_id,
    std::vector<RedactionRect> redactions,
    bool visual_state_ok) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!interactive_annotation_ || interactive_annotation_->id != session_id) {
    return;
  }
  if (!visual_state_ok) {
    CancelInteractiveAnnotation(CaptureStatus::kCopyFailed,
                                "annotation_overlay_visual_state_failed",
                                /*destroy_overlay=*/false);
    return;
  }

  std::unique_ptr<InteractiveAnnotationSession> completed =
      std::move(interactive_annotation_);
  if (completed->request.mode == CaptureMode::kFullPage ||
      (completed->request.mode == CaptureMode::kRegion &&
       completed->request.region_dip.IsEmpty())) {
    completed->request.mode = CaptureMode::kVisibleViewport;
  }
  completed->request.redactions_in_dip = true;
  CaptureWithRedactions(std::move(completed->request), std::move(redactions),
                        std::move(completed->callback));
}

void ScreenshotService::CancelInteractiveAnnotation(CaptureStatus status,
                                                    std::string error_detail,
                                                    bool destroy_overlay) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  interactive_annotation_poll_timer_.Stop();
  if (!interactive_annotation_) {
    return;
  }
  if (destroy_overlay) {
    DestroyInteractiveAnnotationOverlay();
  }
  std::unique_ptr<InteractiveAnnotationSession> cancelled =
      std::move(interactive_annotation_);
  if (cancelled->callback) {
    CaptureResult res;
    res.status = status;
    res.mode = cancelled->request.mode;
    res.error_detail = std::move(error_detail);
    std::move(cancelled->callback).Run(std::move(res));
  }
}

void ScreenshotService::DestroyInteractiveAnnotationOverlay() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  if (!rfh || !rfh->IsRenderFrameLive()) {
    return;
  }
  rfh->ExecuteJavaScriptInIsolatedWorld(
      std::u16string(kDestroyAnnotationEditorScript), base::NullCallback(),
      kBoringScreenshotWorldId);
}

void ScreenshotService::CancelActiveCapture() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (interactive_region_) {
    CancelInteractiveRegion(CaptureStatus::kCancelled, "capture_cancelled",
                            /*destroy_overlay=*/true);
  }
  if (interactive_annotation_) {
    CancelInteractiveAnnotation(CaptureStatus::kCancelled, "capture_cancelled",
                                /*destroy_overlay=*/true);
  }
  if (!active_capture_) {
    return;
  }
  if (active_capture_->should_restore_scroll) {
    const int32_t restore_x = active_capture_->original_scroll_x_dip;
    const int32_t restore_y = active_capture_->original_scroll_y_dip;
    active_capture_->should_restore_scroll = false;
    RestorePageScrollOffset(restore_x, restore_y);
  }
  FailActiveCapture(CaptureStatus::kCancelled, "capture_cancelled");
}

void ScreenshotService::PrimaryPageChanged(content::Page& page) {
  if (interactive_region_) {
    CancelInteractiveRegion(CaptureStatus::kCancelled, "page_navigated",
                            /*destroy_overlay=*/false);
  }
  if (interactive_annotation_) {
    CancelInteractiveAnnotation(CaptureStatus::kCancelled, "page_navigated",
                                /*destroy_overlay=*/false);
  }
  if (active_capture_) {
    // Do not try to restore scroll on the new document after navigation.
    active_capture_->should_restore_scroll = false;
    CancelActiveCapture();
  }
}

void ScreenshotService::PrimaryMainFrameRenderProcessGone(
    base::TerminationStatus status) {
  if (interactive_region_) {
    CancelInteractiveRegion(CaptureStatus::kSurfaceUnavailable,
                            "render_process_gone",
                            /*destroy_overlay=*/false);
  }
  if (interactive_annotation_) {
    CancelInteractiveAnnotation(CaptureStatus::kSurfaceUnavailable,
                                "render_process_gone",
                                /*destroy_overlay=*/false);
  }
  if (active_capture_) {
    // The renderer process terminated, so pending isolated-world JS callbacks
    // will never arrive and scroll restoration is impossible.
    active_capture_->should_restore_scroll = false;
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "render_process_gone");
  }
}

void ScreenshotService::WebContentsDestroyed() {
  if (interactive_region_) {
    CancelInteractiveRegion(CaptureStatus::kCancelled, "web_contents_destroyed",
                            /*destroy_overlay=*/false);
  }
  if (interactive_annotation_) {
    CancelInteractiveAnnotation(CaptureStatus::kCancelled,
                                "web_contents_destroyed",
                                /*destroy_overlay=*/false);
  }
  if (active_capture_) {
    active_capture_->should_restore_scroll = false;
    CancelActiveCapture();
  }
}

void ScreenshotService::StartSingleSurfaceCapture() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_) {
    return;
  }
  content::WebContents* contents = web_contents();
  content::RenderWidgetHostView* view =
      contents ? contents->GetRenderWidgetHostView() : nullptr;
  if (!view || !view->IsSurfaceAvailableForCopy()) {
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "surface_unavailable");
    return;
  }

  gfx::Size view_size_dip = view->GetVisibleViewportSize();
  if (view_size_dip.IsEmpty()) {
    view_size_dip = view->GetViewBounds().size();
  }
  const Size viewport_dip{view_size_dip.width(), view_size_dip.height()};
  if (viewport_dip.IsEmpty()) {
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "empty_viewport_bounds");
    return;
  }

  const double scale = SanitizeDeviceScaleFactor(view->GetDeviceScaleFactor());
  active_capture_->device_scale_factor = scale;
  gfx::Rect src_rect;
  Size expected_px;

  if (active_capture_->request.mode == CaptureMode::kRegion) {
    const Rect clamped_dip =
        ClampRectToBounds(active_capture_->request.region_dip, viewport_dip);
    if (clamped_dip.IsEmpty()) {
      FailActiveCapture(CaptureStatus::kInvalidRequest,
                        "empty_or_out_of_bounds_region");
      return;
    }
    active_capture_->effective_region_dip = clamped_dip;
    const Rect scaled_px = DipRectToPhysicalPx(clamped_dip, scale);
    expected_px = Size{scaled_px.width, scaled_px.height};
    src_rect = gfx::Rect(clamped_dip.x, clamped_dip.y, clamped_dip.width,
                         clamped_dip.height);
  } else {
    active_capture_->effective_region_dip = Rect{};
    expected_px = DipSizeToPhysicalPx(viewport_dip, scale);
    src_rect = gfx::Rect();
  }

  if (ExceedsCaptureLimits(expected_px, active_capture_->request.limits)) {
    FailActiveCapture(CaptureStatus::kMemoryLimitExceeded,
                      "capture_exceeds_memory_or_dimension_limit");
    return;
  }

  const uint64_t capture_id = active_capture_->id;
  view->CopyFromSurface(
      src_rect,
      gfx::Size(),  // Preserve native physical DPI pixel resolution.
      kSurfaceCopyTimeout,
      base::BindPostTask(
          content::GetUIThreadTaskRunner({}),
          base::BindOnce(&ScreenshotService::OnSingleSurfaceCopied,
                         weak_factory_.GetWeakPtr(), capture_id)));
}

void ScreenshotService::StartFullPageCapture() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_) {
    return;
  }
  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  content::RenderWidgetHostView* view =
      contents ? contents->GetRenderWidgetHostView() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive() || !view ||
      !view->IsSurfaceAvailableForCopy()) {
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "surface_or_frame_unavailable");
    return;
  }

  const uint64_t capture_id = active_capture_->id;
  rfh->ExecuteJavaScriptInIsolatedWorld(
      std::u16string(kMeasureFullPageScript),
      base::BindOnce(&ScreenshotService::OnFullPageMetricsReceived,
                     weak_factory_.GetWeakPtr(), capture_id),
      kBoringScreenshotWorldId);
}

void ScreenshotService::OnFullPageMetricsReceived(uint64_t capture_id,
                                                  base::Value value) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }
  content::WebContents* contents = web_contents();
  content::RenderWidgetHostView* view =
      contents ? contents->GetRenderWidgetHostView() : nullptr;
  if (!view || !view->IsSurfaceAvailableForCopy()) {
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "surface_unavailable");
    return;
  }

  if (!value.is_dict()) {
    FailActiveCapture(CaptureStatus::kCopyFailed, "page_metrics_unavailable");
    return;
  }
  const base::DictValue& metrics = value.GetDict();

  Size viewport_dip{
      ClampPositiveMetric(metrics.FindDouble("viewWidth")),
      ClampPositiveMetric(metrics.FindDouble("viewHeight")),
  };
  if (viewport_dip.IsEmpty()) {
    const gfx::Size fallback = view->GetVisibleViewportSize();
    viewport_dip = Size{fallback.width(), fallback.height()};
  }
  const Size document_dip{
      std::max(viewport_dip.width,
               ClampPositiveMetric(metrics.FindDouble("docWidth"))),
      std::max(viewport_dip.height,
               ClampPositiveMetric(metrics.FindDouble("docHeight"))),
  };

  active_capture_->original_scroll_x_dip =
      ClampNonNegativeMetric(metrics.FindDouble("scrollX"));
  active_capture_->original_scroll_y_dip =
      ClampNonNegativeMetric(metrics.FindDouble("scrollY"));

  const double scale = SanitizeDeviceScaleFactor(view->GetDeviceScaleFactor());
  active_capture_->device_scale_factor = scale;
  FullPagePlan plan = PlanFullPageCapture(document_dip, viewport_dip, scale,
                                          active_capture_->request.limits);
  if (!plan.ok ||
      ExceedsCaptureLimits(plan.output_px, active_capture_->request.limits)) {
    FailActiveCapture(CaptureStatus::kMemoryLimitExceeded,
                      "full_page_plan_invalid_or_over_limit");
    return;
  }

  SkBitmap stitched;
  if (!stitched.tryAllocN32Pixels(plan.output_px.width,
                                  plan.output_px.height)) {
    FailActiveCapture(CaptureStatus::kMemoryLimitExceeded,
                      "stitched_bitmap_allocation_failed");
    return;
  }
  stitched.eraseColor(SK_ColorTRANSPARENT);

  active_capture_->full_page_plan = std::move(plan);
  active_capture_->stitched_bitmap = std::move(stitched);
  active_capture_->should_restore_scroll = true;
  active_capture_->next_tile_index = 0;
  active_capture_->tiles_captured = 0;

  CaptureNextFullPageTile(capture_id);
}

void ScreenshotService::CaptureNextFullPageTile(uint64_t capture_id) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }

  const FullPagePlan& plan = active_capture_->full_page_plan;
  if (active_capture_->next_tile_index >= plan.tiles.size()) {
    if (active_capture_->should_restore_scroll) {
      const int32_t restore_x = active_capture_->original_scroll_x_dip;
      const int32_t restore_y = active_capture_->original_scroll_y_dip;
      active_capture_->should_restore_scroll = false;
      RestorePageScrollOffset(restore_x, restore_y);
    }
    SkBitmap completed = std::move(active_capture_->stitched_bitmap);
    FinalizeCapturedBitmap(capture_id, std::move(completed));
    return;
  }

  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive()) {
    active_capture_->should_restore_scroll = false;
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable, "frame_unavailable");
    return;
  }

  const uint32_t tile_index = active_capture_->next_tile_index;
  const CaptureTile& tile = plan.tiles[tile_index];

  // Execute window.scrollTo() and wait for its isolated-world callback BEFORE
  // issuing InsertVisualStateCallback(), because local-frame JS execution and
  // widget compositor VisualStateRequest travel on separate non-associated
  // Mojo pipes.
  rfh->ExecuteJavaScriptInIsolatedWorld(
      BuildScrollToScript(tile.scroll_x_dip, tile.scroll_y_dip),
      base::BindOnce(&ScreenshotService::OnFullPageScrollExecuted,
                     weak_factory_.GetWeakPtr(), capture_id, tile_index),
      kBoringScreenshotWorldId);
}

void ScreenshotService::OnFullPageScrollExecuted(uint64_t capture_id,
                                                 uint32_t tile_index,
                                                 base::Value value) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }

  content::WebContents* contents = web_contents();
  content::RenderFrameHost* rfh =
      contents ? contents->GetPrimaryMainFrame() : nullptr;
  if (!rfh || !rfh->IsRenderFrameLive()) {
    active_capture_->should_restore_scroll = false;
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "frame_unavailable_after_scroll");
    return;
  }
  if (tile_index >= active_capture_->full_page_plan.tiles.size() ||
      !value.GetIfBool().value_or(false)) {
    if (active_capture_->should_restore_scroll) {
      const int32_t rx = active_capture_->original_scroll_x_dip;
      const int32_t ry = active_capture_->original_scroll_y_dip;
      active_capture_->should_restore_scroll = false;
      RestorePageScrollOffset(rx, ry);
    }
    FailActiveCapture(CaptureStatus::kCopyFailed, "scroll_script_failed");
    return;
  }

  rfh->InsertVisualStateCallback(base::BindOnce(
      &ScreenshotService::OnFullPageScrollCommitted, weak_factory_.GetWeakPtr(),
      capture_id, tile_index));
}

void ScreenshotService::OnFullPageScrollCommitted(uint64_t capture_id,
                                                  uint32_t tile_index,
                                                  bool visual_state_ok) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }
  if (!visual_state_ok) {
    if (active_capture_->should_restore_scroll) {
      active_capture_->should_restore_scroll = false;
      RestorePageScrollOffset(active_capture_->original_scroll_x_dip,
                              active_capture_->original_scroll_y_dip);
    }
    FailActiveCapture(CaptureStatus::kCopyFailed,
                      "visual_state_commit_failed");
    return;
  }

  content::WebContents* contents = web_contents();
  content::RenderWidgetHostView* view =
      contents ? contents->GetRenderWidgetHostView() : nullptr;
  if (!view || !view->IsSurfaceAvailableForCopy() ||
      tile_index >= active_capture_->full_page_plan.tiles.size()) {
    if (active_capture_->should_restore_scroll) {
      active_capture_->should_restore_scroll = false;
      RestorePageScrollOffset(active_capture_->original_scroll_x_dip,
                              active_capture_->original_scroll_y_dip);
    }
    FailActiveCapture(CaptureStatus::kSurfaceUnavailable,
                      "surface_unavailable_during_scroll");
    return;
  }

  const CaptureTile& tile = active_capture_->full_page_plan.tiles[tile_index];
  const gfx::Rect src_rect(tile.src_rect_dip.x, tile.src_rect_dip.y,
                           tile.src_rect_dip.width, tile.src_rect_dip.height);
  const gfx::Size output_size(tile.dst_size_px.width, tile.dst_size_px.height);

  view->CopyFromSurface(
      src_rect, output_size, kSurfaceCopyTimeout,
      base::BindPostTask(
          content::GetUIThreadTaskRunner({}),
          base::BindOnce(&ScreenshotService::OnFullPageTileCopied,
                         weak_factory_.GetWeakPtr(), capture_id, tile_index)));
}

void ScreenshotService::OnSingleSurfaceCopied(
    uint64_t capture_id,
    const content::CopyFromSurfaceResult& result) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }
  if (!result.has_value()) {
    FailActiveCapture(CaptureStatus::kCopyFailed,
                      CopyErrorToString(result.error()));
    return;
  }
  const SkBitmap& bitmap = result->bitmap;
  if (bitmap.drawsNothing()) {
    FailActiveCapture(CaptureStatus::kCopyFailed, "empty_bitmap_returned");
    return;
  }
  if (ExceedsCaptureLimits(Size{bitmap.width(), bitmap.height()},
                           active_capture_->request.limits)) {
    FailActiveCapture(CaptureStatus::kMemoryLimitExceeded,
                      "returned_bitmap_exceeds_limit");
    return;
  }

  active_capture_->tiles_captured = 1;
  FinalizeCapturedBitmap(capture_id, bitmap);
}

void ScreenshotService::OnFullPageTileCopied(
    uint64_t capture_id,
    uint32_t tile_index,
    const content::CopyFromSurfaceResult& result) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }

  auto restore_scroll_on_error = [this]() {
    if (active_capture_ && active_capture_->should_restore_scroll) {
      const int32_t rx = active_capture_->original_scroll_x_dip;
      const int32_t ry = active_capture_->original_scroll_y_dip;
      active_capture_->should_restore_scroll = false;
      RestorePageScrollOffset(rx, ry);
    }
  };

  if (!result.has_value()) {
    restore_scroll_on_error();
    FailActiveCapture(CaptureStatus::kCopyFailed,
                      CopyErrorToString(result.error()));
    return;
  }
  const SkBitmap& tile_bitmap = result->bitmap;
  if (tile_bitmap.drawsNothing() ||
      tile_index >= active_capture_->full_page_plan.tiles.size()) {
    restore_scroll_on_error();
    FailActiveCapture(CaptureStatus::kCopyFailed, "tile_bitmap_empty");
    return;
  }

  const CaptureTile& tile = active_capture_->full_page_plan.tiles[tile_index];
  sk_sp<SkImage> tile_image = SkImages::RasterFromBitmap(tile_bitmap);
  if (!tile_image) {
    restore_scroll_on_error();
    FailActiveCapture(CaptureStatus::kCopyFailed, "tile_image_creation_failed");
    return;
  }

  SkCanvas canvas(active_capture_->stitched_bitmap);
  const SkRect src = SkRect::MakeWH(static_cast<SkScalar>(tile_bitmap.width()),
                                    static_cast<SkScalar>(tile_bitmap.height()));
  const SkRect dst =
      SkRect::MakeXYWH(static_cast<SkScalar>(tile.dst_origin_px.x),
                       static_cast<SkScalar>(tile.dst_origin_px.y),
                       static_cast<SkScalar>(tile.dst_size_px.width),
                       static_cast<SkScalar>(tile.dst_size_px.height));
  canvas.drawImageRect(tile_image, src, dst,
                       SkSamplingOptions(SkFilterMode::kLinear), nullptr,
                       SkCanvas::kStrict_SrcRectConstraint);

  active_capture_->tiles_captured += 1;
  active_capture_->next_tile_index = tile_index + 1;
  CaptureNextFullPageTile(capture_id);
}

void ScreenshotService::RestorePageScrollOffset(int32_t scroll_x_dip,
                                                int32_t scroll_y_dip) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  if (!rfh || !rfh->IsRenderFrameLive()) {
    return;
  }
  rfh->ExecuteJavaScriptInIsolatedWorld(
      BuildScrollToScript(scroll_x_dip, scroll_y_dip), base::NullCallback(),
      kBoringScreenshotWorldId);
}

void ScreenshotService::FinalizeCapturedBitmap(uint64_t capture_id,
                                               SkBitmap bitmap) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }
  if (bitmap.drawsNothing()) {
    FailActiveCapture(CaptureStatus::kCopyFailed, "final_bitmap_empty");
    return;
  }

  const Size final_px{bitmap.width(), bitmap.height()};
  if (ExceedsCaptureLimits(final_px, active_capture_->request.limits)) {
    FailActiveCapture(CaptureStatus::kMemoryLimitExceeded,
                      "final_bitmap_exceeds_limit");
    return;
  }

  active_capture_->captured_size_px = final_px;

  // Apply irreversible privacy redactions / annotations to the captured bitmap
  // BEFORE writing to the clipboard or encoding the PNG file.
  if (!active_capture_->request.redactions.empty()) {
    const size_t cap =
        std::min(active_capture_->request.redactions.size(), kMaxRedactionRects);
    std::vector<RedactionRect> resolved_redactions;
    resolved_redactions.reserve(cap);

    const double scale =
        SanitizeDeviceScaleFactor(active_capture_->device_scale_factor);
    const int32_t origin_x_dip =
        active_capture_->request.mode == CaptureMode::kRegion
            ? active_capture_->effective_region_dip.x
            : 0;
    const int32_t origin_y_dip =
        active_capture_->request.mode == CaptureMode::kRegion
            ? active_capture_->effective_region_dip.y
            : 0;

    for (size_t i = 0; i < cap; ++i) {
      RedactionRect rect = active_capture_->request.redactions[i];
      if (active_capture_->request.redactions_in_dip) {
        const int64_t shifted_x =
            static_cast<int64_t>(rect.x) - static_cast<int64_t>(origin_x_dip);
        const int64_t shifted_y =
            static_cast<int64_t>(rect.y) - static_cast<int64_t>(origin_y_dip);
        const int32_t clamped_x = static_cast<int32_t>(
            std::clamp<int64_t>(shifted_x, std::numeric_limits<int32_t>::min(),
                                std::numeric_limits<int32_t>::max()));
        const int32_t clamped_y = static_cast<int32_t>(
            std::clamp<int64_t>(shifted_y, std::numeric_limits<int32_t>::min(),
                                std::numeric_limits<int32_t>::max()));
        const Rect px = DipRectToPhysicalPx(
            Rect{clamped_x, clamped_y, rect.width, rect.height}, scale,
            final_px);
        rect.x = px.x;
        rect.y = px.y;
        rect.width = px.width;
        rect.height = px.height;
        if (rect.mode == RedactionMode::kPixelate && rect.block_size > 0) {
          const int scaled_block = static_cast<int>(
              std::llround(static_cast<double>(rect.block_size) * scale));
          rect.block_size = std::clamp(scaled_block, kMinPixelateBlockSize,
                                       kMaxPixelateBlockSize);
        } else if (rect.mode == RedactionMode::kHighlightBox &&
                   rect.border_px > 0) {
          const int scaled_border = static_cast<int>(
              std::llround(static_cast<double>(rect.border_px) * scale));
          rect.border_px = std::clamp(scaled_border, kMinHighlightBorderPx,
                                      kMaxHighlightBorderPx);
        }
      }
      resolved_redactions.push_back(rect);
    }

    RedactionApplyStats redaction_stats;
    SkBitmap redacted = ApplyRedactionsToSkBitmap(bitmap, resolved_redactions,
                                                  &redaction_stats);
    if (!redaction_stats.ok || redacted.drawsNothing()) {
      FailActiveCapture(CaptureStatus::kCopyFailed, "redaction_apply_failed");
      return;
    }
    bitmap = std::move(redacted);
    active_capture_->redactions_applied = redaction_stats.rects_applied;
  }

  if (NeedsClipboard(active_capture_->request.destination)) {
    ui::ScopedClipboardWriter writer(ui::ClipboardBuffer::kCopyPaste);
    content::WebContents* contents = web_contents();
    content::BrowserContext* browser_context =
        contents ? contents->GetBrowserContext() : nullptr;
    if (browser_context && browser_context->IsOffTheRecord()) {
      writer.MarkAsOffTheRecord();
    }
    writer.WriteImage(bitmap);
    active_capture_->copied_to_clipboard = true;
  }

  if (!NeedsFileSave(active_capture_->request.destination)) {
    CaptureResult done;
    done.status = CaptureStatus::kOk;
    done.mode = active_capture_->request.mode;
    done.captured_size_px = active_capture_->captured_size_px;
    done.copied_to_clipboard = active_capture_->copied_to_clipboard;
    done.truncated = active_capture_->full_page_plan.truncated;
    done.truncation_reason = active_capture_->full_page_plan.truncation_reason;
    done.tiles_captured = active_capture_->tiles_captured;
    done.redactions_applied = active_capture_->redactions_applied;
    FinishActiveCapture(std::move(done));
    return;
  }

  const base::FilePath target_path = active_capture_->resolved_output_path;
  const bool discard_transparency =
      active_capture_->request.discard_transparency;

  // Offload both PNG encoding and atomic file write to ThreadPool (never UI).
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
      base::BindOnce(&EncodePngAndSaveAtomicallyOnWorker, std::move(bitmap),
                     target_path, discard_transparency),
      base::BindOnce(
          [](base::WeakPtr<ScreenshotService> self, uint64_t id,
             base::FilePath saved_path, EncodeAndSaveOutcome outcome) {
            if (!self) {
              return;
            }
            self->OnPngEncodedAndSaved(id, std::move(saved_path),
                                       outcome.status, outcome.encoded_bytes,
                                       std::move(outcome.error_detail));
          },
          weak_factory_.GetWeakPtr(), capture_id, target_path));
}

void ScreenshotService::OnPngEncodedAndSaved(uint64_t capture_id,
                                             base::FilePath target_path,
                                             CaptureStatus io_status,
                                             size_t encoded_bytes,
                                             std::string error_detail) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_ || active_capture_->id != capture_id) {
    return;
  }

  CaptureResult done;
  done.status = io_status;
  done.mode = active_capture_->request.mode;
  done.captured_size_px = active_capture_->captured_size_px;
  done.copied_to_clipboard = active_capture_->copied_to_clipboard;
  done.truncated = active_capture_->full_page_plan.truncated;
  done.truncation_reason = active_capture_->full_page_plan.truncation_reason;
  done.tiles_captured = active_capture_->tiles_captured;
  done.redactions_applied = active_capture_->redactions_applied;
  if (io_status == CaptureStatus::kOk) {
    done.saved_file_path = std::move(target_path);
    done.encoded_png_bytes = encoded_bytes;
  } else {
    done.error_detail = std::move(error_detail);
  }
  FinishActiveCapture(std::move(done));
}

void ScreenshotService::FinishActiveCapture(CaptureResult result) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_) {
    return;
  }
  std::unique_ptr<ActiveCapture> finished = std::move(active_capture_);
  if (finished->callback) {
    std::move(finished->callback).Run(std::move(result));
  }
}

void ScreenshotService::FailActiveCapture(CaptureStatus status,
                                          std::string error_detail) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!active_capture_) {
    return;
  }
  CaptureResult failed;
  failed.status = status;
  failed.mode = active_capture_->request.mode;
  failed.captured_size_px = active_capture_->captured_size_px;
  failed.copied_to_clipboard = active_capture_->copied_to_clipboard;
  failed.truncated = active_capture_->full_page_plan.truncated;
  failed.truncation_reason = active_capture_->full_page_plan.truncation_reason;
  failed.tiles_captured = active_capture_->tiles_captured;
  failed.redactions_applied = active_capture_->redactions_applied;
  failed.error_detail = std::move(error_detail);
  FinishActiveCapture(std::move(failed));
}

WEB_CONTENTS_USER_DATA_KEY_IMPL(ScreenshotService);

}  // namespace boring::screenshot
