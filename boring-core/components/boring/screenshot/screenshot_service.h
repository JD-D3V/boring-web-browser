// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCREENSHOT_SCREENSHOT_SERVICE_H_
#define COMPONENTS_BORING_SCREENSHOT_SCREENSHOT_SERVICE_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/weak_ptr.h"
#include "base/process/kill.h"
#include "base/time/time.h"
#include "base/timer/timer.h"
#include "components/boring/screenshot/pii_redactor.h"
#include "components/boring/screenshot/screenshot_geometry.h"
#include "content/public/browser/render_widget_host_view.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"
#include "third_party/skia/include/core/SkBitmap.h"
#include "url/gurl.h"

namespace base {
class Value;
}  // namespace base

namespace content {
class Page;
class WebContents;
}  // namespace content

namespace boring::screenshot {

enum class CaptureMode {
  kVisibleViewport = 0,
  kRegion,
  kFullPage,
};

enum class CaptureDestination {
  kSavePng = 0,
  kClipboard,
  kClipboardAndSavePng,
};

enum class CaptureStatus {
  kOk = 0,
  kCancelled,
  kInvalidRequest,
  kInvalidWebContents,
  kSurfaceUnavailable,
  kCopyFailed,
  kMemoryLimitExceeded,
  kEncodingFailed,
  kFileWriteFailed,
  kCaptureInProgress,
};

struct CaptureRequest {
  CaptureMode mode = CaptureMode::kVisibleViewport;
  CaptureDestination destination = CaptureDestination::kSavePng;
  // Region in CSS/DIP coordinates relative to the visible viewport. Used only
  // when mode == CaptureMode::kRegion.
  Rect region_dip;
  // Explicit target PNG file path. Must not reference parent directories ("..")
  // and must end with a safe ".png" basename. When empty and output_directory
  // is set, a safe default filename is generated automatically.
  base::FilePath output_path;
  // Directory used when output_path is empty and destination writes a PNG.
  base::FilePath output_directory;
  // Security and memory DoS bounds enforced before allocating or encoding.
  CaptureLimits limits;
  // Passed through to gfx::PNGCodec::EncodeBGRASkBitmap().
  bool discard_transparency = false;
  // Optional privacy redactions / callout annotations applied irreversibly to
  // the captured SkBitmap BEFORE PNG encoding and clipboard write.
  std::vector<RedactionRect> redactions;
  // When true, `redactions` coordinates are in viewport CSS/DIP space and are
  // translated (and scaled by device scale factor) into bitmap pixel space.
  bool redactions_in_dip = false;
};

struct CaptureResult {
  CaptureStatus status = CaptureStatus::kInvalidRequest;
  CaptureMode mode = CaptureMode::kVisibleViewport;
  Size captured_size_px;
  base::FilePath saved_file_path;
  size_t encoded_png_bytes = 0;
  bool copied_to_clipboard = false;
  bool truncated = false;
  TruncationReason truncation_reason = TruncationReason::kNone;
  uint32_t tiles_captured = 0;
  size_t redactions_applied = 0;
  std::string error_detail;

  bool ok() const { return status == CaptureStatus::kOk; }
};

using CaptureCallback = base::OnceCallback<void(CaptureResult)>;

// Chromium 159 page capture orchestrator attached per WebContents.
//
// Design and security invariants:
//   - Zero Chromium patches required; uses only public //content, //ui, //skia,
//     and //base APIs.
//   - Zero network calls; operates purely on local compositor surfaces and
//     isolated-world DOM scroll metrics.
//   - Zero UI-thread file I/O: PNG encoding and atomic sibling temp-file save
//     (base::ImportantFileWriter::WriteFileAtomically) always run on a
//     base::ThreadPool blocking worker.
//   - Off-the-record clipboard captures mark ScopedClipboardWriter as
//     off-the-record so Windows clipboard history / cloud sync exclude them.
//   - Enforces strict dimension, decoded pixel buffer memory, and tile count
//     caps before allocating stitched bitmaps.
class ScreenshotService
    : public content::WebContentsObserver,
      public content::WebContentsUserData<ScreenshotService> {
 public:
  ~ScreenshotService() override;

  ScreenshotService(const ScreenshotService&) = delete;
  ScreenshotService& operator=(const ScreenshotService&) = delete;

  // Starts an asynchronous capture in visible-viewport, region, or bounded
  // full-page mode. Must be called on the UI thread.
  void Capture(CaptureRequest request, CaptureCallback callback);

  // Starts an asynchronous capture applying `redactions` irreversibly via
  // ApplyRedactionsToRgbaBuffer() to the captured SkBitmap BEFORE PNG encoding
  // and clipboard write (preserving ScopedClipboardWriter::MarkAsOffTheRecord()
  // in Incognito). Must be called on the UI thread.
  void CaptureWithRedactions(CaptureRequest request,
                             std::vector<RedactionRect> redactions,
                             CaptureCallback callback);

  // Launches the isolated-world interactive crosshair region selector overlay
  // (embedded region_selector.js) on the active page. On confirmation, waits
  // one compositor visual state commit so the overlay is completely removed
  // before capturing the selected DIP rectangle via Capture(). On Escape,
  // cancellation, navigation, or timeout, cleans up the overlay and invokes
  // `callback` with CaptureStatus::kCancelled. Must be called on the UI thread.
  void StartInteractiveRegionCapture(CaptureRequest request,
                                     CaptureCallback callback);

  // Launches the isolated-world closed Shadow DOM quick annotation and privacy
  // redaction overlay (embedded annotation_editor.js). On confirmation, waits
  // one compositor visual state commit so the overlay is completely removed
  // before capturing and irreversibly redacting via CaptureWithRedactions().
  // Must be called on the UI thread.
  void StartInteractiveAnnotationCapture(CaptureRequest request,
                                         CaptureCallback callback);

  // Cancels any in-progress capture or interactive overlay session on this
  // WebContents and invokes its callback with CaptureStatus::kCancelled.
  void CancelActiveCapture();

  bool has_active_capture() const {
    return active_capture_ != nullptr || interactive_region_ != nullptr ||
           interactive_annotation_ != nullptr;
  }

  // Applies `redactions` irreversibly to a fresh mutable N32 copy of `source`
  // via ApplyRedactionsToRgbaBuffer(). Returns an empty SkBitmap on error.
  static SkBitmap ApplyRedactionsToSkBitmap(
      const SkBitmap& source,
      std::span<const RedactionRect> redactions,
      RedactionApplyStats* out_stats = nullptr);

  // Builds a safe default output path under `output_directory`:
  //   <output_directory>/Boring_Screenshot_YYYY-MM-DD_HHMMSS_<sanitized_host>.png
  // Returns an empty FilePath if `output_directory` is empty or unsafe.
  static base::FilePath BuildDefaultOutputPath(
      const base::FilePath& output_directory,
      const GURL& page_url,
      base::Time now = base::Time::Now());

  // content::WebContentsObserver:
  void PrimaryPageChanged(content::Page& page) override;
  void PrimaryMainFrameRenderProcessGone(
      base::TerminationStatus status) override;
  void WebContentsDestroyed() override;

 private:
  friend class content::WebContentsUserData<ScreenshotService>;

  struct ActiveCapture;
  struct InteractiveRegionSession;
  struct InteractiveAnnotationSession;

  explicit ScreenshotService(content::WebContents* web_contents);

  void OnInteractiveRegionInjected(uint64_t session_id, base::Value value);
  void PollInteractiveRegionResult(uint64_t session_id);
  void OnInteractiveRegionPolled(uint64_t session_id, base::Value value);
  void OnInteractiveRegionOverlayCleared(uint64_t session_id,
                                         Rect region_dip,
                                         bool visual_state_ok);
  void CancelInteractiveRegion(CaptureStatus status,
                               std::string error_detail,
                               bool destroy_overlay);
  void DestroyInteractiveRegionOverlay();

  void OnInteractiveAnnotationInjected(uint64_t session_id, base::Value value);
  void PollInteractiveAnnotationResult(uint64_t session_id);
  void OnInteractiveAnnotationPolled(uint64_t session_id, base::Value value);
  void OnInteractiveAnnotationOverlayCleared(
      uint64_t session_id,
      std::vector<RedactionRect> redactions,
      bool visual_state_ok);
  void CancelInteractiveAnnotation(CaptureStatus status,
                                   std::string error_detail,
                                   bool destroy_overlay);
  void DestroyInteractiveAnnotationOverlay();

  void StartSingleSurfaceCapture();
  void StartFullPageCapture();
  void OnFullPageMetricsReceived(uint64_t capture_id, base::Value value);
  void CaptureNextFullPageTile(uint64_t capture_id);
  void OnFullPageScrollExecuted(uint64_t capture_id,
                                uint32_t tile_index,
                                base::Value value);
  void OnFullPageScrollCommitted(uint64_t capture_id,
                                 uint32_t tile_index,
                                 bool visual_state_ok);
  void OnSingleSurfaceCopied(uint64_t capture_id,
                             const content::CopyFromSurfaceResult& result);
  void OnFullPageTileCopied(uint64_t capture_id,
                            uint32_t tile_index,
                            const content::CopyFromSurfaceResult& result);

  void RestorePageScrollOffset(int32_t scroll_x_dip, int32_t scroll_y_dip);
  void FinalizeCapturedBitmap(uint64_t capture_id, SkBitmap bitmap);
  void OnPngEncodedAndSaved(uint64_t capture_id,
                            base::FilePath target_path,
                            CaptureStatus io_status,
                            size_t encoded_bytes,
                            std::string error_detail);

  void FinishActiveCapture(CaptureResult result);
  void FailActiveCapture(CaptureStatus status, std::string error_detail);

  uint64_t next_capture_id_ = 1;
  std::unique_ptr<ActiveCapture> active_capture_;
  std::unique_ptr<InteractiveRegionSession> interactive_region_;
  std::unique_ptr<InteractiveAnnotationSession> interactive_annotation_;
  base::RepeatingTimer interactive_region_poll_timer_;
  base::RepeatingTimer interactive_annotation_poll_timer_;

  base::WeakPtrFactory<ScreenshotService> weak_factory_{this};

  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace boring::screenshot

#endif  // COMPONENTS_BORING_SCREENSHOT_SCREENSHOT_SERVICE_H_
