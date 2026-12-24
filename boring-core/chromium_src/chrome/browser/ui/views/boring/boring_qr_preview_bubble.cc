// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_qr_preview_bubble.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/bind_post_task.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "chrome/common/chrome_isolated_world_ids.h"
#if defined(__has_include)
#if __has_include("components/boring/guards/qr_decoder_scripts.h")
#include "components/boring/guards/qr_decoder_scripts.h"
#define BORING_HAS_QR_DECODER_SCRIPTS 1
#endif
#endif
#include "components/boring/privacy/tracking_params.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/scam_service.h"
#include "components/vector_icons/vector_icons.h"
#include "components/viz/common/frame_sinks/copy_output_result.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/render_widget_host_view.h"
#include "content/public/browser/web_contents.h"
#include "third_party/skia/include/core/SkBitmap.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/base/clipboard/clipboard_buffer.h"
#include "ui/base/clipboard/scoped_clipboard_writer.h"
#include "ui/base/models/image_model.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/page_transition_types.h"
#include "ui/base/ui_base_types.h"
#include "ui/base/window_open_disposition.h"
#include "ui/color/color_id.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/size.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/image_view.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/separator.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view.h"
#include "url/gurl.h"

namespace {

constexpr int kQrBubbleWidth = 384;
constexpr int kQrBubbleMargin = 14;
constexpr int kHeaderIconSize = 18;
constexpr int kMaxCopyFromSurfaceSidePx = 1024;
constexpr base::TimeDelta kQrSurfaceCopyTimeout = base::Seconds(5);

struct ActiveQrBubbleSlot {
  uint64_t generation = 0;
  std::unique_ptr<BoringQrPreviewBubble> bubble;
};

ActiveQrBubbleSlot& ActiveBubbleSlot() {
  static base::NoDestructor<ActiveQrBubbleSlot> slot;
  return *slot;
}

void SetLabelFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

ui::ColorId VerdictColorFor(boring::guards::QrRiskVerdict verdict) {
  switch (verdict) {
    case boring::guards::QrRiskVerdict::kSafe:
      return kColorBoringOk;
    case boring::guards::QrRiskVerdict::kCaution:
      return kColorBoringPassportWarnText;
    case boring::guards::QrRiskVerdict::kDangerous:
      return kColorBoringPassportBad;
  }
  return kColorBoringPassportWarnText;
}

ui::ColorId VerdictTintFor(boring::guards::QrRiskVerdict verdict) {
  switch (verdict) {
    case boring::guards::QrRiskVerdict::kSafe:
      return ui::kColorBubbleFooterBackground;
    case boring::guards::QrRiskVerdict::kCaution:
      return kColorBoringPassportWarnTint;
    case boring::guards::QrRiskVerdict::kDangerous:
      return kColorBoringPassportBadTint;
  }
  return ui::kColorBubbleFooterBackground;
}

gfx::Rect ComputeScreenAnchorRect(content::WebContents* contents,
                                  const gfx::Rect& viewport_rect_dip) {
  const gfx::Rect container = contents->GetContainerBounds();
  if (container.IsEmpty()) {
    return viewport_rect_dip;
  }
  if (viewport_rect_dip.IsEmpty()) {
    return gfx::Rect(container.x() + container.width() / 2 - 20,
                     container.y() + 24, 40, 24);
  }
  gfx::Rect screen_rect = viewport_rect_dip;
  screen_rect.Offset(container.OffsetFromOrigin());
  screen_rect.Intersect(container);
  if (screen_rect.IsEmpty()) {
    return gfx::Rect(container.x() + container.width() / 2 - 20,
                     container.y() + 24, 40, 24);
  }
  return screen_rect;
}

gfx::Rect ExtractRectFromDict(const base::DictValue* dict,
                              const gfx::Rect& fallback) {
  if (!dict) {
    return fallback;
  }
  const std::optional<double> x = dict->FindDouble("x");
  const std::optional<double> y = dict->FindDouble("y");
  const std::optional<double> w = dict->FindDouble("width");
  const std::optional<double> h = dict->FindDouble("height");
  if (!x.has_value() || !y.has_value() || !w.has_value() || !h.has_value() ||
      !std::isfinite(*x) || !std::isfinite(*y) || !std::isfinite(*w) ||
      !std::isfinite(*h)) {
    return fallback;
  }
  const int rx = std::clamp(static_cast<int>(std::llround(*x)), 0, 16384);
  const int ry = std::clamp(static_cast<int>(std::llround(*y)), 0, 16384);
  const int rw = std::clamp(static_cast<int>(std::llround(*w)), 0, 16384);
  const int rh = std::clamp(static_cast<int>(std::llround(*h)), 0, 16384);
  if (rw < 21 || rh < 21) {
    return fallback;
  }
  return gfx::Rect(rx, ry, rw, rh);
}

void EvaluateAndShowQrPayload(base::WeakPtr<content::WebContents> weak_contents,
                              const gfx::Rect& anchor_rect_dip,
                              const std::string& page_host,
                              const std::string& raw_payload) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!weak_contents || weak_contents->IsBeingDestroyed()) {
    return;
  }

  boring::guards::QrInspectionContext ctx;
  ctx.source_page_host = page_host;

  boring::ScamService* scam = boring::ScamService::GetInstance();
  const GURL dest_url(raw_payload);
  if (scam && dest_url.is_valid() && dest_url.SchemeIsHTTPOrHTTPS()) {
    ctx.scam_list_matched = scam->IsListed(dest_url);
  }

  boring::guards::QrInspectionResult inspection =
      boring::guards::InspectDecodedQrPayload(raw_payload, ctx);
  if (scam && !ctx.scam_list_matched && !inspection.embedded_target.empty()) {
    const GURL embedded_url(inspection.embedded_target);
    if (embedded_url.is_valid() && embedded_url.SchemeIsHTTPOrHTTPS() &&
        scam->IsListed(embedded_url)) {
      ctx.scam_list_matched = true;
      inspection = boring::guards::InspectDecodedQrPayload(raw_payload, ctx);
    }
  }

  if (inspection.verdict == boring::guards::QrRiskVerdict::kDangerous ||
      inspection.open_blocked) {
    content::BrowserContext* context = weak_contents->GetBrowserContext();
    if (context && !context->IsOffTheRecord()) {
      std::string host = inspection.host;
      if (host.empty() && dest_url.is_valid() &&
          dest_url.SchemeIsHTTPOrHTTPS() && dest_url.has_host()) {
        host = dest_url.GetHost();
      }
      if (host.empty()) {
        host = page_host;
      }
      if (!host.empty()) {
        boring::RecordSafetyLogEventAsync(
            context->GetPath(), /*is_off_the_record=*/false,
            boring::SafetyEventCategory::kQrBlock, std::move(host),
            inspection.open_blocked ? "qr_blocked" : "qr_dangerous_warned");
      }
    }
  }

  BoringQrPreviewBubble::Show(weak_contents.get(), anchor_rect_dip, inspection);
}

// Decodes a captured SkBitmap on a background ThreadPool worker so large
// cross-origin surface copies never block the UI thread.
boring::guards::QrDecodeResult DecodeSkBitmapOnWorker(SkBitmap bitmap) {
  boring::guards::QrDecodeResult out;
  if (bitmap.drawsNothing()) {
    out.error = "empty_bitmap";
    return out;
  }
  const int w = bitmap.width();
  const int h = bitmap.height();
  if (w < 21 || h < 21 || w > boring::guards::kMaxQrDecodeDimension ||
      h > boring::guards::kMaxQrDecodeDimension) {
    out.error = "dimension_out_of_bounds";
    return out;
  }

  std::vector<uint8_t> gray(static_cast<size_t>(w) * static_cast<size_t>(h),
                            255);
  for (int y = 0; y < h; ++y) {
    uint8_t* dst_row =
        gray.data() + static_cast<size_t>(y) * static_cast<size_t>(w);
    for (int x = 0; x < w; ++x) {
      const SkColor c = bitmap.getColor(x, y);
      const uint32_t a = SkColorGetA(c);
      const uint32_t r =
          a == 255U ? SkColorGetR(c)
                    : ((SkColorGetR(c) * a + 255U * (255U - a)) / 255U);
      const uint32_t g =
          a == 255U ? SkColorGetG(c)
                    : ((SkColorGetG(c) * a + 255U * (255U - a)) / 255U);
      const uint32_t b =
          a == 255U ? SkColorGetB(c)
                    : ((SkColorGetB(c) * a + 255U * (255U - a)) / 255U);
      dst_row[x] = static_cast<uint8_t>(
          std::clamp<int>(static_cast<int>(0.299 * r + 0.587 * g + 0.114 * b),
                          0, 255));
    }
  }
  return boring::guards::DecodeQrFromGrayscale(gray, w, h);
}

void OnWorkerQrDecodeFinished(base::WeakPtr<content::WebContents> weak_contents,
                              gfx::Rect anchor_rect_dip,
                              std::string page_host,
                              boring::guards::QrDecodeResult decoded) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!weak_contents || weak_contents->IsBeingDestroyed()) {
    return;
  }
  if (!decoded.ok || decoded.payload.empty()) {
    BoringQrPreviewBubble::ShowNoQrFound(weak_contents.get(), anchor_rect_dip);
    return;
  }
  EvaluateAndShowQrPayload(weak_contents, anchor_rect_dip, page_host,
                           decoded.payload);
}

void OnSurfaceCopiedForQr(base::WeakPtr<content::WebContents> weak_contents,
                          gfx::Rect anchor_rect_dip,
                          std::string page_host,
                          const content::CopyFromSurfaceResult& result) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!weak_contents || weak_contents->IsBeingDestroyed()) {
    return;
  }
  if (!result.has_value() || result->bitmap.drawsNothing()) {
    BoringQrPreviewBubble::ShowNoQrFound(weak_contents.get(), anchor_rect_dip);
    return;
  }

  SkBitmap bitmap = result->bitmap;
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
      base::BindOnce(&DecodeSkBitmapOnWorker, std::move(bitmap)),
      base::BindOnce(&OnWorkerQrDecodeFinished, weak_contents, anchor_rect_dip,
                     std::move(page_host)));
}

void FallbackDecodeViaCopyFromSurface(
    base::WeakPtr<content::WebContents> weak_contents,
    content::RenderWidgetHostView* capture_view,
    const gfx::Rect& capture_rect_dip,
    const gfx::Rect& anchor_rect_dip,
    std::string page_host) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!weak_contents || weak_contents->IsBeingDestroyed()) {
    return;
  }
  content::RenderWidgetHostView* view =
      capture_view ? capture_view : weak_contents->GetRenderWidgetHostView();
  if (!view || !view->IsSurfaceAvailableForCopy()) {
    BoringQrPreviewBubble::ShowNoQrFound(weak_contents.get(), anchor_rect_dip);
    return;
  }

  gfx::Size view_size = view->GetVisibleViewportSize();
  if (view_size.IsEmpty()) {
    view_size = view->GetViewBounds().size();
  }
  if (view_size.IsEmpty()) {
    BoringQrPreviewBubble::ShowNoQrFound(weak_contents.get(), anchor_rect_dip);
    return;
  }

  gfx::Rect clamped = capture_rect_dip;
  clamped.Intersect(gfx::Rect(view_size));
  if (clamped.width() < 21 || clamped.height() < 21) {
    BoringQrPreviewBubble::ShowNoQrFound(weak_contents.get(), anchor_rect_dip);
    return;
  }

  const float raw_dsf = view->GetDeviceScaleFactor();
  const double dsf =
      (std::isfinite(raw_dsf) && raw_dsf >= 0.5f && raw_dsf <= 8.0f)
          ? static_cast<double>(raw_dsf)
          : 1.0;
  const double phys_w = static_cast<double>(clamped.width()) * dsf;
  const double phys_h = static_cast<double>(clamped.height()) * dsf;
  gfx::Size output_size;
  if (phys_w > kMaxCopyFromSurfaceSidePx ||
      phys_h > kMaxCopyFromSurfaceSidePx) {
    const double scale =
        std::min(static_cast<double>(kMaxCopyFromSurfaceSidePx) / phys_w,
                 static_cast<double>(kMaxCopyFromSurfaceSidePx) / phys_h);
    output_size = gfx::Size(
        std::max(21, static_cast<int>(std::llround(phys_w * scale))),
        std::max(21, static_cast<int>(std::llround(phys_h * scale))));
  }

  view->CopyFromSurface(
      clamped, output_size, kQrSurfaceCopyTimeout,
      base::BindPostTask(
          content::GetUIThreadTaskRunner({}),
          base::BindOnce(&OnSurfaceCopiedForQr, weak_contents, anchor_rect_dip,
                         std::move(page_host))));
}

std::u16string BuildIsolatedQrInspectScript(int x_dip, int y_dip) {
#if defined(BORING_HAS_QR_DECODER_SCRIPTS)
  std::string script = base::StrCat({
      "(function(){\n"
      "  try {\n"
      "    if (!globalThis.__boringQrDecoder) {\n"
      "      globalThis.__boringQrDecoder = ",
      boring::kQrDecoderScript,
      ";\n"
      "    }\n"
      "    var api = globalThis.__boringQrDecoder;\n"
      "    if (!api || typeof api.inspectImageAtPoint !== 'function') {\n"
      "      return {ok: false, tainted: true, reason: 'decoder_unavailable'};\n"
      "    }\n"
      "    return api.inspectImageAtPoint(",
      base::NumberToString(x_dip),
      ", ",
      base::NumberToString(y_dip),
      ", document, window);\n"
      "  } catch (_err) {\n"
      "    return {ok: false, tainted: true, reason: 'script_error'};\n"
      "  }\n"
      "})()",
  });
  return base::UTF8ToUTF16(script);
#else
  (void)x_dip;
  (void)y_dip;
  return std::u16string();
#endif
}

void OnIsolatedQrScriptFinished(
    base::WeakPtr<content::WebContents> weak_contents,
    gfx::Rect fallback_rect_dip,
    std::string page_host,
    base::Value result) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!weak_contents || weak_contents->IsBeingDestroyed()) {
    return;
  }

  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    FallbackDecodeViaCopyFromSurface(
        weak_contents, /*capture_view=*/nullptr, fallback_rect_dip,
        fallback_rect_dip, std::move(page_host));
    return;
  }

  const gfx::Rect rect_dip =
      ExtractRectFromDict(dict->FindDict("rect"), fallback_rect_dip);
  const bool ok = dict->FindBool("ok").value_or(false);
  const std::string* payload = dict->FindString("payload");
  if (ok && payload && !payload->empty()) {
    EvaluateAndShowQrPayload(weak_contents, rect_dip, page_host, *payload);
    return;
  }

  const bool tainted = dict->FindBool("tainted").value_or(false);
  if (tainted) {
    FallbackDecodeViaCopyFromSurface(
        weak_contents, /*capture_view=*/nullptr, rect_dip, rect_dip,
        std::move(page_host));
    return;
  }

  BoringQrPreviewBubble::ShowNoQrFound(weak_contents.get(), rect_dip);
}

}  // namespace

// static
void BoringQrPreviewBubble::InspectImageAtPoint(
    content::WebContents* contents,
    content::RenderFrameHost* frame,
    int x_dip,
    int y_dip,
    const gfx::Rect& node_bounds_dip) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }

  const GURL page_url = contents->GetLastCommittedURL();
  std::string page_host;
  if (page_url.is_valid()) {
    page_host.assign(page_url.host().data(), page_url.host().size());
  }

  const bool is_primary_main_frame =
      frame && frame == contents->GetPrimaryMainFrame();
  const gfx::Rect root_anchor_rect(std::max(0, x_dip - 20),
                                   std::max(0, y_dip - 20), 40, 40);
  const gfx::Rect root_fallback_rect =
      (is_primary_main_frame && !node_bounds_dip.IsEmpty())
          ? node_bounds_dip
          : gfx::Rect(std::max(0, x_dip - 160), std::max(0, y_dip - 160), 320,
                      320);

  base::WeakPtr<content::WebContents> weak_contents = contents->GetWeakPtr();

  // Only run isolated-world DOM hit-testing in the primary main frame where
  // root-viewport (x_dip, y_dip) and getBoundingClientRect() share the same
  // coordinate space.
  if (is_primary_main_frame && frame->IsRenderFrameLive()) {
    const std::u16string script = BuildIsolatedQrInspectScript(x_dip, y_dip);
    if (!script.empty()) {
      frame->ExecuteJavaScriptInIsolatedWorld(
          script,
          base::BindOnce(&OnIsolatedQrScriptFinished, weak_contents,
                         root_fallback_rect, std::move(page_host)),
          ISOLATED_WORLD_ID_CHROME_INTERNAL);
      return;
    }
  }

  // For subframes (same-process iframes or OOPIFs), fall back directly to
  // CopyFromSurface. For OOPIFs, node_bounds_dip is in local frame root DIPs
  // on frame->GetView(), while the bubble anchor stays in root viewport DIPs.
  content::RenderWidgetHostView* main_view =
      contents->GetRenderWidgetHostView();
  content::RenderWidgetHostView* frame_view = frame ? frame->GetView() : nullptr;
  if (!is_primary_main_frame && frame_view && frame_view != main_view &&
      !node_bounds_dip.IsEmpty()) {
    FallbackDecodeViaCopyFromSurface(weak_contents, frame_view, node_bounds_dip,
                                     root_anchor_rect, std::move(page_host));
    return;
  }

  FallbackDecodeViaCopyFromSurface(
      weak_contents, main_view, root_fallback_rect,
      is_primary_main_frame ? root_fallback_rect : root_anchor_rect,
      std::move(page_host));
}

// static
void BoringQrPreviewBubble::Show(
    content::WebContents* contents,
    const gfx::Rect& anchor_rect_in_viewport_dip,
    const boring::guards::QrInspectionResult& result) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }

  BrowserWindowInterface* browser =
      GlobalBrowserCollection::GetInstance()->FindBrowserWithTab(contents);
  if (browser && browser->IsDeleteScheduled()) {
    return;
  }

  const gfx::Rect screen_anchor =
      ComputeScreenAnchorRect(contents, anchor_rect_in_viewport_dip);

  ActiveQrBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble) {
    slot.bubble.reset();
  }

  const uint64_t generation = ++slot.generation;
  auto clear_slot = base::BindOnce(
      [](uint64_t expected_generation) {
        ActiveQrBubbleSlot& s = ActiveBubbleSlot();
        if (s.generation == expected_generation) {
          s.bubble.reset();
        }
      },
      generation);

  slot.bubble = std::make_unique<BoringQrPreviewBubble>(
      contents, browser, screen_anchor, result, std::move(clear_slot));
  slot.bubble->ShowBubble();
}

// static
void BoringQrPreviewBubble::ShowNoQrFound(
    content::WebContents* contents,
    const gfx::Rect& anchor_rect_in_viewport_dip) {
  boring::guards::QrInspectionResult empty_result =
      boring::guards::InspectDecodedQrPayload("");
  Show(contents, anchor_rect_in_viewport_dip, empty_result);
}

// static
void BoringQrPreviewBubble::CloseCurrent() {
  ActiveQrBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble) {
    slot.bubble->Close();
  }
}

// static
BoringQrPreviewBubble* BoringQrPreviewBubble::GetShowingForTesting() {
  ActiveQrBubbleSlot& slot = ActiveBubbleSlot();
  return (slot.bubble && slot.bubble->IsShowing()) ? slot.bubble.get()
                                                   : nullptr;
}

BoringQrPreviewBubble::BoringQrPreviewBubble(
    content::WebContents* contents,
    BrowserWindowInterface* browser,
    const gfx::Rect& screen_anchor_rect,
    boring::guards::QrInspectionResult result,
    base::OnceClosure closed)
    : content::WebContentsObserver(contents),
      contents_weak_(contents ? contents->GetWeakPtr() : nullptr),
      browser_(browser),
      owner_widget_(
          contents
              ? [] (content::WebContents* wc) -> base::WeakPtr<views::Widget> {
                  views::Widget* w =
                      views::Widget::GetTopLevelWidgetForNativeView(
                          wc->GetNativeView());
                  return w ? w->GetWeakPtr() : nullptr;
                }(contents)
              : nullptr),
      closed_(std::move(closed)),
      result_(std::move(result)),
      is_off_the_record_(contents && contents->GetBrowserContext() &&
                         contents->GetBrowserContext()->IsOffTheRecord()) {
  if (browser_) {
    browser_did_close_subscription_ = browser_->RegisterBrowserDidClose(
        base::BindRepeating(&BoringQrPreviewBubble::OnBrowserDidClose,
                            weak_factory_.GetWeakPtr()));
    active_tab_changed_subscription_ = browser_->RegisterActiveTabDidChange(
        base::BindRepeating(&BoringQrPreviewBubble::OnActiveTabDidChange,
                            weak_factory_.GetWeakPtr()));
  }

  delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      views::BubbleAnchor(), views::BubbleBorder::TOP_LEFT);
  if (contents) {
    delegate_->set_parent_window(contents->GetNativeView());
  }
  delegate_->SetAnchorRect(screen_anchor_rect);
  delegate_->SetAccessibleTitle(u"QR Code Destination Inspector");
  delegate_->SetShowTitle(false);
  delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  delegate_->SetEnableArrowKeyTraversal(true);
  delegate_->set_margins(gfx::Insets());
  delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);
  delegate_->set_fixed_width(kQrBubbleWidth);

  auto root = std::make_unique<views::View>();
  root->SetBackground(boring_ui::CreateSatinPopupBackground(
      owner_widget_.get(), ui::kColorBubbleBackground));
  auto* layout = root->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets(kQrBubbleMargin),
      10));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  contents_ = root.get();
  delegate_->SetContentsView(std::move(root));

  BuildContents();
}

BoringQrPreviewBubble::~BoringQrPreviewBubble() {
  weak_factory_.InvalidateWeakPtrs();
  Observe(nullptr);
  browser_did_close_subscription_ = {};
  active_tab_changed_subscription_ = {};
  contents_weak_.reset();
  browser_ = nullptr;
  confirm_note_ = nullptr;
  open_button_ = nullptr;
  copy_button_ = nullptr;
  contents_ = nullptr;
  widget_.reset();
}

void BoringQrPreviewBubble::ShowBubble() {
  if (widget_) {
    widget_->Show();
    return;
  }
  widget_ = views::BubbleDialogDelegate::CreateBubble(
      delegate_.get(),
      base::BindOnce(&BoringQrPreviewBubble::OnCloseRequested,
                     weak_factory_.GetWeakPtr()));
  widget_->Show();
}

void BoringQrPreviewBubble::Close() {
  if (widget_) {
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

bool BoringQrPreviewBubble::IsShowing() const {
  return widget_ && widget_->IsVisible();
}

void BoringQrPreviewBubble::PrimaryPageChanged(content::Page& page) {
  DestroySynchronously();
}

void BoringQrPreviewBubble::WebContentsDestroyed() {
  DestroySynchronously();
}

void BoringQrPreviewBubble::OnBrowserDidClose(BrowserWindowInterface* browser) {
  DestroySynchronously();
}

void BoringQrPreviewBubble::OnActiveTabDidChange(
    BrowserWindowInterface* browser) {
  DestroySynchronously();
}

void BoringQrPreviewBubble::DestroySynchronously() {
  weak_factory_.InvalidateWeakPtrs();
  Observe(nullptr);
  browser_did_close_subscription_ = {};
  active_tab_changed_subscription_ = {};
  contents_weak_.reset();
  browser_ = nullptr;
  confirm_note_ = nullptr;
  open_button_ = nullptr;
  copy_button_ = nullptr;
  contents_ = nullptr;
  base::OnceClosure closed = std::move(closed_);
  widget_.reset();
  if (closed) {
    // May synchronously delete `this` via ActiveBubbleSlot().bubble.reset().
    // Do not access any member of `this` after this call.
    std::move(closed).Run();
  }
}

void BoringQrPreviewBubble::BuildContents() {
  if (!contents_) {
    return;
  }
  confirm_note_ = nullptr;
  open_button_ = nullptr;
  copy_button_ = nullptr;
  contents_->RemoveAllChildViews();

  // Header row: shield icon + title + semantic risk verdict pill.
  auto* header =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  header->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  header->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kCenter);
  header->SetBetweenChildSpacing(8);

  auto* icon = header->AddChildView(std::make_unique<views::ImageView>());
  icon->SetImage(ui::ImageModel::FromVectorIcon(
      vector_icons::kShieldIcon, VerdictColorFor(result_.verdict),
      kHeaderIconSize));

  auto* title = header->AddChildView(
      std::make_unique<views::Label>(u"QR code inspector"));
  title->SetEnabledColor(ui::kColorLabelForeground);
  title->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  SetLabelFont(title, 14, gfx::Font::Weight::SEMIBOLD);
  header->SetFlexForView(title, 1);

  if (result_.payload_kind != boring::guards::QrPayloadKind::kEmpty) {
    auto* badge =
        header->AddChildView(std::make_unique<views::BoxLayoutView>());
    badge->SetInsideBorderInsets(gfx::Insets::VH(3, 8));
    badge->SetBackground(views::CreateRoundedRectBackground(
        VerdictTintFor(result_.verdict), 10.0f));
    badge->SetBorder(views::CreateRoundedRectBorder(
        1, 10.0f, VerdictColorFor(result_.verdict)));
    auto* badge_lbl = badge->AddChildView(std::make_unique<views::Label>(
        base::UTF8ToUTF16(result_.verdict_label)));
    badge_lbl->SetEnabledColor(VerdictColorFor(result_.verdict));
    SetLabelFont(badge_lbl, 11, gfx::Font::Weight::SEMIBOLD);
  }

  // Payload type subtitle.
  auto* kind_label = contents_->AddChildView(std::make_unique<views::Label>(
      base::UTF8ToUTF16(result_.payload_kind_label)));
  kind_label->SetEnabledColor(ui::kColorLabelForegroundSecondary);
  kind_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  SetLabelFont(kind_label, 12, gfx::Font::Weight::MEDIUM);

  // Decoded destination / payload preview card (safe truncated text).
  if (!result_.display_payload.empty()) {
    auto* payload_card =
        contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
    payload_card->SetOrientation(views::BoxLayout::Orientation::kVertical);
    payload_card->SetInsideBorderInsets(gfx::Insets::VH(8, 10));
    payload_card->SetBackground(views::CreateRoundedRectBackground(
        ui::kColorBubbleFooterBackground, 10.0f));
    payload_card->SetBorder(
        views::CreateRoundedRectBorder(1, 10.0f, kColorBoringEdge));

    auto* payload_lbl =
        payload_card->AddChildView(std::make_unique<views::Label>(
            base::UTF8ToUTF16(result_.display_payload)));
    payload_lbl->SetEnabledColor(ui::kColorLabelForeground);
    payload_lbl->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    payload_lbl->SetMultiLine(true);
    payload_lbl->SetAllowCharacterBreak(true);
    payload_lbl->SetSelectable(true);
    SetLabelFont(payload_lbl, 12, gfx::Font::Weight::MEDIUM);
  }

  // Calm plain-language risk summary and reasons.
  if (!result_.reasons.empty()) {
    const ui::ColorId reason_color =
        result_.verdict == boring::guards::QrRiskVerdict::kDangerous
            ? static_cast<ui::ColorId>(kColorBoringPassportBad)
            : static_cast<ui::ColorId>(ui::kColorLabelForegroundSecondary);
    for (const std::string& reason : result_.reasons) {
      auto* reason_lbl = contents_->AddChildView(
          std::make_unique<views::Label>(base::UTF8ToUTF16(reason)));
      reason_lbl->SetEnabledColor(reason_color);
      reason_lbl->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      reason_lbl->SetMultiLine(true);
      SetLabelFont(reason_lbl, 12, gfx::Font::Weight::MEDIUM);
    }
  } else if (!result_.summary.empty()) {
    auto* summary_lbl = contents_->AddChildView(
        std::make_unique<views::Label>(base::UTF8ToUTF16(result_.summary)));
    summary_lbl->SetEnabledColor(ui::kColorLabelForegroundSecondary);
    summary_lbl->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    summary_lbl->SetMultiLine(true);
    SetLabelFont(summary_lbl, 12, gfx::Font::Weight::MEDIUM);
  }

  // Extra confirmation note (hidden until user clicks Open link on a Dangerous
  // web URL).
  if (result_.requires_extra_confirm && !result_.open_blocked) {
    auto* note = contents_->AddChildView(std::make_unique<views::Label>(
        u"Opening this link may expose your account or device. Click Open "
        u"anyway if you are certain you trust it."));
    note->SetEnabledColor(kColorBoringPassportBad);
    note->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    note->SetMultiLine(true);
    note->SetVisible(false);
    SetLabelFont(note, 11, gfx::Font::Weight::SEMIBOLD);
    confirm_note_ = note;
  }

  contents_->AddChildView(std::make_unique<views::Separator>());

  // Action row: "Open link" (disabled/gated for dangerous), "Copy clean link",
  // and "Cancel".
  auto* actions =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  actions->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  actions->SetBetweenChildSpacing(8);

  if (result_.is_navigable_web_url || result_.open_blocked) {
    auto open_btn = std::make_unique<views::MdTextButton>(
        base::BindRepeating(&BoringQrPreviewBubble::OnOpenLinkPressed,
                            weak_factory_.GetWeakPtr()),
        u"Open link");
    open_btn->SetStyle(
        result_.verdict == boring::guards::QrRiskVerdict::kSafe
            ? ui::ButtonStyle::kProminent
            : ui::ButtonStyle::kTonal);
    open_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
    if (result_.open_blocked) {
      open_btn->SetEnabled(false);
    }
    open_button_ = actions->AddChildView(std::move(open_btn));
  }

  if (!result_.raw_payload.empty()) {
    const std::u16string copy_label =
        result_.is_navigable_web_url ? u"Copy clean link" : u"Copy text";
    auto copy_btn = std::make_unique<views::MdTextButton>(
        base::BindRepeating(&BoringQrPreviewBubble::OnCopyCleanLinkPressed,
                            weak_factory_.GetWeakPtr()),
        copy_label);
    copy_btn->SetStyle(ui::ButtonStyle::kTonal);
    copy_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
    copy_button_ = actions->AddChildView(std::move(copy_btn));
  }

  auto cancel_btn = std::make_unique<views::MdTextButton>(
      base::BindRepeating(&BoringQrPreviewBubble::OnCancelPressed,
                          weak_factory_.GetWeakPtr()),
      u"Cancel");
  cancel_btn->SetStyle(ui::ButtonStyle::kDefault);
  cancel_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
  actions->AddChildView(std::move(cancel_btn));
}

void BoringQrPreviewBubble::OnOpenLinkPressed() {
  if (result_.open_blocked || !result_.open_allowed ||
      !result_.is_navigable_web_url) {
    return;
  }

  // Require an explicit second click for Dangerous web destinations (scam
  // blocklist, lookalike brand, raw IP, punycode spoof, or userinfo@ URL).
  if (result_.requires_extra_confirm && !danger_confirm_armed_) {
    danger_confirm_armed_ = true;
    if (confirm_note_) {
      confirm_note_->SetVisible(true);
    }
    if (open_button_) {
      open_button_->SetText(u"Open anyway");
    }
    if (widget_ && delegate_) {
      delegate_->SizeToContents();
    }
    return;
  }

  const GURL target(result_.raw_payload);
  if (!target.is_valid() || !target.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  if (!contents_weak_ || contents_weak_->IsBeingDestroyed()) {
    Close();
    return;
  }

  contents_weak_->OpenURL(
      content::OpenURLParams(target, content::Referrer(),
                             WindowOpenDisposition::kNewForegroundTab,
                             ui::PAGE_TRANSITION_LINK,
                             /*is_renderer_initiated=*/false),
      /*navigation_handle_callback=*/{});
  Close();
}

void BoringQrPreviewBubble::OnCopyCleanLinkPressed() {
  if (result_.raw_payload.empty()) {
    return;
  }
  std::string to_copy = result_.raw_payload;
  if (result_.is_navigable_web_url) {
    to_copy = boring::StripTrackingParamsForCopy(result_.raw_payload);
  }
  ui::ScopedClipboardWriter scw(ui::ClipboardBuffer::kCopyPaste);
  if (is_off_the_record_) {
    scw.MarkAsOffTheRecord();
  }
  scw.WriteText(base::UTF8ToUTF16(to_copy));
  if (copy_button_) {
    copy_button_->SetText(u"Copied");
  }
}

void BoringQrPreviewBubble::OnCancelPressed() {
  Close();
}

void BoringQrPreviewBubble::OnCloseRequested(
    views::Widget::ClosedReason reason) {
  weak_factory_.InvalidateWeakPtrs();
  Observe(nullptr);
  browser_did_close_subscription_ = {};
  active_tab_changed_subscription_ = {};
  contents_weak_.reset();
  browser_ = nullptr;
  confirm_note_ = nullptr;
  open_button_ = nullptr;
  copy_button_ = nullptr;
  contents_ = nullptr;
  if (closed_) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, std::move(closed_));
  }
}
