// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_QR_PREVIEW_BUBBLE_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_QR_PREVIEW_BUBBLE_H_

#include <memory>
#include <string>

#include "base/callback_list.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "components/boring/guards/qr_inspector.h"
#include "content/public/browser/web_contents_observer.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/widget/widget.h"

class BrowserWindowInterface;

namespace content {
class Page;
class RenderFrameHost;
class WebContents;
}  // namespace content

namespace views {
class Label;
class MdTextButton;
class View;
}  // namespace views

// Offline QR code safe destination preview bubble.
//
// Triggered from the image context menu ("Inspect QR code safely"). Decodes
// same-origin <img>/<canvas> pixels in an isolated world (qr_decoder.js) with
// a RenderWidgetHostView::CopyFromSurface + off-UI-thread pure C++20 fallback
// for cross-origin tainted images, SVGs, or CSS background images.
//
// Safe lifetime guarantees:
//   - `delegate_` is declared before `widget_` so the BubbleDialogDelegate
//     always outlives its CLIENT_OWNS_WIDGET Widget during teardown.
//   - Observes BrowserWindowInterface (`RegisterBrowserDidClose`,
//     `RegisterActiveTabDidChange`) and WebContentsObserver (`PrimaryPageChanged`,
//     `WebContentsDestroyed`) to tear down synchronously before owners vanish.
//   - Clipboard writes call `MarkAsOffTheRecord()` in Incognito/OTR contexts.
//   - Dangerous non-web schemes disable "Open link" permanently; dangerous web
//     URLs require an explicit second confirmation click before opening.
class BoringQrPreviewBubble : public content::WebContentsObserver {
 public:
  // Runs offline isolated-world QR inspection at viewport point `(x_dip, y_dip)`
  // (falling back to CopyFromSurface for tainted cross-origin images), scores
  // the decoded payload via InspectDecodedQrPayload + ScamService, and opens
  // the safe preview bubble.
  static void InspectImageAtPoint(content::WebContents* contents,
                                  content::RenderFrameHost* frame,
                                  int x_dip,
                                  int y_dip,
                                  const gfx::Rect& node_bounds_dip);

  // Displays the preview bubble for an already-inspected QR payload.
  static void Show(content::WebContents* contents,
                   const gfx::Rect& anchor_rect_in_viewport_dip,
                   const boring::guards::QrInspectionResult& result);

  // Displays a calm notice when no readable QR code was found in the image.
  static void ShowNoQrFound(content::WebContents* contents,
                            const gfx::Rect& anchor_rect_in_viewport_dip);

  static void CloseCurrent();
  static BoringQrPreviewBubble* GetShowingForTesting();

  BoringQrPreviewBubble(content::WebContents* contents,
                        BrowserWindowInterface* browser,
                        const gfx::Rect& screen_anchor_rect,
                        boring::guards::QrInspectionResult result,
                        base::OnceClosure closed);
  BoringQrPreviewBubble(const BoringQrPreviewBubble&) = delete;
  BoringQrPreviewBubble& operator=(const BoringQrPreviewBubble&) = delete;
  ~BoringQrPreviewBubble() override;

  void ShowBubble();
  void Close();
  bool IsShowing() const;

  // content::WebContentsObserver:
  void PrimaryPageChanged(content::Page& page) override;
  void WebContentsDestroyed() override;

 private:
  void OnBrowserDidClose(BrowserWindowInterface* browser);
  void OnActiveTabDidChange(BrowserWindowInterface* browser);
  void DestroySynchronously();

  void BuildContents();
  void OnOpenLinkPressed();
  void OnCopyCleanLinkPressed();
  void OnCancelPressed();
  void OnCloseRequested(views::Widget::ClosedReason reason);

  base::WeakPtr<content::WebContents> contents_weak_;
  raw_ptr<BrowserWindowInterface> browser_ = nullptr;
  base::WeakPtr<views::Widget> owner_widget_;
  base::CallbackListSubscription browser_did_close_subscription_;
  base::CallbackListSubscription active_tab_changed_subscription_;
  base::OnceClosure closed_;

  const boring::guards::QrInspectionResult result_;
  const bool is_off_the_record_;
  bool danger_confirm_armed_ = false;

  raw_ptr<views::View> contents_ = nullptr;
  raw_ptr<views::Label> confirm_note_ = nullptr;
  raw_ptr<views::MdTextButton> open_button_ = nullptr;
  raw_ptr<views::MdTextButton> copy_button_ = nullptr;

  // `delegate_` MUST be declared before `widget_` so the delegate always
  // outlives the CLIENT_OWNS_WIDGET Widget during teardown.
  std::unique_ptr<views::BubbleDialogDelegate> delegate_;
  std::unique_ptr<views::Widget> widget_;

  base::WeakPtrFactory<BoringQrPreviewBubble> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_QR_PREVIEW_BUBBLE_H_
