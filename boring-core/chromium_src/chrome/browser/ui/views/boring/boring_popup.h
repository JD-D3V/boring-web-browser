// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_POPUP_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_POPUP_H_

// The motion our own popups share: the shield's panel and the search
// engine menu. Header only, so the toolbar and the location bar targets
// can both use it without either depending on the other.

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

#include "base/functional/callback.h"
#include "base/location.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/task/sequenced_task_runner.h"
#include "base/time/time.h"
#include "cc/paint/paint_flags.h"
#include "cc/paint/paint_shader.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "third_party/skia/include/core/SkColor.h"
#include "third_party/skia/include/core/SkPoint.h"
#include "third_party/skia/include/core/SkRRect.h"
#include "third_party/skia/include/core/SkTileMode.h"
#include "ui/color/color_id.h"
#include "ui/color/color_provider.h"
#include "ui/compositor/layer.h"
#include "ui/gfx/animation/animation.h"
#include "ui/gfx/animation/animation_delegate.h"
#include "ui/gfx/animation/slide_animation.h"
#include "ui/gfx/animation/tween.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/color_utils.h"
#include "ui/gfx/geometry/insets_f.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rect_f.h"
#include "ui/gfx/geometry/rounded_corners_f.h"
#include "ui/gfx/geometry/rrect_f.h"
#include "ui/gfx/geometry/transform.h"
#include "ui/native_theme/native_theme.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/controls/button/button.h"
#include "ui/views/view.h"
#include "ui/views/widget/widget.h"

namespace boring_ui {

// Shared smooth rounded geometry for Boring menus, popups, and bubbles.
inline constexpr int kPopupCornerRadius = 16;
inline constexpr int kPopupCardRadius = 14;
inline constexpr int kPopupRowRadius = 10;

// Resolves the owning browser window's active Top bar gradient for a popup or
// menu widget by checking an explicit owner first, then walking widget parents.
// Returns an inactive spec under Windows High Contrast so system colours win.
inline GlassGradientSpec ResolvePopupGlassGradient(
    const views::Widget* widget,
    const views::Widget* owner = nullptr) {
  const ui::NativeTheme* native_theme =
      ui::NativeTheme::GetInstanceForNativeUi();
  if (native_theme && native_theme->preferred_contrast() ==
                          ui::NativeTheme::PreferredContrast::kMore) {
    return {};
  }
  if (owner) {
    GlassGradientSpec spec = GetWidgetGlassGradient(owner);
    if (spec.is_active()) {
      return spec;
    }
  }
  for (const views::Widget* cur = widget; cur; cur = cur->parent()) {
    GlassGradientSpec spec = GetWidgetGlassGradient(cur);
    if (spec.is_active()) {
      return spec;
    }
  }
  return {};
}

// Whisper-soft translucent hairline for elevated chips and tiles, keeping
// high-contrast outlines sharp when Windows High Contrast is active.
inline SkColor WhisperBorderColor(const ui::ColorProvider* colors,
                                  uint8_t alpha = 0x18) {
  if (!colors) {
    return SK_ColorTRANSPARENT;
  }
  const ui::NativeTheme* native_theme =
      ui::NativeTheme::GetInstanceForNativeUi();
  if (native_theme && native_theme->preferred_contrast() ==
                          ui::NativeTheme::PreferredContrast::kMore) {
    return colors->GetColor(kColorBoringEdge);
  }
  return SkColorSetA(colors->GetColor(ui::kColorLabelForeground), alpha);
}

// Soft layered fill for rounded tonal chips and tiles over a solid popup
// surface. When a satin gradient is active on the popup, uses a soft translucent
// veil over the 100% opaque satin canvas so the gradient flows cleanly beneath
// the chip without ever becoming transparent to the page behind.
inline SkColor TonalChipFillColor(
    const ui::ColorProvider* colors,
    const views::Widget* widget,
    const views::Widget* owner,
    bool hot,
    ui::ColorId rest_color_id = ui::kColorBubbleFooterBackground) {
  if (!colors) {
    return SK_ColorTRANSPARENT;
  }
  if (hot) {
    return colors->GetColor(ui::kColorAppMenuRowBackgroundHovered);
  }
  if (ResolvePopupGlassGradient(widget, owner).is_active()) {
    const SkColor paper = colors->GetColor(ui::kColorBubbleBackground);
    const bool dark = color_utils::IsDark(SkColorSetA(paper, SK_AlphaOPAQUE));
    return dark ? SkColorSetARGB(0x16, 0xff, 0xff, 0xff)
                : SkColorSetARGB(0xA4, 0xff, 0xff, 0xff);
  }
  return colors->GetColor(rest_color_id);
}

// Paints a 100% solid opaque (`SK_AlphaOPAQUE`) popup/menu surface. When the
// owning browser window has an active Top bar gradient, blends 18% of the
// gradient stops onto solid `base_color_id` (stepping down if ever needed to
// preserve >= 11:1 primary ink contrast) with zero text bleed-through.
inline void PaintSatinPopupSurface(gfx::Canvas* canvas,
                                   const gfx::RectF& bounds,
                                   const gfx::RoundedCornersF& corners,
                                   const ui::ColorProvider* colors,
                                   ui::ColorId base_color_id,
                                   const views::Widget* widget,
                                   const views::Widget* owner = nullptr) {
  if (!canvas || bounds.IsEmpty() || !colors) {
    return;
  }
  const SkColor paper =
      SkColorSetA(colors->GetColor(base_color_id), SK_AlphaOPAQUE);
  const GlassGradientSpec spec = ResolvePopupGlassGradient(widget, owner);

  cc::PaintFlags flags;
  flags.setAntiAlias(true);
  flags.setStyle(cc::PaintFlags::kFill_Style);

  if (!spec.is_active()) {
    flags.setColor(paper);
    canvas->sk_canvas()->drawRRect(SkRRect(gfx::RRectF(bounds, corners)),
                                   flags);
    return;
  }

  const bool dark = color_utils::IsDark(paper);
  const SkColor ink =
      dark ? SkColorSetRGB(0xec, 0xeb, 0xe7) : SkColorSetRGB(0x1f, 0x1e, 0x1c);
  const auto& raw_stops = dark ? spec.dark_stops : spec.light_stops;
  std::array<SkColor4f, 4> satin_stops = {};
  for (size_t i = 0; i < spec.stop_count; ++i) {
    const SkColor stop = SkColorSetA(raw_stops[i], SK_AlphaOPAQUE);
    float mix = 0.18f;
    SkColor blended =
        SkColorSetA(color_utils::AlphaBlend(stop, paper, mix), SK_AlphaOPAQUE);
    while (mix > 0.10f && color_utils::GetContrastRatio(ink, blended) < 11.0f) {
      mix -= 0.02f;
      blended = SkColorSetA(color_utils::AlphaBlend(stop, paper, mix),
                            SK_AlphaOPAQUE);
    }
    satin_stops[i] = SkColor4f::FromColor(blended);
  }

  const SkPoint points[2] = {SkPoint::Make(bounds.x(), bounds.y()),
                             SkPoint::Make(bounds.right(), bounds.bottom())};
  flags.setShader(cc::PaintShader::MakeLinearGradient(
      points, satin_stops.data(), nullptr, static_cast<int>(spec.stop_count),
      SkTileMode::kClamp));
  canvas->sk_canvas()->drawRRect(SkRRect(gfx::RRectF(bounds, corners)), flags);
}

class SatinPopupBackground : public views::Background {
 public:
  SatinPopupBackground(views::Widget* owner,
                       ui::ColorId base_color_id,
                       bool inset_by_border,
                       gfx::RoundedCornersF corners)
      : owner_(owner ? owner->GetWeakPtr() : nullptr),
        base_color_id_(base_color_id),
        inset_by_border_(inset_by_border),
        corners_(corners) {}

  void Paint(gfx::Canvas* canvas, views::View* view) const override {
    gfx::RectF bounds(view->GetLocalBounds());
    if (inset_by_border_ && view->GetBorder()) {
      bounds.Inset(gfx::InsetsF(view->GetBorder()->GetInsets()));
    }
    PaintSatinPopupSurface(canvas, bounds, corners_, view->GetColorProvider(),
                           base_color_id_, view->GetWidget(), owner_.get());
  }

 private:
  const base::WeakPtr<views::Widget> owner_;
  const ui::ColorId base_color_id_;
  const bool inset_by_border_;
  const gfx::RoundedCornersF corners_;
};

inline std::unique_ptr<views::Background> CreateSatinPopupBackground(
    views::Widget* owner = nullptr,
    ui::ColorId base_color_id = ui::kColorBubbleBackground,
    bool inset_by_border = false,
    gfx::RoundedCornersF corners = gfx::RoundedCornersF(0)) {
  return std::make_unique<SatinPopupBackground>(owner, base_color_id,
                                                inset_by_border, corners);
}

class SatinFooterBackground : public views::Background {
 public:
  SatinFooterBackground(views::Widget* owner,
                        ui::ColorId solid_color_id,
                        gfx::RoundedCornersF corners)
      : owner_(owner ? owner->GetWeakPtr() : nullptr),
        solid_color_id_(solid_color_id),
        corners_(corners) {}

  void Paint(gfx::Canvas* canvas, views::View* view) const override {
    const ui::ColorProvider* colors = view->GetColorProvider();
    if (!colors) {
      return;
    }
    SkColor fill = colors->GetColor(solid_color_id_);
    if (ResolvePopupGlassGradient(view->GetWidget(), owner_.get())
            .is_active()) {
      const SkColor paper = colors->GetColor(ui::kColorBubbleBackground);
      const bool dark = color_utils::IsDark(SkColorSetA(paper, SK_AlphaOPAQUE));
      fill = dark ? SkColorSetARGB(0x20, 0x00, 0x00, 0x00)
                  : SkColorSetARGB(0x0C, 0x00, 0x00, 0x00);
    }
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);
    flags.setColor(fill);
    canvas->sk_canvas()->drawRRect(
        SkRRect(gfx::RRectF(gfx::RectF(view->GetLocalBounds()), corners_)),
        flags);
  }

 private:
  const base::WeakPtr<views::Widget> owner_;
  const ui::ColorId solid_color_id_;
  const gfx::RoundedCornersF corners_;
};

inline std::unique_ptr<views::Background> CreateSatinFooterBackground(
    views::Widget* owner,
    gfx::RoundedCornersF corners,
    ui::ColorId solid_color_id = ui::kColorBubbleFooterBackground) {
  return std::make_unique<SatinFooterBackground>(owner, solid_color_id,
                                                 corners);
}

// Soft-filled rounded tonal chip background with whisper-soft hairline edge.
// Passing a negative radius automatically uses full-pill (`height / 2`).
class TonalChipBackground : public views::Background {
 public:
  TonalChipBackground(views::Widget* owner, float radius, uint8_t border_alpha)
      : owner_(owner ? owner->GetWeakPtr() : nullptr),
        radius_(radius),
        border_alpha_(border_alpha) {}

  void Paint(gfx::Canvas* canvas, views::View* view) const override {
    const ui::ColorProvider* colors = view->GetColorProvider();
    if (!colors) {
      return;
    }
    const gfx::RectF bounds(view->GetLocalBounds());
    const float radius = radius_ < 0.0f ? bounds.height() / 2.0f : radius_;
    const views::Button* button = views::Button::AsButton(view);
    const bool hot = button &&
                     (button->GetState() == views::Button::STATE_HOVERED ||
                      button->GetState() == views::Button::STATE_PRESSED);

    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);
    flags.setColor(TonalChipFillColor(colors, view->GetWidget(), owner_.get(),
                                      /*hot=*/false));
    canvas->DrawRoundRect(bounds, radius, flags);
    if (hot) {
      flags.setColor(colors->GetColor(ui::kColorAppMenuRowBackgroundHovered));
      canvas->DrawRoundRect(bounds, radius, flags);
    }

    gfx::RectF edge = bounds;
    edge.Inset(0.5f);
    flags.setStyle(cc::PaintFlags::kStroke_Style);
    flags.setStrokeWidth(1.0f);
    flags.setColor(WhisperBorderColor(colors, border_alpha_));
    canvas->DrawRoundRect(edge, std::max(0.0f, radius - 0.5f), flags);
  }

 private:
  const base::WeakPtr<views::Widget> owner_;
  const float radius_;
  const uint8_t border_alpha_;
};

inline std::unique_ptr<views::Background> CreateTonalChipBackground(
    views::Widget* owner = nullptr,
    float radius = -1.0f,
    uint8_t border_alpha = 0x18) {
  return std::make_unique<TonalChipBackground>(owner, radius, border_alpha);
}

// True when our popups may move. Windows "Animation effects" off turns
// rich animation off, and Chromium reads the same setting for reduced
// motion, so either one leaves a plain fade.
inline bool UseRichMotion() {
  return gfx::Animation::ShouldRenderRichAnimation() &&
         !gfx::Animation::PrefersReducedMotion();
}

// Plays a popup widget in and out. The widget's root layer is animated,
// so nothing inside the popup has to know.
class PopupMotion : public gfx::AnimationDelegate {
 public:
  enum class Style {
    // Grows downward from its top edge, like paper unrolling.
    kUnroll,
    // Fades in while settling a few DIP downward.
    kDrop,
  };

  // Called on every frame with how far open the popup is, 0 to 1, and
  // whether it is the rich motion or the plain fade.
  using ProgressCallback =
      base::RepeatingCallback<void(double progress, bool rich)>;

  explicit PopupMotion(Style style) : style_(style) {
    animation_.SetTweenType(gfx::Tween::EASE_OUT);
  }

  PopupMotion(const PopupMotion&) = delete;
  PopupMotion& operator=(const PopupMotion&) = delete;

  ~PopupMotion() override = default;

  void set_progress_callback(ProgressCallback callback) {
    progress_ = std::move(callback);
  }

  // Where an unroll starts, in DIP from the widget's top: the top of the
  // card rather than the top of its shadow.
  void set_unroll_from(int top) { unroll_from_ = top; }

  bool rich() const { return rich_; }
  bool closing() const { return closing_; }
  double progress() const { return animation_.GetCurrentValue(); }

  // Call before the widget is shown, so its first frame is the closed one.
  void Open(views::Widget* widget) {
    widget_ = widget;
    rich_ = UseRichMotion();
    closing_ = false;
    // Only ours: Windows' own popup fade would play on top of it.
    widget_->SetVisibilityChangedAnimationsEnabled(false);
    animation_.Reset(0);
    Apply(0);
    animation_.SetSlideDuration(OpenDuration());
    animation_.Show();
  }

  // Plays the popup out, then posts `done`. Posted rather than run, so
  // the owner may delete this object from it.
  void Close(base::OnceClosure done) {
    if (closing_) {
      return;
    }
    closing_ = true;
    done_ = std::move(done);
    if (!widget_ || animation_.GetCurrentValue() == 0) {
      Finish();
      return;
    }
    animation_.SetSlideDuration(CloseDuration());
    animation_.Hide();
  }

  // The widget is going away on its own; stop touching it.
  void Detach() {
    widget_ = nullptr;
    animation_.Stop();
  }

 private:
  // 150 to 250 ms, calm. The fade is the shortest.
  base::TimeDelta OpenDuration() const {
    if (!rich_) {
      return base::Milliseconds(150);
    }
    return style_ == Style::kUnroll ? base::Milliseconds(200)
                                    : base::Milliseconds(180);
  }
  base::TimeDelta CloseDuration() const {
    if (!rich_) {
      return base::Milliseconds(120);
    }
    return style_ == Style::kUnroll ? base::Milliseconds(170)
                                    : base::Milliseconds(150);
  }

  void Apply(double t) {
    ui::Layer* layer = widget_ ? widget_->GetLayer() : nullptr;
    if (!layer) {
      return;
    }
    if (!rich_) {
      layer->SetOpacity(static_cast<float>(t));
    } else if (style_ == Style::kUnroll) {
      const gfx::Size size = layer->bounds().size();
      const int top = std::clamp(unroll_from_, 0, size.height());
      const int height = gfx::Tween::IntValueBetween(t, top, size.height());
      // An empty clip rect means no clip at all, so the fully closed
      // frame is hidden with opacity instead.
      layer->SetOpacity(t > 0 ? 1.0f : 0.0f);
      layer->SetClipRect(
          t >= 1.0 ? gfx::Rect()
                   : gfx::Rect(0, 0, size.width(), std::max(1, height)));
    } else {
      layer->SetOpacity(static_cast<float>(t));
      gfx::Transform transform;
      transform.Translate(0, static_cast<float>((1.0 - t) * -kDropDistance));
      layer->SetTransform(transform);
    }
    if (progress_) {
      progress_.Run(t, rich_);
    }
  }

  void Finish() {
    if (done_) {
      base::SequencedTaskRunner::GetCurrentDefault()->PostTask(
          FROM_HERE, std::move(done_));
    }
  }

  // gfx::AnimationDelegate:
  void AnimationProgressed(const gfx::Animation* animation) override {
    Apply(animation_.GetCurrentValue());
  }
  void AnimationEnded(const gfx::Animation* animation) override {
    Apply(animation_.GetCurrentValue());
    if (closing_) {
      Finish();
    }
  }
  void AnimationCanceled(const gfx::Animation* animation) override {
    if (closing_) {
      Finish();
    }
  }

  static constexpr double kDropDistance = 6;

  const Style style_;
  raw_ptr<views::Widget> widget_ = nullptr;
  bool rich_ = true;
  bool closing_ = false;
  int unroll_from_ = 0;
  ProgressCallback progress_;
  base::OnceClosure done_;
  gfx::SlideAnimation animation_{this};
};

}  // namespace boring_ui

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_POPUP_H_
