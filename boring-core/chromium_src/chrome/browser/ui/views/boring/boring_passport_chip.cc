// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_passport_chip.h"

#include "base/i18n/rtl.h"
#include "cc/paint/paint_flags.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/layout_constants.h"
#include "chrome/browser/ui/views/boring/boring_passport_bubble.h"
#include "chrome/browser/ui/views/boring/boring_passport_tab_helper.h"
#include "chrome/browser/ui/views/chrome_typography.h"
#include "chrome/browser/ui/views/location_bar/location_bar_view.h"
#include "chrome/browser/ui/views/location_bar/location_icon_state_helper.h"
#include "chrome/browser/ui/views/location_bar/location_icon_view.h"
#include "components/omnibox/browser/location_bar_model.h"
#include "components/security_state/core/security_state.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/models/image_model.h"
#include "ui/color/color_id.h"
#include "ui/color/color_provider.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/geometry/rounded_corners_f.h"
#include "ui/gfx/image/canvas_image_source.h"
#include "ui/gfx/text_utils.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/painter.h"
#include "ui/views/style/typography.h"
#include "ui/views/style/typography_provider.h"
#include "ui/views/view_utils.h"

namespace {

using boring::passport::Chip;

constexpr int kDotSize = 7;
// The design: 28 high, padding 0 10, 7px between the dot and the word,
// 12.5px semibold (a whole 13 here: font sizes are whole pixels).
constexpr int kChipHeight = 28;
// Full capsule pill (half of kChipHeight) so the chip nests concentrically
// inside the full-pill address bar.
constexpr float kChipRadius = kChipHeight / 2.f;
constexpr int kChipPadding = 10;
constexpr int kChipGap = 7;
constexpr int kChipFontSize = 13;
// Chromium puts 4px between the icon and the label; the dot's image carries
// the rest, as clear space on its right.
constexpr int kDotGapShare = kChipGap - 4;
// The dot alone, 10 either side of it: 27 wide.
constexpr int kDotChipWidth = 2 * kChipPadding + kDotSize;
// The address beside the chip: the least the field is ever given, what it
// asks for, and what it must have left for the chip to keep its word (a
// short site's whole name).
constexpr int kLeastAddress = 48;
constexpr int kWantedAddress = 120;
constexpr int kAddressBesideWord = 100;

// The chip's dot: a 7px circle in the tone's colour, with clear space on the
// word's side so the gap to the word is the drawn 7px. The image is 8 high,
// so it starts 10 down the 28 high chip; the circle's middle is then 14 down,
// the chip's own, or 14.5 beside a word, where the word's capitals are.
class DotSource : public gfx::CanvasImageSource {
 public:
  DotSource(SkColor color, bool beside_word)
      : gfx::CanvasImageSource(
            gfx::Size(kDotSize + kDotGapShare, kDotSize + 1)),
        color_(color),
        beside_word_(beside_word) {}

  void Draw(gfx::Canvas* canvas) override {
    constexpr float kRadius = kDotSize / 2.f;
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setColor(color_);
    canvas->DrawCircle(
        gfx::PointF(base::i18n::IsRTL() ? size().width() - kRadius : kRadius,
                    beside_word_ ? 4.5f : 4.f),
        kRadius, flags);
  }

 private:
  const SkColor color_;
  const bool beside_word_;
};

// The word's type: 13px semibold.
gfx::FontList ChipFont() {
  const gfx::FontList& base = views::TypographyProvider::Get().GetFont(
      CONTEXT_OMNIBOX_PRIMARY, views::style::STYLE_PRIMARY);
  return base.DeriveWithSizeDelta(kChipFontSize - base.GetFontSize())
      .DeriveWithWeight(gfx::Font::Weight::SEMIBOLD);
}

// The whole chip, its word included.
int WordChipWidth(Chip chip) {
  return kDotChipWidth + kChipGap +
         gfx::GetStringWidth(boring::passport::ChipText(chip), ChipFont());
}

// Blocked and Scam list are warnings: a dot does not say them.
bool MayDropWord(Chip chip) {
  return chip == Chip::kKnown || chip == Chip::kNewToYou;
}

// What LocationBarView::Layout() leaves free: 5 ahead of the chip, 8 either
// side of the address and 10 after the last icon's button.
int FieldPaddings() {
  return GetLayoutConstant(
             LayoutConstant::kLocationBarLeadingDecorationEdgePadding) +
         GetLayoutConstant(
             LayoutConstant::kLocationBarLeadingDecorationInnerPadding) +
         GetLayoutConstant(
             LayoutConstant::kLocationBarTrailingDecorationInnerPadding) +
         GetLayoutConstant(
             LayoutConstant::kLocationBarTrailingDecorationEdgePadding);
}

struct Tone {
  ui::ColorId text;
  ui::ColorId dot;
  ui::ColorId fill;
  std::optional<ui::ColorId> outline;
};

// The TOKENS rows of Window.dc.html: Known on the surface with the edge,
// New to you in the warn tones, Blocked and the scam list in the bad ones.
Tone ToneFor(Chip chip) {
  switch (chip) {
    case Chip::kKnown:
      return {kColorOmniboxText, kColorBoringOk, kColorToolbar,
              kColorBoringEdge};
    case Chip::kNewToYou:
      return {kColorBoringPassportWarnText, kColorBoringPassportWarnDot,
              kColorBoringPassportWarnTint, kColorBoringPassportWarnLine};
    case Chip::kBlocked:
    case Chip::kScamList:
    case Chip::kNone:
      break;
  }
  return {kColorBoringPassportBad, kColorBoringPassportBad,
          kColorBoringPassportBadTint, std::nullopt};
}

boring::passport::ChipInputs InputsFor(const LocationIconView* icon) {
  LocationBarView* bar = PassportChip::BarFor(icon);
  content::WebContents* contents = bar ? bar->GetWebContents() : nullptr;
  BoringPassportTabHelper* helper =
      BoringPassportTabHelper::GetOrCreate(contents);
  if (!helper) {
    return {};
  }
  const bool editing = bar->IsEditingOrEmpty();
  // Chromium's own words in the field ("Not secure") stay where it has
  // them; the Passport still opens there. So does its icon in every state
  // that is not plainly SECURE, words or none: a mixed form, mixed or
  // bad-certificate content, a policy certificate, a danger status.
  const bool chromium_text =
      !location_bar::GetSecurityChipText(bar->GetLocationBarModel(), contents,
                                         editing)
           .empty() ||
      bar->GetLocationBarModel()->GetSecurityLevel() != security_state::SECURE;
  return helper->Inputs(editing, chromium_text);
}

}  // namespace

// static
LocationBarView* PassportChip::BarFor(const LocationIconView* icon) {
  return icon ? views::AsViewClass<LocationBarView>(
                    const_cast<views::View*>(icon->parent()))
              : nullptr;
}

// static
Chip PassportChip::ChipFor(const LocationIconView* icon) {
  return boring::passport::DecideChip(InputsFor(icon));
}

// static
Chip PassportChip::LayoutFor(const LocationIconView* icon) {
  return boring::passport::DecideLayout(InputsFor(icon));
}

// static
bool PassportChip::Applies(const LocationIconView* icon) {
  return ChipFor(icon) != Chip::kNone;
}

// static
bool PassportChip::ShowsWord(const LocationIconView* icon) {
  const Chip chip = ChipFor(icon);
  if (!MayDropWord(chip)) {
    return chip != Chip::kNone;
  }
  const LocationBarView* bar = BarFor(icon);
  return bar && bar->width() - FieldPaddings() -
                        bar->GetMinimumTrailingWidth() - WordChipWidth(chip) >=
                    kAddressBesideWord;
}

// static
int PassportChip::FieldWidth(const LocationBarView* bar, bool least) {
  // Worked out from the chip, not from whether its word shows now: the width
  // the field is given decides that, so it must not depend on it.
  const Chip chip = ChipFor(bar->location_icon_view_);
  int leading = 0;
  if (chip == Chip::kNone) {
    leading = bar->GetMinimumLeadingWidth();
  } else {
    leading = least && MayDropWord(chip) ? kDotChipWidth : WordChipWidth(chip);
  }
  return FieldPaddings() + leading + bar->GetMinimumTrailingWidth() +
         (least ? kLeastAddress : kWantedAddress);
}

// static
std::u16string PassportChip::Text(const LocationIconView* icon) {
  return boring::passport::ChipText(ChipFor(icon));
}

// static
std::optional<SkColor> PassportChip::Foreground(const LocationIconView* icon) {
  const Chip chip = ChipFor(icon);
  if (chip == Chip::kNone || !icon->GetColorProvider()) {
    return std::nullopt;
  }
  return icon->GetColorProvider()->GetColor(ToneFor(chip).text);
}

// static
void PassportChip::StyleBackground(LocationIconView* icon,
                                   const gfx::FontList& font) {
  const Chip chip = ChipFor(icon);
  // The word's weight and size: the chip's where one applies, the address
  // field's own text style otherwise. Set only on a change.
  const gfx::FontList want =
      chip == Chip::kNone
          ? views::TypographyProvider::Get().GetFont(
                CONTEXT_OMNIBOX_PRIMARY, views::style::STYLE_PRIMARY)
          : ChipFont();
  if (font.GetFontSize() != want.GetFontSize() ||
      font.GetFontWeight() != want.GetFontWeight()) {
    icon->SetFontList(want);
  }
  const ui::ColorProvider* colors = icon->GetColorProvider();
  if (chip == Chip::kNone || !colors) {
    return;
  }
  const Tone tone = ToneFor(chip);
  const SkColor fill = colors->GetColor(tone.fill);
  const float radius = icon->height() > 0 ? icon->height() / 2.f : kChipRadius;
  // SetCornerRadii calls UpdateBackground, which calls this again: set it
  // only on a change, or the two recurse until the stack runs out.
  const gfx::RoundedCornersF radii(radius);
  if (icon->GetCornerRadii() != radii) {
    icon->SetCornerRadii(radii);
  }
  // A 1px inset outline where the design draws one; the fill alone where
  // it does not (stroke the same as the fill).
  icon->SetBackground(views::CreateBackgroundFromPainter(
      views::Painter::CreateRoundRectWith1PxBorderPainter(
          fill, tone.outline ? colors->GetColor(*tone.outline) : fill,
          radius)));
}

// static
int PassportChip::HeightFor(const LocationIconView* icon, int height) {
  return height < kChipHeight && Applies(icon) ? kChipHeight : height;
}

// static
void PassportChip::AdjustInsets(const LocationIconView* icon,
                                gfx::Insets* insets) {
  // Before the icon has a parent there is no tab and so no chip.
  if (icon->parent() && Applies(icon)) {
    // The clear space in the dot's image is part of the 10 after a lone dot.
    *insets = gfx::Insets::TLBR(
        0, kChipPadding, 0,
        ShowsWord(icon) ? kChipPadding : kChipPadding - kDotGapShare);
  }
}

// static
std::optional<ui::ImageModel> PassportChip::Dot(const LocationIconView* icon) {
  const Chip chip = ChipFor(icon);
  const ui::ColorProvider* colors = icon->GetColorProvider();
  if (chip == Chip::kNone || !colors) {
    return std::nullopt;
  }
  return ui::ImageModel::FromImageSkia(
      gfx::CanvasImageSource::MakeImageSkia<DotSource>(
          colors->GetColor(ToneFor(chip).dot), ShowsWord(icon)));
}

// static
void PassportChip::UpdateAccessibility(LocationIconView* icon) {
  const Chip chip = ChipFor(icon);
  if (chip == Chip::kNone) {
    return;
  }
  views::ViewAccessibility& a11y = icon->GetViewAccessibility();
  a11y.SetRole(ax::mojom::Role::kButton);
  a11y.SetName(boring::passport::ChipText(chip));
  // Blocked opens Chromium's page info, the scam list and the rest the
  // Passport: both are dialogs.
  a11y.SetHasPopup(ax::mojom::HasPopup::kDialog);
  if (BoringPassportBubble::IsShowingFor(icon)) {
    a11y.SetIsExpanded();
  } else {
    a11y.SetIsCollapsed();
  }
}

// static
void PassportChip::UpdateTooltip(LocationIconView* icon) {
  if (Applies(icon) && !ShowsWord(icon)) {
    icon->SetTooltipText(Text(icon));
  }
}
