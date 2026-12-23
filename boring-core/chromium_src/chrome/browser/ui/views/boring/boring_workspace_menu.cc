// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_workspace_menu.h"

#include <algorithm>
#include <utility>

#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "cc/paint/paint_flags.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "components/boring/i18n/i18n.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/models/menu_separator_types.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/mojom/menu_source_type.mojom.h"
#include "ui/base/ui_base_types.h"
#include "ui/color/color_provider.h"
#include "ui/events/event.h"
#include "ui/events/keycodes/keyboard_codes.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/point.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rect_f.h"
#include "ui/gfx/geometry/rounded_corners_f.h"
#include "ui/gfx/geometry/size.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/controls/button/button.h"
#include "ui/views/controls/button/label_button.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/highlight_path_generator.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/menu/menu_runner.h"
#include "ui/views/controls/menu/menu_types.h"
#include "ui/views/controls/separator.h"
#include "ui/views/controls/textfield/textfield.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view.h"

namespace {

constexpr int kAccentRadioGroupId = 1;
constexpr int kNamePopupWidth = 280;
constexpr int kNamePopupPadding = 12;
constexpr int kSwatchSize = 22;

void SetLabelFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

SkColor ResolveAccentColor(std::string_view hex) {
  SkColor parsed = SkColorSetRGB(0x4f, 0x46, 0xe5);
  if (boring_ui::ParseGlassHexRgb(hex, &parsed)) {
    return parsed;
  }
  return parsed;
}

std::u16string LocalizedWorkspaceLabel(boring::i18n::StringId id,
                                       std::u16string_view en_fallback) {
  const boring::i18n::Locale locale = boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
  if (locale == boring::i18n::Locale::kEn) {
    return std::u16string(en_fallback);
  }
  return boring::i18n::GetString16(id, locale);
}

class WorkspaceAccentSwatchButton : public views::Button {
  METADATA_HEADER(WorkspaceAccentSwatchButton, views::Button)

 public:
  WorkspaceAccentSwatchButton(PressedCallback callback,
                              SkColor accent_color,
                              const std::u16string& label,
                              bool selected)
      : views::Button(std::move(callback)),
        accent_color_(accent_color),
        selected_(selected) {
    SetFocusBehavior(FocusBehavior::ALWAYS);
    SetPreferredSize(gfx::Size(kSwatchSize, kSwatchSize));
    views::InstallCircleHighlightPathGenerator(this);
    GetViewAccessibility().SetRole(ax::mojom::Role::kRadioButton);
    GetViewAccessibility().SetName(label);
    GetViewAccessibility().SetCheckedState(
        selected_ ? ax::mojom::CheckedState::kTrue
                  : ax::mojom::CheckedState::kFalse);
    SetTooltipText(label);
  }

  WorkspaceAccentSwatchButton(const WorkspaceAccentSwatchButton&) = delete;
  WorkspaceAccentSwatchButton& operator=(const WorkspaceAccentSwatchButton&) =
      delete;
  ~WorkspaceAccentSwatchButton() override = default;

  void SetSelected(bool selected) {
    if (selected_ == selected) {
      return;
    }
    selected_ = selected;
    GetViewAccessibility().SetCheckedState(
        selected_ ? ax::mojom::CheckedState::kTrue
                  : ax::mojom::CheckedState::kFalse);
    SchedulePaint();
  }

  void PaintButtonContents(gfx::Canvas* canvas) override {
    const gfx::RectF bounds(GetLocalBounds());
    const gfx::PointF center = bounds.CenterPoint();

    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);
    flags.setColor(accent_color_);
    canvas->DrawCircle(center, selected_ ? 6.5f : 6.0f, flags);

    if (selected_) {
      const ui::ColorProvider* colors = GetColorProvider();
      const SkColor ring = colors ? colors->GetColor(kColorBoringShelfText)
                                  : SkColorSetRGB(0x1f, 0x1e, 0x1c);
      flags.setStyle(cc::PaintFlags::kStroke_Style);
      flags.setStrokeWidth(1.5f);
      flags.setColor(ring);
      canvas->DrawCircle(center, 9.5f, flags);
    }
  }

 private:
  const SkColor accent_color_;
  bool selected_ = false;
};

BEGIN_METADATA(WorkspaceAccentSwatchButton)
END_METADATA

}  // namespace

BoringWorkspaceMenu::BoringWorkspaceMenu(Delegate* delegate)
    : delegate_(delegate) {}

BoringWorkspaceMenu::~BoringWorkspaceMenu() {
  Cancel();
}

void BoringWorkspaceMenu::Show(
    views::View* source,
    const gfx::Point& screen_point,
    ui::mojom::MenuSourceType source_type,
    const boring::workspaces::WorkspacePillSummary& workspace,
    size_t total_workspace_count) {
  Cancel();
  if (!source || !source->GetWidget()) {
    return;
  }

  target_workspace_ = workspace;
  total_workspace_count_ = total_workspace_count;
  BuildModels();

  runner_ = std::make_unique<views::MenuRunner>(
      menu_model_.get(),
      views::MenuRunner::HAS_MNEMONICS | views::MenuRunner::CONTEXT_MENU,
      base::BindRepeating(&BoringWorkspaceMenu::OnMenuClosed,
                          weak_factory_.GetWeakPtr()));
  runner_->RunMenuAt(
      source->GetWidget(), nullptr, gfx::Rect(screen_point, gfx::Size()),
      views::MenuAnchorPosition::kTopLeft, source_type, gfx::NativeView(),
      gfx::RoundedCornersF(boring_ui::kPopupCornerRadius));
}

bool BoringWorkspaceMenu::IsRunning() const {
  return runner_ && runner_->IsRunning();
}

void BoringWorkspaceMenu::Cancel() {
  if (runner_) {
    runner_->Cancel();
    runner_.reset();
  }
  menu_model_.reset();
  color_submenu_model_.reset();
}

bool BoringWorkspaceMenu::IsCommandIdChecked(int command_id) const {
  const auto accents = boring::workspaces::KnownAccents();
  if (command_id >= kAccentCommandBase &&
      static_cast<size_t>(command_id - kAccentCommandBase) < accents.size()) {
    const size_t idx = static_cast<size_t>(command_id - kAccentCommandBase);
    return target_workspace_.accent_id == accents[idx].id;
  }
  return false;
}

bool BoringWorkspaceMenu::IsCommandIdEnabled(int command_id) const {
  switch (command_id) {
    case kRenameWorkspace:
    case kChangeColorSubmenu:
      return !target_workspace_.id.empty();
    case kMoveCurrentTabHere:
      return delegate_ && !target_workspace_.id.empty() &&
             delegate_->CanMoveCurrentTabToWorkspace(target_workspace_.id);
    case kArchiveTabs:
      return target_workspace_.unpinned_tab_count > 0;
    case kDeleteWorkspace:
      // The default workspace can never be deleted.
      return !target_workspace_.is_default && total_workspace_count_ > 1;
    default: {
      const auto accents = boring::workspaces::KnownAccents();
      if (command_id >= kAccentCommandBase &&
          static_cast<size_t>(command_id - kAccentCommandBase) <
              accents.size()) {
        return !target_workspace_.id.empty();
      }
      return false;
    }
  }
}

void BoringWorkspaceMenu::ExecuteCommand(int command_id, int /*event_flags*/) {
  if (!delegate_ || target_workspace_.id.empty()) {
    return;
  }
  const std::string workspace_id = target_workspace_.id;
  switch (command_id) {
    case kRenameWorkspace:
      delegate_->OnRequestRenameWorkspace(workspace_id);
      return;
    case kMoveCurrentTabHere:
      delegate_->OnRequestMoveCurrentTabToWorkspace(workspace_id);
      return;
    case kArchiveTabs:
      delegate_->OnRequestArchiveWorkspaceTabs(workspace_id);
      return;
    case kDeleteWorkspace:
      if (!target_workspace_.is_default) {
        delegate_->OnRequestDeleteWorkspace(workspace_id);
      }
      return;
    default: {
      const auto accents = boring::workspaces::KnownAccents();
      if (command_id >= kAccentCommandBase &&
          static_cast<size_t>(command_id - kAccentCommandBase) <
              accents.size()) {
        const size_t idx = static_cast<size_t>(command_id - kAccentCommandBase);
        delegate_->OnRequestChangeWorkspaceAccent(workspace_id,
                                                  accents[idx].id);
      }
      return;
    }
  }
}

void BoringWorkspaceMenu::BuildModels() {
  color_submenu_model_ = std::make_unique<ui::SimpleMenuModel>(this);
  const auto accents = boring::workspaces::KnownAccents();
  for (size_t i = 0; i < accents.size(); ++i) {
    color_submenu_model_->AddRadioItem(
        kAccentCommandBase + static_cast<int>(i),
        base::UTF8ToUTF16(accents[i].label), kAccentRadioGroupId);
  }

  menu_model_ = std::make_unique<ui::SimpleMenuModel>(this);
  menu_model_->AddItem(
      kRenameWorkspace,
      LocalizedWorkspaceLabel(boring::i18n::StringId::kWorkspacesMenuRename,
                              u"Rename"));
  menu_model_->AddSubMenu(
      kChangeColorSubmenu,
      LocalizedWorkspaceLabel(
          boring::i18n::StringId::kWorkspacesMenuChangeColor, u"Change color"),
      color_submenu_model_.get());
  menu_model_->AddSeparator(ui::NORMAL_SEPARATOR);
  menu_model_->AddItem(
      kMoveCurrentTabHere,
      LocalizedWorkspaceLabel(
          boring::i18n::StringId::kWorkspacesMenuMoveTabHere,
          u"Move current tab here"));
  menu_model_->AddItem(
      kArchiveTabs,
      LocalizedWorkspaceLabel(
          boring::i18n::StringId::kWorkspacesMenuArchiveTabs, u"Archive tabs"));
  menu_model_->AddSeparator(ui::NORMAL_SEPARATOR);
  menu_model_->AddItem(
      kDeleteWorkspace,
      LocalizedWorkspaceLabel(boring::i18n::StringId::kWorkspacesMenuDelete,
                              u"Delete workspace"));
}

void BoringWorkspaceMenu::OnMenuClosed() {
  // Defer runner reset so we do not destroy MenuRunner inside its own close
  // notification callback.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
                     [](base::WeakPtr<BoringWorkspaceMenu> self) {
                       if (self && !self->IsRunning()) {
                         self->runner_.reset();
                       }
                     },
                     weak_factory_.GetWeakPtr()));
}

BoringWorkspaceNamePopup::BoringWorkspaceNamePopup(
    views::View* anchor,
    Mode mode,
    const std::string& initial_name,
    const std::string& initial_accent_id,
    SubmitCallback on_submit,
    base::OnceClosure on_closed)
    : mode_(mode),
      selected_accent_id_(
          boring::workspaces::SanitizeAccentId(initial_accent_id)),
      on_submit_(std::move(on_submit)),
      on_closed_(std::move(on_closed)) {
  delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      anchor, views::BubbleBorder::LEFT_TOP);
  const std::u16string title =
      mode_ == Mode::kCreate
          ? LocalizedWorkspaceLabel(
                boring::i18n::StringId::kWorkspacesNewWorkspace,
                u"New workspace")
          : LocalizedWorkspaceLabel(
                boring::i18n::StringId::kWorkspacesRenameWorkspace,
                u"Rename workspace");
  delegate_->SetAccessibleTitle(title);
  delegate_->SetShowTitle(false);
  delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  delegate_->SetEnableArrowKeyTraversal(true);
  delegate_->set_margins(gfx::Insets());
  delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);
  delegate_->set_fixed_width(kNamePopupWidth);

  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      anchor ? anchor->GetWidget() : nullptr, ui::kColorBubbleBackground));
  auto* layout = contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets(kNamePopupPadding),
      8));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);

  auto* heading = contents->AddChildView(std::make_unique<views::Label>(title));
  heading->SetEnabledColor(kColorBoringShelfText);
  heading->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  SetLabelFont(heading, 14, gfx::Font::Weight::SEMIBOLD);

  const std::u16string name_placeholder = LocalizedWorkspaceLabel(
      boring::i18n::StringId::kWorkspacesNamePlaceholder, u"Workspace name");
  name_field_ = contents->AddChildView(std::make_unique<views::Textfield>());
  name_field_->SetPlaceholderText(name_placeholder);
  name_field_->SetText(base::UTF8ToUTF16(initial_name));
  name_field_->SelectAll(false);
  name_field_->SetController(this);
  name_field_->GetViewAccessibility().SetName(name_placeholder);

  if (mode_ == Mode::kCreate) {
    const std::u16string accent_label = LocalizedWorkspaceLabel(
        boring::i18n::StringId::kWorkspacesAccentColor, u"Accent color");
    auto* color_label =
        contents->AddChildView(std::make_unique<views::Label>(accent_label));
    color_label->SetEnabledColor(kColorBoringShelfHeading);
    color_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    SetLabelFont(color_label, 12, gfx::Font::Weight::MEDIUM);

    auto* swatch_row =
        contents->AddChildView(std::make_unique<views::BoxLayoutView>());
    swatch_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
    swatch_row->SetBetweenChildSpacing(4);
    swatch_row->GetViewAccessibility().SetRole(ax::mojom::Role::kRadioGroup);
    swatch_row->GetViewAccessibility().SetName(accent_label);

    for (const boring::workspaces::AccentSpec& spec :
         boring::workspaces::KnownAccents()) {
      const std::string accent_id(spec.id);
      auto* swatch = swatch_row->AddChildView(
          std::make_unique<WorkspaceAccentSwatchButton>(
              base::BindRepeating(&BoringWorkspaceNamePopup::SelectAccent,
                                  base::Unretained(this), accent_id),
              ResolveAccentColor(spec.hex), base::UTF8ToUTF16(spec.label),
              accent_id == selected_accent_id_));
      swatch_buttons_.emplace_back(accent_id, swatch);
    }
  }

  auto* sep = contents->AddChildView(std::make_unique<views::Separator>());
  sep->SetColorId(kColorBoringShelfEdge);

  auto* actions =
      contents->AddChildView(std::make_unique<views::BoxLayoutView>());
  actions->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  actions->SetMainAxisAlignment(views::BoxLayout::MainAxisAlignment::kEnd);
  actions->SetBetweenChildSpacing(8);

  auto* cancel_btn = actions->AddChildView(std::make_unique<views::MdTextButton>(
      base::BindRepeating(&BoringWorkspaceNamePopup::OnCancel,
                          base::Unretained(this)),
      LocalizedWorkspaceLabel(boring::i18n::StringId::kWorkspacesBtnCancel,
                              u"Cancel")));
  cancel_btn->SetCornerRadius(boring_ui::kPopupRowRadius);

  auto* submit_btn = actions->AddChildView(std::make_unique<views::MdTextButton>(
      base::BindRepeating(&BoringWorkspaceNamePopup::OnSubmit,
                          base::Unretained(this)),
      mode_ == Mode::kCreate
          ? LocalizedWorkspaceLabel(
                boring::i18n::StringId::kWorkspacesBtnCreate, u"Create")
          : LocalizedWorkspaceLabel(boring::i18n::StringId::kWorkspacesBtnSave,
                                    u"Save")));
  submit_btn->SetStyle(ui::ButtonStyle::kProminent);
  submit_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
  submit_button_ = submit_btn;

  delegate_->SetInitiallyFocusedView(name_field_);
  delegate_->SetContentsView(std::move(contents));
  UpdateSubmitEnabled();
}

BoringWorkspaceNamePopup::~BoringWorkspaceNamePopup() {
  if (name_field_) {
    name_field_->SetController(nullptr);
    name_field_ = nullptr;
  }
  submit_button_ = nullptr;
  swatch_buttons_.clear();
  widget_.reset();
}

void BoringWorkspaceNamePopup::Show() {
  widget_ = views::BubbleDialogDelegate::CreateBubble(
      delegate_.get(),
      base::BindOnce(&BoringWorkspaceNamePopup::OnCloseRequested,
                     weak_factory_.GetWeakPtr()));
  widget_->Show();
}

void BoringWorkspaceNamePopup::Close() {
  if (widget_) {
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

void BoringWorkspaceNamePopup::ContentsChanged(
    views::Textfield* /*sender*/,
    const std::u16string& /*new_contents*/) {
  UpdateSubmitEnabled();
}

bool BoringWorkspaceNamePopup::HandleKeyEvent(views::Textfield* /*sender*/,
                                              const ui::KeyEvent& key_event) {
  if (key_event.type() != ui::EventType::kKeyPressed) {
    return false;
  }
  if (key_event.key_code() == ui::VKEY_RETURN) {
    OnSubmit();
    return true;
  }
  if (key_event.key_code() == ui::VKEY_ESCAPE) {
    OnCancel();
    return true;
  }
  return false;
}

void BoringWorkspaceNamePopup::SelectAccent(const std::string& accent_id) {
  selected_accent_id_ = boring::workspaces::SanitizeAccentId(accent_id);
  for (auto& [id, button] : swatch_buttons_) {
    if (!button) {
      continue;
    }
    static_cast<WorkspaceAccentSwatchButton*>(button.get())
        ->SetSelected(id == selected_accent_id_);
  }
}

void BoringWorkspaceNamePopup::UpdateSubmitEnabled() {
  if (!name_field_ || !submit_button_) {
    return;
  }
  const std::string clean = boring::workspaces::CleanWorkspaceLabel(
      base::UTF16ToUTF8(name_field_->GetText()),
      boring::workspaces::kMaxNameLength);
  submit_button_->SetEnabled(!clean.empty());
}

void BoringWorkspaceNamePopup::OnSubmit() {
  if (!name_field_) {
    return;
  }
  const std::string clean = boring::workspaces::CleanWorkspaceLabel(
      base::UTF16ToUTF8(name_field_->GetText()),
      boring::workspaces::kMaxNameLength);
  if (clean.empty()) {
    return;
  }
  base::WeakPtr<BoringWorkspaceNamePopup> self = weak_factory_.GetWeakPtr();
  if (on_submit_) {
    std::move(on_submit_).Run(clean, selected_accent_id_);
  }
  if (self) {
    Close();
  }
}

void BoringWorkspaceNamePopup::OnCancel() {
  Close();
}

void BoringWorkspaceNamePopup::OnCloseRequested(
    views::Widget::ClosedReason /*reason*/) {
  if (on_closed_) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, std::move(on_closed_));
  }
}
