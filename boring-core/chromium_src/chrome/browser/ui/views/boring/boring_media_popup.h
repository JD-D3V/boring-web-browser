// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_MEDIA_POPUP_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_MEDIA_POPUP_H_

#include <memory>
#include <string>

#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "base/timer/timer.h"
#include "components/boring/media/media_diagnostics.h"
#include "components/boring/media/media_hub_controller.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/widget/widget.h"

class BrowserWindowInterface;

namespace views {
class View;
}  // namespace views

// Toolbar popup bubble for Boring Browser's Enhanced Media Hub.
//
// Renders a 16px rounded solid opaque satin surface (`boring_ui::kPopupCornerRadius`
// + `boring_ui::CreateSatinPopupBackground`) listing all active/playing media
// tabs with origin, title, play/mute badge, one-click Focus tab, Mute / Unmute,
// Mute all others, Restore mutes, and per-site autoplay toggle.
//
// Safe lifetime guarantees:
//   - `delegate_` is declared before `widget_` so the BubbleDialogDelegate
//     always outlives its Widget during teardown.
//   - MediaHubController observation uses `base::ScopedObservation` and is
//     cleared before widget teardown.
//   - All asynchronous rebuilds and close notifications guard `this` with
//     `base::WeakPtr`.
class BoringMediaPopup : public boring::media::MediaHubController::Observer {
 public:
  // Optional delegate overriding live browser tab focus/mute side effects.
  // When omitted, BoringMediaPopup drives the BrowserWindowInterface's
  // TabStripModel and WebContents directly.
  class ActionDelegate {
   public:
    virtual ~ActionDelegate() = default;
    virtual void OnFocusMediaTab(boring::media::TabId tab_id) = 0;
    virtual void OnApplyTabMuted(boring::media::TabId tab_id, bool muted) = 0;
  };

  // `closed` is posted asynchronously once the popup closes so the owner may
  // safely destroy this object from that callback.
  BoringMediaPopup(views::View* anchor,
                   BrowserWindowInterface* browser,
                   base::OnceClosure closed,
                   ActionDelegate* action_delegate = nullptr);
  BoringMediaPopup(const BoringMediaPopup&) = delete;
  BoringMediaPopup& operator=(const BoringMediaPopup&) = delete;
  ~BoringMediaPopup() override;

  void Show();
  void Close();
  bool IsShowing() const;

  // boring::media::MediaHubController::Observer:
  void OnMediaHubChanged() override;

 private:
  void ScheduleRebuild();
  void Rebuild();
  std::unique_ptr<views::View> BuildMediaTabCard(
      const boring::media::MediaTabRowSummary& row,
      size_t total_tabs);
  std::unique_ptr<views::View> BuildDiagnosticsSection(
      const boring::media::MediaDiagnosticsReport& report,
      views::View** toggle_button_out);

  void OnFocusTabPressed(boring::media::TabId tab_id);
  void OnToggleMutePressed(boring::media::TabId tab_id);
  void OnMuteAllOthersPressed(boring::media::TabId tab_id);
  void OnTogglePipPressed(boring::media::TabId tab_id);
  void OnMuteAllPressed();
  void OnRestoreMutesPressed();
  void OnCycleAutoplayPressed(const std::string& host);
  void OnToggleDiagnosticsPressed();
  void OnUseRecommendedWebRtcPressed();
  void OnRestartGpuProcessPressed();
  void ScheduleCooldownRefresh(int64_t cooldown_remaining_ms);

  void SyncTabMuteToStrip(boring::media::TabId tab_id, bool muted);
  void SyncAllTabsMuteStateToStrip();
  void OnCloseRequested(views::Widget::ClosedReason reason);

  const raw_ptr<BrowserWindowInterface> browser_;
  const raw_ptr<ActionDelegate> action_delegate_;
  raw_ptr<boring::media::MediaHubController> controller_ = nullptr;
  base::WeakPtr<views::Widget> owner_widget_;
  base::OnceClosure closed_;
  bool rebuild_pending_ = false;
  bool diagnostics_expanded_ = false;
  bool diagnostics_user_toggled_ = false;
  bool restore_diagnostics_toggle_focus_ = false;
  std::u16string gpu_restart_feedback_;
  base::OneShotTimer cooldown_refresh_timer_;

  base::ScopedObservation<boring::media::MediaHubController,
                          boring::media::MediaHubController::Observer>
      controller_observation_{this};

  // The delegate must outlive the widget, so it is declared first and
  // destroyed last (matching BoringEarlierPopup and BoringWorkspaceNamePopup).
  std::unique_ptr<views::BubbleDialogDelegate> delegate_;
  std::unique_ptr<views::Widget> widget_;
  raw_ptr<views::View> contents_ = nullptr;
  base::WeakPtrFactory<BoringMediaPopup> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_MEDIA_POPUP_H_
