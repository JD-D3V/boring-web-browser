// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_MEDIA_BUTTON_H_
#define CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_MEDIA_BUTTON_H_

#include <map>
#include <memory>

#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "chrome/browser/ui/tabs/tab_strip_model_observer.h"
#include "components/boring/media/media_hub_controller.h"
#include "ui/base/interaction/element_identifier.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "chrome/browser/ui/views/toolbar/toolbar_button.h"

class BoringMediaPopup;
class BrowserWindowInterface;
class TabStripModel;

namespace content {
class WebContents;
}  // namespace content

namespace ui {
class Event;
}  // namespace ui

// Compact toolbar button for Boring Browser's Enhanced Media Hub.
//
// Bridges live TabStripModel and per-tab WebContents audio/Picture-in-Picture
// state into MediaHubController (`UpsertMediaTab` / `RemoveMediaTab`), hides
// itself when zero tabs are playing or holding media, and toggles
// BoringMediaPopup on click (or via App Menu / Command Palette).
//
// Safe lifetime guarantees:
//   - All per-tab WebContentsObservers are cleared before TabStripModel
//     teardown (in `OnTabStripModelDestroyed` and `~BoringMediaButton`).
//   - MediaHubController observation uses `base::ScopedObservation`.
//   - OTR and Guest profiles (where MediaHubController::GetForProfile() is
//     nullptr) keep the button safely hidden without crashing.
class BoringMediaButton
    : public ToolbarButton,
      public TabStripModelObserver,
      public boring::media::MediaHubController::Observer {
  METADATA_HEADER(BoringMediaButton, ToolbarButton)

 public:
  DECLARE_CLASS_ELEMENT_IDENTIFIER_VALUE(kElementId);

  explicit BoringMediaButton(BrowserWindowInterface* browser);
  BoringMediaButton(const BoringMediaButton&) = delete;
  BoringMediaButton& operator=(const BoringMediaButton&) = delete;
  ~BoringMediaButton() override;

  // Opens or closes BoringMediaPopup for `browser`, anchored to this toolbar
  // button when visible (or to the toolbar overflow/app menu button fallback).
  static bool TogglePopupFor(BrowserWindowInterface* browser);

  void TogglePopup();
  void ShowPopup();
  void ClosePopup();
  bool IsPopupShowing() const;

  // ToolbarButton:
  void OnThemeChanged() override;

  // TabStripModelObserver:
  void OnTabStripModelChanged(
      TabStripModel* tab_strip_model,
      const TabStripModelChange& change,
      const TabStripSelectionChange& selection) override;
  void OnTabStripModelDestroyed(TabStripModel* tab_strip_model) override;

  // boring::media::MediaHubController::Observer:
  void OnMediaHubChanged() override;

 private:
  class TabMediaWatcher;

  void AttachWatcherForContents(content::WebContents* contents);
  void DetachWatcherForContents(content::WebContents* contents,
                                bool remove_from_controller);
  void SyncTabContents(content::WebContents* contents, bool force_track);
  void RefreshActiveTabFlags();
  void UpdateButtonState();
  void OnPressed(const ui::Event& event);
  void OnPopupClosed();
  views::View* ResolvePopupAnchor();

  const raw_ptr<BrowserWindowInterface> browser_;
  raw_ptr<TabStripModel> tab_strip_model_ = nullptr;
  raw_ptr<boring::media::MediaHubController> controller_ = nullptr;

  base::ScopedObservation<boring::media::MediaHubController,
                          boring::media::MediaHubController::Observer>
      controller_observation_{this};

  std::map<content::WebContents*, std::unique_ptr<TabMediaWatcher>> watchers_;
  std::unique_ptr<BoringMediaPopup> popup_;

  base::WeakPtrFactory<BoringMediaButton> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_MEDIA_BUTTON_H_
