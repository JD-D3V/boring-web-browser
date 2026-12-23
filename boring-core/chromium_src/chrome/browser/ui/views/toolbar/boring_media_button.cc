// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/toolbar/boring_media_button.h"

#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/no_destructor.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/tab_list/tab_removed_reason.h"
#include "chrome/browser/ui/browser_element_identifiers.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/views/boring/boring_media_popup.h"
#include "components/tabs/public/tab_interface.h"
#include "components/vector_icons/vector_icons.h"
#include "content/public/browser/navigation_entry.h"
#include "content/public/browser/page.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/models/image_model.h"
#include "ui/events/event.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/interaction/element_tracker_views.h"
#include "ui/views/view_class_properties.h"
#include "url/gurl.h"
#include "url/origin.h"

namespace {

std::map<BrowserWindowInterface*, BoringMediaButton*>& LiveMediaButtons() {
  static base::NoDestructor<
      std::map<BrowserWindowInterface*, BoringMediaButton*>>
      buttons;
  return *buttons;
}

boring::media::TabId TabIdForContents(TabStripModel* model,
                                      content::WebContents* contents) {
  if (!model || !contents) {
    return boring::media::kInvalidTabId;
  }
  const int index = model->GetIndexOfWebContents(contents);
  if (index < 0 || index >= model->count()) {
    return boring::media::kInvalidTabId;
  }
  const tabs::TabInterface* tab = model->GetTabAtIndex(index);
  if (!tab) {
    return boring::media::kInvalidTabId;
  }
  const int32_t raw = tab->GetHandle().raw_value();
  return raw > 0 ? static_cast<boring::media::TabId>(raw)
                 : boring::media::kInvalidTabId;
}

}  // namespace

// Observes a single tab's WebContents for live audio, PiP, title, and
// navigation transitions and forwards updates to BoringMediaButton.
class BoringMediaButton::TabMediaWatcher : public content::WebContentsObserver {
 public:
  TabMediaWatcher(BoringMediaButton* owner,
                  content::WebContents* web_contents,
                  boring::media::TabId tab_id)
      : content::WebContentsObserver(web_contents),
        owner_(owner),
        tab_id_(tab_id) {
    if (web_contents) {
      const GURL& url = web_contents->GetLastCommittedURL();
      if (url.is_valid()) {
        tracked_origin_ = url::Origin::Create(url).Serialize();
      }
      was_media_active_ = web_contents->IsCurrentlyAudible() ||
                          web_contents->HasPictureInPictureVideo() ||
                          web_contents->HasPictureInPictureDocument();
    }
  }

  TabMediaWatcher(const TabMediaWatcher&) = delete;
  TabMediaWatcher& operator=(const TabMediaWatcher&) = delete;
  ~TabMediaWatcher() override = default;

  boring::media::TabId tab_id() const { return tab_id_; }
  void set_tab_id(boring::media::TabId tab_id) { tab_id_ = tab_id; }
  bool was_media_active() const { return was_media_active_; }
  bool saw_video() const { return saw_video_; }

  void MarkMediaActive(bool has_video) {
    was_media_active_ = true;
    if (has_video) {
      saw_video_ = true;
    }
  }

  // content::WebContentsObserver:
  void OnAudioStateChanged(bool audible) override {
    if (audible) {
      was_media_active_ = true;
    }
    if (owner_ && web_contents()) {
      owner_->SyncTabContents(web_contents(), /*force_track=*/audible);
    }
  }

  void MediaPictureInPictureChanged(bool is_picture_in_picture) override {
    if (is_picture_in_picture) {
      was_media_active_ = true;
      saw_video_ = true;
    }
    if (owner_ && web_contents()) {
      owner_->SyncTabContents(web_contents(),
                              /*force_track=*/is_picture_in_picture);
      if (is_picture_in_picture && owner_->controller_) {
        owner_->controller_->InjectPipControlsIntoWebContents(
            web_contents(), /*toggle_pip=*/false);
      }
    }
  }

  void TitleWasSet(content::NavigationEntry* /*entry*/) override {
    if (owner_ && web_contents() && was_media_active_) {
      owner_->SyncTabContents(web_contents(), /*force_track=*/false);
    }
  }

  void PrimaryPageChanged(content::Page& /*page*/) override {
    if (!owner_ || !web_contents()) {
      return;
    }
    const GURL& url = web_contents()->GetLastCommittedURL();
    const std::string next_origin =
        url.is_valid() ? url::Origin::Create(url).Serialize() : std::string();
    const bool still_active = web_contents()->IsCurrentlyAudible() ||
                              web_contents()->HasPictureInPictureVideo() ||
                              web_contents()->HasPictureInPictureDocument();
    if (next_origin != tracked_origin_ && !still_active) {
      tracked_origin_ = next_origin;
      was_media_active_ = false;
      saw_video_ = false;
      if (owner_->controller_ && tab_id_ != boring::media::kInvalidTabId) {
        owner_->controller_->RemoveMediaTab(tab_id_);
      }
      return;
    }
    tracked_origin_ = next_origin;
    if (was_media_active_ || still_active) {
      owner_->SyncTabContents(web_contents(), /*force_track=*/still_active);
    }
  }

  void WebContentsDestroyed() override {
    content::WebContents* contents = web_contents();
    if (owner_ && contents) {
      owner_->DetachWatcherForContents(contents,
                                       /*remove_from_controller=*/true);
    }
  }

 private:
  const raw_ptr<BoringMediaButton> owner_;
  boring::media::TabId tab_id_ = boring::media::kInvalidTabId;
  std::string tracked_origin_;
  bool was_media_active_ = false;
  bool saw_video_ = false;
};

DEFINE_CLASS_ELEMENT_IDENTIFIER_VALUE(BoringMediaButton, kElementId);

BoringMediaButton::BoringMediaButton(BrowserWindowInterface* browser)
    : ToolbarButton(base::BindRepeating(&BoringMediaButton::OnPressed,
                                        base::Unretained(this))),
      browser_(browser) {
  SetProperty(views::kElementIdentifierKey, kElementId);
  SetTooltipText(u"Media controls");
  GetViewAccessibility().SetName(u"Media controls");
  GetViewAccessibility().SetHasPopup(ax::mojom::HasPopup::kDialog);
  GetViewAccessibility().SetIsCollapsed();
  SetVisible(false);

  if (!browser_) {
    return;
  }

  LiveMediaButtons()[browser_] = this;

  if (Profile* profile = browser_->GetProfile()) {
    controller_ = boring::media::MediaHubController::GetForProfile(profile);
  }
  if (controller_) {
    controller_observation_.Observe(controller_.get());
  }

  tab_strip_model_ = browser_->GetTabStripModel();
  if (tab_strip_model_) {
    tab_strip_model_->AddObserver(this);
    if (controller_) {
      for (int i = 0; i < tab_strip_model_->count(); ++i) {
        if (content::WebContents* wc = tab_strip_model_->GetWebContentsAt(i)) {
          AttachWatcherForContents(wc);
        }
      }
    }
  }

  UpdateButtonState();
}

BoringMediaButton::~BoringMediaButton() {
  weak_factory_.InvalidateWeakPtrs();

  if (browser_) {
    auto it = LiveMediaButtons().find(browser_);
    if (it != LiveMediaButtons().end() && it->second == this) {
      LiveMediaButtons().erase(it);
    }
  }

  popup_.reset();
  watchers_.clear();

  if (tab_strip_model_) {
    tab_strip_model_->RemoveObserver(this);
    tab_strip_model_ = nullptr;
  }
  controller_observation_.Reset();
  controller_ = nullptr;
}

// static
bool BoringMediaButton::TogglePopupFor(BrowserWindowInterface* browser) {
  if (!browser) {
    return false;
  }
  auto it = LiveMediaButtons().find(browser);
  if (it == LiveMediaButtons().end() || !it->second) {
    return false;
  }
  it->second->TogglePopup();
  return true;
}

void BoringMediaButton::TogglePopup() {
  if (IsPopupShowing()) {
    ClosePopup();
    return;
  }
  ShowPopup();
}

void BoringMediaButton::ShowPopup() {
  if (popup_) {
    popup_->Show();
    return;
  }
  views::View* anchor = ResolvePopupAnchor();
  if (!anchor || !anchor->GetWidget()) {
    return;
  }
  popup_ = std::make_unique<BoringMediaPopup>(
      anchor, browser_,
      base::BindOnce(&BoringMediaButton::OnPopupClosed,
                     weak_factory_.GetWeakPtr()));
  popup_->Show();
  GetViewAccessibility().SetIsExpanded();
}

void BoringMediaButton::ClosePopup() {
  if (popup_) {
    popup_->Close();
  }
}

bool BoringMediaButton::IsPopupShowing() const {
  return popup_ && popup_->IsShowing();
}

void BoringMediaButton::OnThemeChanged() {
  ToolbarButton::OnThemeChanged();
  UpdateButtonState();
}

void BoringMediaButton::OnTabStripModelChanged(
    TabStripModel* tab_strip_model,
    const TabStripModelChange& change,
    const TabStripSelectionChange& selection) {
  if (!controller_ || !tab_strip_model) {
    return;
  }

  switch (change.type()) {
    case TabStripModelChange::kInserted:
      for (const auto& entry : change.GetInsert()->contents) {
        if (entry.contents) {
          AttachWatcherForContents(entry.contents);
        }
      }
      break;
    case TabStripModelChange::kRemoved:
      for (const auto& entry : change.GetRemove()->contents) {
        if (entry.contents) {
          // Dragging an audible tab across browser windows moves it to another
          // TabStripModel without closing it; detach this window's watcher
          // without dropping the tab from MediaHubController.
          const bool remove_from_controller =
              entry.remove_reason !=
              TabRemovedReason::kInsertedIntoOtherTabStrip;
          DetachWatcherForContents(entry.contents, remove_from_controller);
        }
      }
      break;
    case TabStripModelChange::kReplaced: {
      const auto* replace = change.GetReplace();
      if (replace->old_contents) {
        DetachWatcherForContents(replace->old_contents,
                                 /*remove_from_controller=*/true);
      }
      if (replace->new_contents) {
        AttachWatcherForContents(replace->new_contents);
      }
      break;
    }
    case TabStripModelChange::kMoved:
    case TabStripModelChange::kSelectionOnly:
      break;
  }

  if (selection.active_tab_changed()) {
    RefreshActiveTabFlags();
  }
}

void BoringMediaButton::OnTabStripModelDestroyed(
    TabStripModel* tab_strip_model) {
  watchers_.clear();
  if (tab_strip_model_ == tab_strip_model) {
    tab_strip_model_->RemoveObserver(this);
    tab_strip_model_ = nullptr;
  }
}

void BoringMediaButton::OnMediaHubChanged() {
  UpdateButtonState();
}

void BoringMediaButton::AttachWatcherForContents(
    content::WebContents* contents) {
  if (!contents || !tab_strip_model_ || !controller_) {
    return;
  }
  const boring::media::TabId tid = TabIdForContents(tab_strip_model_, contents);
  auto it = watchers_.find(contents);
  if (it != watchers_.end()) {
    it->second->set_tab_id(tid);
  } else {
    watchers_.emplace(
        contents, std::make_unique<TabMediaWatcher>(this, contents, tid));
  }
  const bool active_media = contents->IsCurrentlyAudible() ||
                            contents->HasPictureInPictureVideo() ||
                            contents->HasPictureInPictureDocument();
  if (active_media) {
    SyncTabContents(contents, /*force_track=*/true);
  }
}

void BoringMediaButton::DetachWatcherForContents(
    content::WebContents* contents,
    bool remove_from_controller) {
  auto it = watchers_.find(contents);
  if (it == watchers_.end()) {
    return;
  }
  const boring::media::TabId tid = it->second->tab_id();
  // Erase watcher first so tearing down WebContentsObserver never re-enters.
  watchers_.erase(it);
  if (remove_from_controller && controller_ &&
      tid != boring::media::kInvalidTabId) {
    controller_->RemoveMediaTab(tid);
  }
}

void BoringMediaButton::SyncTabContents(content::WebContents* contents,
                                        bool force_track) {
  if (!controller_ || !tab_strip_model_ || !contents ||
      contents->IsBeingDestroyed()) {
    return;
  }

  auto it = watchers_.find(contents);
  const boring::media::TabId tid = TabIdForContents(tab_strip_model_, contents);
  if (tid == boring::media::kInvalidTabId) {
    return;
  }
  if (it != watchers_.end()) {
    it->second->set_tab_id(tid);
  }

  const bool audible = contents->IsCurrentlyAudible();
  const bool muted = contents->IsAudioMuted();
  const bool in_pip = contents->HasPictureInPictureVideo() ||
                      contents->HasPictureInPictureDocument();
  const bool has_video = in_pip || (it != watchers_.end() && it->second->saw_video());

  const bool tracked =
      force_track || audible || in_pip ||
      (it != watchers_.end() && it->second->was_media_active()) ||
      controller_->model().FindMediaTab(tid) != nullptr;
  if (!tracked) {
    return;
  }

  if (it != watchers_.end() && (audible || in_pip)) {
    it->second->MarkMediaActive(has_video);
  }

  boring::media::MediaTabSession session;
  session.tab_id = tid;
  session.title = base::UTF16ToUTF8(contents->GetTitle());
  const GURL& url = contents->GetLastCommittedURL();
  if (url.is_valid()) {
    session.origin = url::Origin::Create(url).Serialize();
    session.host = std::string(url.host());
  }
  session.audible = audible;
  session.muted = muted;
  session.in_pip = in_pip;
  session.has_video = has_video;
  session.playback_state =
      (audible || in_pip) ? boring::media::PlaybackState::kPlaying
                          : boring::media::PlaybackState::kPaused;
  session.is_active_tab =
      (tab_strip_model_->GetActiveWebContents() == contents);

  controller_->UpsertMediaTab(std::move(session));
}

void BoringMediaButton::RefreshActiveTabFlags() {
  if (!controller_ || !tab_strip_model_) {
    return;
  }
  std::vector<content::WebContents*> tracked_contents;
  tracked_contents.reserve(watchers_.size());
  for (const auto& [contents, watcher] : watchers_) {
    if (watcher->was_media_active() ||
        controller_->model().FindMediaTab(watcher->tab_id()) != nullptr) {
      tracked_contents.push_back(contents);
    }
  }
  for (content::WebContents* contents : tracked_contents) {
    SyncTabContents(contents, /*force_track=*/false);
  }
}

void BoringMediaButton::UpdateButtonState() {
  const size_t active_count =
      controller_ ? controller_->ActiveMediaTabCount() : 0;
  const bool show = active_count > 0 || IsPopupShowing();
  if (GetVisible() != show) {
    SetVisible(show);
  }

  const bool all_muted =
      controller_ && active_count > 0 && controller_->AudibleTabCount() == 0;
  SetImageModel(
      views::Button::STATE_NORMAL,
      ui::ImageModel::FromVectorIcon(
          all_muted ? vector_icons::kVolumeOffIcon : vector_icons::kVolumeUpIcon,
          kColorToolbarButtonIcon, GetIconSize()));

  std::u16string label = u"Media controls";
  if (active_count > 0) {
    label += u" (";
    label += base::NumberToString16(active_count);
    label += (active_count == 1 ? u" active tab)" : u" active tabs)");
  }
  SetTooltipText(label);
  GetViewAccessibility().SetName(label);
}

void BoringMediaButton::OnPressed(const ui::Event& /*event*/) {
  TogglePopup();
}

void BoringMediaButton::OnPopupClosed() {
  popup_.reset();
  GetViewAccessibility().SetIsCollapsed();
  UpdateButtonState();
}

views::View* BoringMediaButton::ResolvePopupAnchor() {
  if (GetVisible() && GetWidget()) {
    return this;
  }
  const ui::ElementContext context =
      views::ElementTrackerViews::GetContextForView(this);
  if (views::View* overflow =
          views::ElementTrackerViews::GetInstance()->GetUniqueView(
              kToolbarOverflowButtonElementId, context);
      overflow && overflow->GetVisible() && overflow->GetWidget()) {
    return overflow;
  }
  if (views::View* app_menu =
          views::ElementTrackerViews::GetInstance()->GetUniqueView(
              kToolbarAppMenuButtonElementId, context);
      app_menu && app_menu->GetVisible() && app_menu->GetWidget()) {
    return app_menu;
  }
  return parent() && parent()->GetWidget() ? parent() : this;
}

BEGIN_METADATA(BoringMediaButton)
END_METADATA
