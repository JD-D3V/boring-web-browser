// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_COMMAND_PALETTE_POPUP_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_COMMAND_PALETTE_POPUP_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/callback_list.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/task/cancelable_task_tracker.h"
#include "base/task/sequenced_task_runner.h"
#include "base/timer/timer.h"
#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/command_palette/panic_lockdown.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/controls/textfield/textfield_controller.h"
#include "ui/views/widget/widget.h"
#include "url/gurl.h"

class BrowserWindowInterface;

namespace history {
class QueryResults;
}  // namespace history

namespace views {
class Button;
class Label;
class ScrollView;
class Textfield;
class View;
}  // namespace views

// Keyboard-first Quick-Command Palette bubble (Ctrl+K / Ctrl+Shift+P).
//
// Renders a 16px rounded solid opaque satin surface
// (`boring_ui::kPopupCornerRadius` + `boring_ui::CreateSatinPopupBackground`)
// with a focused search Textfield, active prefix-filter pill (`>`, `@`, `#`,
// `*`), live ranked results list (category pill, title, host/context subtitle,
// and shortcut hint), and keyboard Up/Down/PageUp/PageDown/Tab/Enter/Escape
// navigation.
//
// Safe lifetime guarantees:
//   - `delegate_` is declared before `widget_` so BubbleDialogDelegate always
//     outlives its Widget during teardown.
//   - `owner_widget_` is held via `base::WeakPtr<views::Widget>` (never raw).
//   - `search_field_->SetController(nullptr)` and all child view raw pointers
//     are cleared before `widget_.reset()` and `delegate_.reset()`.
//   - `browser_did_close_subscription_` clears `browser_` and synchronously
//     closes/erases any LivePalettes entry before `Browser` destruction.
//   - Every action callback and close notification guards `this` with
//     `base::WeakPtr<BoringCommandPalettePopup>` and copies item payloads by
//     value before invoking `ActionDelegate`.
class BoringCommandPalettePopup : public views::TextfieldController {
 public:
  // Optional delegate receiving dispatched command palette activations.
  // When omitted, BoringCommandPalettePopup executes supported browser
  // actions directly via BrowserWindowInterface and profile services.
  class ActionDelegate {
   public:
    virtual ~ActionDelegate() = default;
    virtual void OnActivateOpenTab(uint64_t tab_id) = 0;
    virtual void OnReopenEarlierTab(const std::string& earlier_id) = 0;
    virtual void OnOpenBookmark(const std::string& bookmark_id) = 0;
    virtual void OnOpenHistoryEntry(const std::string& history_id) {}
    virtual void OnSwitchWorkspace(const std::string& workspace_id) = 0;
    virtual void OnMoveCurrentTabToWorkspace(
        const std::string& workspace_id) = 0;
    virtual void OnOpenInContainer(const std::string& container_id) = 0;
    virtual void OnClearContainerCookies(const std::string& container_id) = 0;
    virtual void OnExecuteBuiltinAction(
        boring::command_palette::BuiltinActionId action_id) = 0;
    virtual void OnSaveNamedSession(const std::string& session_name) {}
    virtual void OnRestoreNamedSession(const std::string& session_id) {}
    virtual void OnDeleteNamedSession(const std::string& session_id) {}
    virtual void OnTriggerPanicLockdown() {}
    virtual void OnCopyFamilySafetyAudit() {}
  };

  // `closed` is posted asynchronously once the popup closes so the owner may
  // safely destroy this object from that callback.
  BoringCommandPalettePopup(
      views::View* anchor,
      BrowserWindowInterface* browser,
      base::OnceClosure closed,
      ActionDelegate* action_delegate = nullptr,
      std::optional<boring::command_palette::CommandPaletteModel>
          initial_model = std::nullopt);
  BoringCommandPalettePopup(const BoringCommandPalettePopup&) = delete;
  BoringCommandPalettePopup& operator=(const BoringCommandPalettePopup&) =
      delete;
  ~BoringCommandPalettePopup() override;

  // Opens (or refocuses) the palette. Pass "> " for Ctrl+Shift+P actions mode.
  void Show(std::string_view initial_query = "");
  void Close();
  bool IsShowing() const;

  // Window-scoped entry points triggered by Ctrl+Shift+P, Ctrl+Shift+A, and
  // the App Menu.
  static void ShowForBrowser(BrowserWindowInterface* browser,
                             std::string_view initial_query = "");
  static void ShowWithInitialQuery(BrowserWindowInterface* browser,
                                   const std::u16string& initial_query);
  static void ToggleForBrowser(BrowserWindowInterface* browser,
                               std::string_view initial_query = "");

  // Window-scoped live tab-management actions shared by Command Palette
  // activations and global keyboard shortcuts.
  static bool AutoGroupTabsForBrowser(BrowserWindowInterface* browser);
  static bool SwapSplitPanesForBrowser(BrowserWindowInterface* browser);
  static bool ToggleSplitLayoutForBrowser(BrowserWindowInterface* browser);
  static bool CycleSplitRatioForBrowser(BrowserWindowInterface* browser);
  static bool UnsplitActiveTabForBrowser(BrowserWindowInterface* browser);
  static boring::command_palette::PanicLockdownPlan
  ExecutePanicLockdownForBrowser(BrowserWindowInterface* browser);
  static void CopyFamilySafetyAuditForBrowser(BrowserWindowInterface* browser);

  // Updates the live search text and re-ranks results immediately.
  void SetQuery(std::string_view query);

  // Replaces the backing model snapshot and re-runs the current query.
  void RefreshModel(boring::command_palette::CommandPaletteModel model);

  // Detaches the external ActionDelegate before the delegate is destroyed.
  void ClearActionDelegate();

  size_t selected_index() const { return selected_index_; }
  const std::vector<boring::command_palette::SearchResult>& current_results()
      const {
    return current_results_;
  }
  const boring::command_palette::ParsedQuery& last_parsed_query() const {
    return last_parsed_query_;
  }

  // views::TextfieldController:
  void ContentsChanged(views::Textfield* sender,
                       const std::u16string& new_contents) override;
  bool HandleKeyEvent(views::Textfield* sender,
                      const ui::KeyEvent& key_event) override;

 private:
  void PopulateModelFromBrowser();
  void ApplyModelSearchResults(std::string_view raw_query,
                               bool preserve_selection = false);
  void UpdateResults(std::string_view raw_query);
  void MaybeStartHistoryQuery(std::string_view raw_query,
                              const boring::command_palette::ParsedQuery& parsed);
  void ExecuteHistoryQuery(uint64_t generation,
                           std::string raw_query,
                           std::string parsed_query);
  void OnHistoryQueryComplete(uint64_t generation,
                              std::string raw_query,
                              history::QueryResults results);
  void CancelPendingHistoryQueries();
  void StartNamedSessionsLoad();
  void OnNamedSessionsLoaded(
      uint64_t generation,
      boring::session_guard::NamedSessionsLoadResult result);
  void CancelPendingNamedSessionLoads();
  void RebuildResultsList();
  void MoveSelectionBy(int delta, bool wrap = true);
  void ApplyRowSelectionStates();
  void ActivateSelectedResult();
  void ActivateResultAt(size_t index);
  void DispatchFallbackAction(const boring::command_palette::PaletteItem& item);
  void DetachChildReferences();
  void OnBrowserDidClose(BrowserWindowInterface* browser);
  void OnCloseRequested(views::Widget::ClosedReason reason);

  raw_ptr<BrowserWindowInterface> browser_;
  base::CallbackListSubscription browser_did_close_subscription_;
  raw_ptr<ActionDelegate> action_delegate_;
  base::WeakPtr<views::Widget> owner_widget_;
  base::OnceClosure closed_;
  const uint64_t instance_id_;
  bool close_pending_ = false;
  bool using_custom_model_ = false;

  boring::command_palette::CommandPaletteModel model_;
  boring::command_palette::ParsedQuery last_parsed_query_;
  std::vector<boring::command_palette::SearchResult> current_results_;
  size_t selected_index_ = 0;

  // Live async history search state (regular profiles only; strictly skipped
  // in off-the-record/guest profiles and cancelled on every query edit/close).
  base::OneShotTimer history_debounce_timer_;
  base::CancelableTaskTracker history_task_tracker_;
  std::map<std::string, GURL> history_urls_by_id_;
  uint64_t history_query_generation_ = 0;

  // Off-UI-thread Named Session Snapshots state (regular profiles only;
  // strictly skipped and never exposed in OTR/Guest).
  std::shared_ptr<std::atomic<bool>> alive_guard_;
  std::map<std::string, boring::session_guard::NamedSession>
      named_sessions_by_id_;
  uint64_t named_sessions_generation_ = 0;

  // The delegate must outlive the widget, so it is declared first and
  // destroyed last (matching BoringMediaPopup and BoringEarlierPopup).
  std::unique_ptr<views::BubbleDialogDelegate> delegate_;
  std::unique_ptr<views::Widget> widget_;

  raw_ptr<views::View> contents_ = nullptr;
  raw_ptr<views::Textfield> search_field_ = nullptr;
  raw_ptr<views::View> scope_pill_container_ = nullptr;
  raw_ptr<views::Label> scope_pill_label_ = nullptr;
  raw_ptr<views::Label> status_label_ = nullptr;
  raw_ptr<views::ScrollView> scroll_view_ = nullptr;
  raw_ptr<views::View> results_container_ = nullptr;
  std::vector<raw_ptr<views::Button>> row_buttons_;

  base::WeakPtrFactory<BoringCommandPalettePopup> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_COMMAND_PALETTE_POPUP_H_
