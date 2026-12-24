// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_session_recovery_bridge.h"

#include <algorithm>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "chrome/browser/lifetime/termination_notification.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_commands.h"
#include "chrome/browser/ui/browser_window/public/browser_collection.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/browser_window/public/profile_browser_collection.h"
#include "chrome/browser/ui/tabs/tab_enums.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/tabs/tab_strip_user_gesture_details.h"
#include "components/boring/protection/protection_ui.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "components/boring/session_guard/session_snapshot.h"
#include "components/boring/update/browser_updater.h"
#include "components/sessions/core/session_id.h"
#include "components/tab_groups/tab_group_id.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/web_contents.h"
#include "ui/base/base_window.h"
#include "ui/base/mojom/window_open_disposition.mojom.h"
#include "ui/base/page_transition_types.h"
#include "url/gurl.h"

namespace boring {

namespace {

const int kSessionRecoveryBridgeKey = 0;

constexpr base::TimeDelta kSnapshotDebounceDelay = base::Seconds(5);
constexpr base::TimeDelta kSessionStableDelay = base::Seconds(60);
constexpr size_t kMaxTabsRestoredPerAction = 256;
constexpr size_t kMaxNamedSessionRestoreWindows =
    session_guard::kMaxNamedSessionWindows;
constexpr size_t kMaxNamedSessionRestoreTabs =
    session_guard::kMaxNamedSessionTabs;

bool IsRegularNonOtrProfile(const Profile* profile) {
  return profile && !profile->IsOffTheRecord() && !profile->IsGuestSession() &&
         profile->IsRegularProfile();
}

bool IsCapturableNamedSessionWindow(const BrowserWindowInterface* candidate) {
  if (!candidate || candidate->IsDeleteScheduled()) {
    return false;
  }
  const auto type = candidate->GetType();
  if (type == BrowserWindowInterface::TYPE_DEVTOOLS ||
      type == BrowserWindowInterface::TYPE_POPUP ||
      type == BrowserWindowInterface::TYPE_APP_POPUP) {
    return false;
  }
  return type == BrowserWindowInterface::TYPE_NORMAL;
}

void* CreateSharedNamedSessionsIoTaskRunner() {
  return new scoped_refptr<base::SequencedTaskRunner>(
      base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN}));
}

scoped_refptr<base::SequencedTaskRunner> SharedNamedSessionsIoTaskRunner() {
  auto* holder = static_cast<scoped_refptr<base::SequencedTaskRunner>*>(
      session_guard::GetOrInitSharedNamedSessionsRunnerSlot(
          &CreateSharedNamedSessionsIoTaskRunner));
  return *holder;
}

session_guard::NamedSessionsLoadResult LoadNamedSessionsOnWorker(
    std::string profile_dir_utf8,
    std::shared_ptr<std::atomic<bool>> alive_guard) {
  session_guard::NamedSessionsLoadResult result;
  if (!alive_guard || !alive_guard->load(std::memory_order_acquire) ||
      profile_dir_utf8.empty()) {
    result.status = session_guard::NamedSessionsStatus::kOffTheRecordRefused;
    return result;
  }
  session_guard::NamedSessionsStore store(std::move(profile_dir_utf8),
                                          /*is_off_the_record=*/false);
  return store.Load();
}

session_guard::NamedSessionMutationResult SaveNamedSessionOnWorker(
    std::string profile_dir_utf8,
    std::string name,
    session_guard::SessionSnapshot snapshot,
    int64_t now_ms,
    std::shared_ptr<std::atomic<bool>> alive_guard) {
  session_guard::NamedSessionMutationResult result;
  if (!alive_guard || !alive_guard->load(std::memory_order_acquire) ||
      profile_dir_utf8.empty()) {
    result.status = session_guard::NamedSessionsStatus::kOffTheRecordRefused;
    return result;
  }
  return session_guard::SaveSessionToDiskAtomic(
      profile_dir_utf8, name, snapshot, now_ms, /*is_off_the_record=*/false);
}

session_guard::NamedSessionsStatus DeleteNamedSessionOnWorker(
    std::string profile_dir_utf8,
    std::string session_id,
    std::shared_ptr<std::atomic<bool>> alive_guard) {
  if (!alive_guard || !alive_guard->load(std::memory_order_acquire) ||
      profile_dir_utf8.empty()) {
    return session_guard::NamedSessionsStatus::kOffTheRecordRefused;
  }
  return session_guard::DeleteSessionFromDiskAtomic(
      profile_dir_utf8, session_id, /*is_off_the_record=*/false);
}

int64_t NowUnixMs() {
  return (base::Time::Now() - base::Time::UnixEpoch()).InMilliseconds();
}

bool SnapshotsHaveSameContent(const session_guard::SessionSnapshot& a,
                              const session_guard::SessionSnapshot& b) {
  if (a.active_window_index != b.active_window_index ||
      a.windows.size() != b.windows.size()) {
    return false;
  }
  for (size_t i = 0; i < a.windows.size(); ++i) {
    const session_guard::SessionWindow& wa = a.windows[i];
    const session_guard::SessionWindow& wb = b.windows[i];
    if (wa.window_id != wb.window_id || wa.is_incognito != wb.is_incognito ||
        wa.workspace_id != wb.workspace_id ||
        wa.active_tab_index != wb.active_tab_index ||
        wa.tabs.size() != wb.tabs.size()) {
      return false;
    }
    for (size_t j = 0; j < wa.tabs.size(); ++j) {
      const session_guard::SessionTab& ta = wa.tabs[j];
      const session_guard::SessionTab& tb = wb.tabs[j];
      if (ta.url != tb.url || ta.title != tb.title || ta.pinned != tb.pinned ||
          ta.tab_group_id != tb.tab_group_id ||
          ta.workspace_id != tb.workspace_id ||
          ta.container_id != tb.container_id) {
        return false;
      }
    }
  }
  return true;
}

void SaveSnapshotOnWorker(
    std::shared_ptr<session_guard::SessionRecoveryStore> store,
    std::shared_ptr<std::atomic<uint64_t>> write_generation,
    uint64_t expected_generation,
    session_guard::SessionSnapshot clean) {
  if (!store || !write_generation ||
      write_generation->load(std::memory_order_acquire) !=
          expected_generation) {
    return;
  }
  if (clean.IsEmpty()) {
    return;
  }
  store->SaveSnapshot(clean);
}

void MarkSessionStableOnWorker(
    std::shared_ptr<session_guard::SessionRecoveryStore> store,
    std::shared_ptr<std::atomic<uint64_t>> write_generation,
    uint64_t expected_generation,
    int64_t now_ms) {
  if (!store || !write_generation ||
      write_generation->load(std::memory_order_acquire) !=
          expected_generation) {
    return;
  }
  store->MarkSessionStable(now_ms);
}

void RecordCleanShutdownOnWorker(
    std::shared_ptr<session_guard::SessionRecoveryStore> store,
    std::shared_ptr<std::atomic<uint64_t>> write_generation,
    uint64_t expected_generation,
    int64_t now_ms) {
  if (!store || !write_generation ||
      write_generation->load(std::memory_order_acquire) !=
          expected_generation) {
    return;
  }
  store->RecordCleanShutdown(now_ms);
}

std::vector<SafeRestoreTab> ExtractSafeRestoreTabs(
    const session_guard::SessionSnapshot& snapshot) {
  std::vector<SafeRestoreTab> out;
  const session_guard::SessionSnapshot clean =
      session_guard::SanitizeSessionSnapshot(snapshot);
  for (const session_guard::SessionWindow& win : clean.windows) {
    if (win.is_incognito) {
      continue;
    }
    for (const session_guard::SessionTab& tab : win.tabs) {
      if (tab.url.empty()) {
        continue;
      }
      SafeRestoreTab entry;
      entry.url = tab.url;
      entry.title = tab.title;
      entry.pinned = tab.pinned;
      entry.tab_group_id = tab.tab_group_id;
      entry.window_id = win.window_id;
      out.push_back(std::move(entry));
      if (out.size() >= kMaxTabsRestoredPerAction) {
        return out;
      }
    }
  }
  return out;
}

}  // namespace

// static
bool BoringSessionRecoveryBridge::OnProfileStartup(Profile* profile,
                                                   bool is_process_startup) {
  // Never run session recovery or update pre-flight in Off-The-Record / Guest.
  if (!profile || profile->IsOffTheRecord() || !profile->IsRegularProfile() ||
      profile->GetPath().empty()) {
    return false;
  }

  // Supply this non-OTR profile's network factory to BrowserUpdater so
  // update_policy pre-flight and portable update checks run off startup.
  BrowserUpdater::AttachBrowserContext(profile);

  BoringSessionRecoveryBridge* bridge = FromProfile(profile);
  if (!bridge) {
    auto owned = std::make_unique<BoringSessionRecoveryBridge>(profile);
    bridge = owned.get();
    profile->SetUserData(&kSessionRecoveryBridgeKey, std::move(owned));
  }
  return bridge->RunStartupOnce(is_process_startup);
}

// static
scoped_refptr<base::SequencedTaskRunner>
BoringSessionRecoveryBridge::CancelPendingWritesForForgetSession(
    Profile* profile) {
  if (!profile || profile->IsOffTheRecord()) {
    return nullptr;
  }
  if (BoringSessionRecoveryBridge* bridge = FromProfile(profile)) {
    bridge->CancelPendingWritesForForget();
    return bridge->io_task_runner_;
  }
  return nullptr;
}

// static
BoringSessionRecoveryBridge* BoringSessionRecoveryBridge::FromProfile(
    Profile* profile) {
  if (!profile || profile->IsOffTheRecord()) {
    return nullptr;
  }
  return static_cast<BoringSessionRecoveryBridge*>(
      profile->GetUserData(&kSessionRecoveryBridgeKey));
}

// static
session_guard::SessionSnapshot
BoringSessionRecoveryBridge::CaptureNormalWindowsSnapshot(Profile* profile) {
  if (!IsRegularNonOtrProfile(profile)) {
    return {};
  }
  GlobalBrowserCollection* collection = GlobalBrowserCollection::GetInstance();
  if (!collection) {
    return {};
  }

  const int64_t now_ms = NowUnixMs();
  session_guard::SessionSnapshot snapshot;
  snapshot.schema_version = session_guard::kSnapshotSchemaVersion;
  snapshot.captured_at_ms = now_ms;
  snapshot.active_window_index = 0;

  uint64_t fallback_window_id = 1;
  size_t captured_tabs = 0;

  collection->ForEach(
      [&](BrowserWindowInterface* candidate) {
        if (snapshot.windows.size() >= kMaxNamedSessionRestoreWindows ||
            captured_tabs >= kMaxNamedSessionRestoreTabs) {
          return false;
        }
        if (!IsCapturableNamedSessionWindow(candidate)) {
          return true;
        }
        Profile* browser_profile = candidate->GetProfile();
        if (!IsRegularNonOtrProfile(browser_profile) ||
            browser_profile != profile ||
            browser_profile->GetOriginalProfile() !=
                profile->GetOriginalProfile()) {
          return true;
        }
        TabStripModel* model = candidate->GetTabStripModel();
        if (!model || model->empty() || model->closing_all()) {
          return true;
        }

        session_guard::SessionWindow win;
        const SessionID::id_type raw_id = candidate->GetSessionID().id();
        win.window_id =
            raw_id > 0 ? static_cast<uint64_t>(raw_id) : fallback_window_id++;
        win.is_incognito = false;

        const int active_idx = model->active_index();
        size_t mapped_active_idx = 0;
        for (int i = 0;
             i < model->count() && captured_tabs < kMaxNamedSessionRestoreTabs;
             ++i) {
          content::WebContents* wc = model->GetWebContentsAt(i);
          if (!wc || wc->IsBeingDestroyed()) {
            continue;
          }
          const GURL& raw_url = wc->GetLastCommittedURL().is_valid()
                                    ? wc->GetLastCommittedURL()
                                    : wc->GetVisibleURL();
          if (!raw_url.is_valid() || !raw_url.SchemeIsHTTPOrHTTPS()) {
            continue;
          }
          const std::optional<std::string> clean_url =
              session_guard::SanitizeSessionUrl(raw_url.spec());
          if (!clean_url.has_value()) {
            continue;
          }
          if (i == active_idx) {
            mapped_active_idx = win.tabs.size();
          }
          session_guard::SessionTab tab;
          tab.url = *clean_url;
          tab.title = base::UTF16ToUTF8(wc->GetTitle());
          tab.pinned = model->IsTabPinned(i);
          if (const std::optional<tab_groups::TabGroupId> group =
                  model->GetTabGroupForTab(i)) {
            tab.tab_group_id = group->ToString();
          }
          tab.last_active_ms = now_ms;
          win.tabs.push_back(std::move(tab));
          ++captured_tabs;
        }

        if (!win.tabs.empty()) {
          win.active_tab_index =
              std::min(mapped_active_idx, win.tabs.size() - 1);
          if (candidate->GetWindow() && candidate->GetWindow()->IsActive()) {
            snapshot.active_window_index = snapshot.windows.size();
          }
          snapshot.windows.push_back(std::move(win));
        }
        return true;
      },
      BrowserCollection::Order::kActivation);

  return session_guard::SanitizeNamedSessionSnapshot(snapshot);
}

// static
size_t BoringSessionRecoveryBridge::RestoreNamedSession(
    Profile* profile,
    const session_guard::NamedSession& session) {
  if (!IsRegularNonOtrProfile(profile)) {
    return 0;
  }

  const session_guard::SessionSnapshot clean =
      session_guard::SanitizeNamedSessionSnapshot(session.snapshot);
  if (clean.IsEmpty()) {
    return 0;
  }

  size_t restored_windows = 0;
  size_t restored_tabs = 0;
  BrowserWindowInterface* active_restored_browser = nullptr;

  for (size_t wi = 0; wi < clean.windows.size(); ++wi) {
    if (restored_windows >= kMaxNamedSessionRestoreWindows ||
        restored_tabs >= kMaxNamedSessionRestoreTabs) {
      break;
    }
    const session_guard::SessionWindow& win = clean.windows[wi];
    if (win.is_incognito || win.tabs.empty()) {
      continue;
    }

    struct ValidatedTab {
      GURL url;
      bool pinned = false;
      bool is_active = false;
    };
    std::vector<ValidatedTab> valid_tabs;
    valid_tabs.reserve(win.tabs.size());

    for (size_t ti = 0;
         ti < win.tabs.size() &&
         restored_tabs + valid_tabs.size() < kMaxNamedSessionRestoreTabs;
         ++ti) {
      const session_guard::SessionTab& tab = win.tabs[ti];
      const std::optional<std::string> clean_url =
          session_guard::SanitizeSessionUrl(tab.url);
      if (!clean_url.has_value()) {
        continue;
      }
      const GURL gurl(*clean_url);
      if (!gurl.is_valid() || !gurl.SchemeIsHTTPOrHTTPS() ||
          gurl.has_username() || gurl.has_password()) {
        continue;
      }
      valid_tabs.push_back(
          {gurl, tab.pinned, ti == win.active_tab_index});
    }
    if (valid_tabs.empty()) {
      continue;
    }

    BrowserWindowInterface* new_browser = chrome::OpenEmptyWindow(
        profile, /*should_trigger_session_restore=*/false);
    if (!new_browser || new_browser->IsDeleteScheduled()) {
      break;
    }
    TabStripModel* strip = new_browser->GetTabStripModel();
    if (!strip) {
      continue;
    }

    content::WebContents* placeholder_wc =
        strip->count() == 1 ? strip->GetWebContentsAt(0) : nullptr;
    content::WebContents* active_wc = nullptr;

    for (const ValidatedTab& vt : valid_tabs) {
      if (restored_tabs >= kMaxNamedSessionRestoreTabs) {
        break;
      }
      content::WebContents::CreateParams create_params(profile);
      create_params.opener_suppressed = true;
      std::unique_ptr<content::WebContents> wc =
          content::WebContents::Create(create_params);
      if (!wc) {
        continue;
      }
      content::WebContents* raw_wc = wc.get();
      int add_types = AddTabTypes::ADD_NONE;
      if (vt.pinned) {
        add_types |= AddTabTypes::ADD_PINNED;
      }
      if (vt.is_active) {
        add_types |= AddTabTypes::ADD_ACTIVE;
        active_wc = raw_wc;
      }
      strip->AddWebContents(std::move(wc), TabStripModel::kNoTab,
                            ui::PAGE_TRANSITION_AUTO_TOPLEVEL, add_types);
      content::NavigationController::LoadURLParams load_params(vt.url);
      load_params.transition_type = ui::PAGE_TRANSITION_AUTO_TOPLEVEL;
      load_params.has_user_gesture = false;
      raw_wc->GetController().LoadURLWithParams(load_params);
      ++restored_tabs;
    }

    if (placeholder_wc && strip->count() > 1) {
      const int placeholder_idx = strip->GetIndexOfWebContents(placeholder_wc);
      if (placeholder_idx != TabStripModel::kNoTab) {
        strip->CloseWebContentsAt(placeholder_idx, TabCloseTypes::CLOSE_NONE);
      }
    }
    if (active_wc) {
      const int active_idx = strip->GetIndexOfWebContents(active_wc);
      if (active_idx != TabStripModel::kNoTab) {
        strip->ActivateTabAt(
            active_idx, TabStripUserGestureDetails(
                            TabStripUserGestureDetails::GestureType::kOther));
      }
    }
    if (wi == clean.active_window_index) {
      active_restored_browser = new_browser;
    }
    ++restored_windows;
  }

  if (active_restored_browser && !active_restored_browser->IsDeleteScheduled()) {
    if (ui::BaseWindow* base_window = active_restored_browser->GetWindow()) {
      base_window->Activate();
    }
  }
  return restored_tabs;
}

BoringSessionRecoveryBridge::BoringSessionRecoveryBridge(Profile* profile)
    : profile_(profile),
      write_generation_(std::make_shared<std::atomic<uint64_t>>(1)),
      alive_guard_(std::make_shared<std::atomic<bool>>(true)),
      store_(std::make_shared<session_guard::SessionRecoveryStore>(
          profile->GetPath().AsUTF8Unsafe())),
      io_task_runner_(base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN})) {
  profile_observation_.Observe(profile_);
}

BoringSessionRecoveryBridge::~BoringSessionRecoveryBridge() {
  ShutdownAndDetach();
}

void BoringSessionRecoveryBridge::ClearPickerState() {
  picker_active_ = false;
  startup_result_.snapshot.windows.clear();
}

void BoringSessionRecoveryBridge::LoadNamedSessionsAsync(
    base::OnceCallback<void(session_guard::NamedSessionsLoadResult)> callback) {
  if (!IsRegularNonOtrProfile(profile_) || shutting_down_ ||
      profile_->GetPath().empty()) {
    session_guard::NamedSessionsLoadResult refused;
    refused.status = session_guard::NamedSessionsStatus::kOffTheRecordRefused;
    if (callback) {
      std::move(callback).Run(std::move(refused));
    }
    return;
  }
  SharedNamedSessionsIoTaskRunner()->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&LoadNamedSessionsOnWorker,
                     profile_->GetPath().AsUTF8Unsafe(), alive_guard_),
      base::BindOnce(
          [](base::WeakPtr<BoringSessionRecoveryBridge> self,
             base::OnceCallback<void(session_guard::NamedSessionsLoadResult)>
                 cb,
             session_guard::NamedSessionsLoadResult result) {
            if (!self || self->shutting_down_ || !cb) {
              return;
            }
            std::move(cb).Run(std::move(result));
          },
          weak_factory_.GetWeakPtr(), std::move(callback)));
}

void BoringSessionRecoveryBridge::SaveCurrentSessionAsNamedAsync(
    std::string name,
    base::OnceCallback<void(session_guard::NamedSessionMutationResult)>
        callback) {
  if (!IsRegularNonOtrProfile(profile_) || shutting_down_ ||
      profile_->GetPath().empty()) {
    session_guard::NamedSessionMutationResult refused;
    refused.status = session_guard::NamedSessionsStatus::kOffTheRecordRefused;
    if (callback) {
      std::move(callback).Run(std::move(refused));
    }
    return;
  }

  const int64_t now_ms = NowUnixMs();
  session_guard::SessionSnapshot snapshot =
      CaptureNormalWindowsSnapshot(profile_);
  if (snapshot.IsEmpty()) {
    session_guard::NamedSessionMutationResult empty;
    empty.status = session_guard::NamedSessionsStatus::kEmptySnapshot;
    if (callback) {
      std::move(callback).Run(std::move(empty));
    }
    return;
  }

  std::string resolved_name = session_guard::SanitizeNamedSessionName(name);
  if (resolved_name.empty()) {
    resolved_name = session_guard::GenerateDefaultSessionName(now_ms);
  }

  SharedNamedSessionsIoTaskRunner()->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&SaveNamedSessionOnWorker,
                     profile_->GetPath().AsUTF8Unsafe(),
                     std::move(resolved_name), std::move(snapshot), now_ms,
                     alive_guard_),
      base::BindOnce(
          [](base::WeakPtr<BoringSessionRecoveryBridge> self,
             base::OnceCallback<void(
                 session_guard::NamedSessionMutationResult)> cb,
             session_guard::NamedSessionMutationResult result) {
            if (!self || self->shutting_down_ || !cb) {
              return;
            }
            std::move(cb).Run(std::move(result));
          },
          weak_factory_.GetWeakPtr(), std::move(callback)));
}

void BoringSessionRecoveryBridge::DeleteNamedSessionAsync(
    std::string session_id,
    base::OnceCallback<void(session_guard::NamedSessionsStatus)> callback) {
  if (!IsRegularNonOtrProfile(profile_) || shutting_down_ ||
      profile_->GetPath().empty()) {
    if (callback) {
      std::move(callback).Run(
          session_guard::NamedSessionsStatus::kOffTheRecordRefused);
    }
    return;
  }
  SharedNamedSessionsIoTaskRunner()->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&DeleteNamedSessionOnWorker,
                     profile_->GetPath().AsUTF8Unsafe(), std::move(session_id),
                     alive_guard_),
      base::BindOnce(
          [](base::WeakPtr<BoringSessionRecoveryBridge> self,
             base::OnceCallback<void(session_guard::NamedSessionsStatus)> cb,
             session_guard::NamedSessionsStatus status) {
            if (!self || self->shutting_down_ || !cb) {
              return;
            }
            std::move(cb).Run(status);
          },
          weak_factory_.GetWeakPtr(), std::move(callback)));
}

bool BoringSessionRecoveryBridge::RunStartupOnce(bool is_process_startup) {
  if (!profile_ || profile_->IsOffTheRecord() || shutting_down_) {
    return false;
  }
  if (startup_completed_) {
    AttachObservers();
    return false;
  }
  startup_completed_ = true;

  // BeginSession runs once per profile per process before any background
  // io_task_runner_ work is scheduled, avoiding any data race on store_.
  const int64_t now_ms = NowUnixMs();
  startup_result_ = store_->BeginSession(now_ms);
  if (!startup_result_.snapshot.IsEmpty()) {
    latest_snapshot_ = startup_result_.snapshot;
    next_snapshot_seq_ = startup_result_.snapshot.snapshot_seq + 1;
  }

  picker_active_ =
      startup_result_.decision.action ==
          session_guard::RecoveryAction::kOfferSafeRestorePicker &&
      !startup_result_.snapshot.IsEmpty();

  // Mark session stable after 60 seconds of steady runtime.
  stability_timer_.Start(
      FROM_HERE, kSessionStableDelay,
      base::BindOnce(&BoringSessionRecoveryBridge::OnStabilityTimerFired,
                     weak_factory_.GetWeakPtr()));

  AttachObservers();

  app_terminating_subscription_ = browser_shutdown::AddAppTerminatingCallback(
      base::BindOnce(&BoringSessionRecoveryBridge::RecordCleanShutdownOnce,
                     weak_factory_.GetWeakPtr()));

  (void)is_process_startup;
  return picker_active_;
}

void BoringSessionRecoveryBridge::AttachObservers() {
  if (!profile_ || profile_->IsOffTheRecord() || shutting_down_) {
    return;
  }
  ProfileBrowserCollection* collection =
      ProfileBrowserCollection::GetForProfile(profile_);
  if (!collection) {
    return;
  }
  if (!browser_collection_observation_.IsObserving()) {
    browser_collection_observation_.Observe(collection);
  }
  collection->ForEach(
      [this](BrowserWindowInterface* browser) {
        ObserveBrowser(browser);
        return true;
      },
      BrowserCollection::Order::kActivation);
}

void BoringSessionRecoveryBridge::ObserveBrowser(
    BrowserWindowInterface* browser) {
  if (!browser || !profile_ || shutting_down_) {
    return;
  }
  Profile* browser_profile = browser->GetProfile();
  if (!browser_profile || browser_profile != profile_ ||
      browser_profile->IsOffTheRecord()) {
    return;
  }
  if (browser->GetType() != BrowserWindowInterface::Type::TYPE_NORMAL) {
    return;
  }
  TabStripModel* model = browser->GetTabStripModel();
  if (model) {
    model->RemoveObserver(this);
    model->AddObserver(this);
  }
}

void BoringSessionRecoveryBridge::ScheduleDebouncedSnapshot() {
  if (!profile_ || profile_->IsOffTheRecord() || shutting_down_ ||
      clean_shutdown_recorded_) {
    return;
  }
  // If Forget-this-session ran earlier, resume snapshots once new tabs appear.
  forget_purge_active_ = false;
  snapshot_debounce_timer_.Start(
      FROM_HERE, kSnapshotDebounceDelay,
      base::BindOnce(&BoringSessionRecoveryBridge::FlushDebouncedSnapshot,
                     weak_factory_.GetWeakPtr()));
}

void BoringSessionRecoveryBridge::FlushDebouncedSnapshot() {
  if (!profile_ || profile_->IsOffTheRecord() || shutting_down_ ||
      clean_shutdown_recorded_ || forget_purge_active_) {
    return;
  }
  ProfileBrowserCollection* collection =
      ProfileBrowserCollection::GetForProfile(profile_);
  if (!collection) {
    return;
  }

  const int64_t now_ms = NowUnixMs();
  session_guard::SessionSnapshot snapshot;
  snapshot.schema_version = session_guard::kSnapshotSchemaVersion;
  snapshot.snapshot_seq = next_snapshot_seq_;
  snapshot.captured_at_ms = now_ms;
  snapshot.active_window_index = 0;

  uint64_t fallback_window_id = 1;
  collection->ForEach(
      [&](BrowserWindowInterface* browser) {
        if (!browser || browser->IsDeleteScheduled()) {
          return true;
        }
        Profile* browser_profile = browser->GetProfile();
        if (!browser_profile || browser_profile != profile_ ||
            browser_profile->IsOffTheRecord()) {
          return true;
        }
        if (browser->GetType() != BrowserWindowInterface::Type::TYPE_NORMAL) {
          return true;
        }
        TabStripModel* model = browser->GetTabStripModel();
        if (!model || model->empty() || model->closing_all()) {
          return true;
        }

        session_guard::SessionWindow win;
        const SessionID::id_type raw_id = browser->GetSessionID().id();
        win.window_id =
            raw_id > 0 ? static_cast<uint64_t>(raw_id) : fallback_window_id++;
        win.is_incognito = false;

        const int active_idx = model->active_index();
        size_t mapped_active_idx = 0;
        for (int i = 0; i < model->count(); ++i) {
          content::WebContents* wc = model->GetWebContentsAt(i);
          if (!wc) {
            continue;
          }
          const GURL& raw_url = wc->GetLastCommittedURL().is_valid()
                                    ? wc->GetLastCommittedURL()
                                    : wc->GetVisibleURL();
          if (!raw_url.is_valid() || !raw_url.SchemeIsHTTPOrHTTPS()) {
            continue;
          }
          if (i == active_idx) {
            mapped_active_idx = win.tabs.size();
          }
          session_guard::SessionTab tab;
          tab.url = raw_url.spec();
          tab.title = base::UTF16ToUTF8(wc->GetTitle());
          tab.pinned = model->IsTabPinned(i);
          if (const std::optional<tab_groups::TabGroupId> group =
                  model->GetTabGroupForTab(i)) {
            tab.tab_group_id = group->ToString();
          }
          tab.last_active_ms = now_ms;
          win.tabs.push_back(std::move(tab));
        }

        if (!win.tabs.empty()) {
          win.active_tab_index =
              std::min(mapped_active_idx, win.tabs.size() - 1);
          snapshot.windows.push_back(std::move(win));
        }
        return true;
      },
      BrowserCollection::Order::kActivation);

  session_guard::SessionSnapshot sanitized =
      session_guard::SanitizeSessionSnapshot(snapshot);
  if (sanitized.IsEmpty()) {
    return;
  }
  // Avoid rewriting boring_session_backup.json on disk when the open windows
  // and tabs have not changed since the last persisted snapshot.
  if (!latest_snapshot_.IsEmpty() &&
      SnapshotsHaveSameContent(sanitized, latest_snapshot_)) {
    return;
  }
  ++next_snapshot_seq_;
  latest_snapshot_ = sanitized;

  const uint64_t gen = write_generation_->load(std::memory_order_acquire);
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&SaveSnapshotOnWorker, store_, write_generation_, gen,
                     std::move(sanitized)));
}

void BoringSessionRecoveryBridge::OnStabilityTimerFired() {
  if (!profile_ || profile_->IsOffTheRecord() || shutting_down_ ||
      clean_shutdown_recorded_ || forget_purge_active_) {
    return;
  }
  const uint64_t gen = write_generation_->load(std::memory_order_acquire);
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&MarkSessionStableOnWorker, store_, write_generation_, gen,
                     NowUnixMs()));
}

void BoringSessionRecoveryBridge::RecordCleanShutdownOnce() {
  snapshot_debounce_timer_.Stop();
  stability_timer_.Stop();
  if (clean_shutdown_recorded_ || forget_purge_active_ || !store_) {
    return;
  }
  clean_shutdown_recorded_ = true;
  const uint64_t gen = write_generation_->load(std::memory_order_acquire);
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&RecordCleanShutdownOnWorker, store_, write_generation_,
                     gen, NowUnixMs()));
}

void BoringSessionRecoveryBridge::CancelPendingWritesForForget() {
  forget_purge_active_ = true;
  snapshot_debounce_timer_.Stop();
  stability_timer_.Stop();
  // Bump generation so any already-queued worker snapshot save becomes a no-op
  // and cannot race PurgeForForgetSession().
  write_generation_->fetch_add(1, std::memory_order_acq_rel);
  picker_active_ = false;
  startup_result_.snapshot.windows.clear();
  latest_snapshot_.windows.clear();
}

void BoringSessionRecoveryBridge::ShutdownAndDetach() {
  if (shutting_down_) {
    return;
  }
  shutting_down_ = true;
  if (alive_guard_) {
    alive_guard_->store(false, std::memory_order_release);
  }
  RecordCleanShutdownOnce();
  app_terminating_subscription_ = {};
  browser_collection_observation_.Reset();
  TabStripModelObserver::StopObservingAll(this);
  profile_observation_.Reset();
  profile_ = nullptr;
}

void BoringSessionRecoveryBridge::OnProfileWillBeDestroyed(Profile* profile) {
  if (profile == profile_) {
    ShutdownAndDetach();
  }
}

void BoringSessionRecoveryBridge::OnBrowserCreated(
    BrowserWindowInterface* browser) {
  ObserveBrowser(browser);
}

void BoringSessionRecoveryBridge::OnBrowserClosed(
    BrowserWindowInterface* browser) {
  if (!browser) {
    return;
  }
  if (TabStripModel* model = browser->GetTabStripModel()) {
    model->RemoveObserver(this);
  }
}

void BoringSessionRecoveryBridge::OnTabStripModelChanged(
    TabStripModel* tab_strip_model,
    const TabStripModelChange& change,
    const TabStripSelectionChange& selection) {
  if (!tab_strip_model || tab_strip_model->closing_all()) {
    return;
  }
  if (change.type() != TabStripModelChange::kSelectionOnly) {
    ScheduleDebouncedSnapshot();
  }
}

void BoringSessionRecoveryBridge::OnTabChangedAt(tabs::TabInterface* tab,
                                                 TabChangeType change_type) {
  if (change_type == TabChangeType::kAll) {
    ScheduleDebouncedSnapshot();
  }
}

void BoringSessionRecoveryBridge::OnTabPinnedStateChanged(
    tabs::TabInterface* tab,
    int index) {
  ScheduleDebouncedSnapshot();
}

void BoringSessionRecoveryBridge::TabGroupedStateChanged(
    TabStripModel* tab_strip_model,
    std::optional<tab_groups::TabGroupId> old_group,
    std::optional<tab_groups::TabGroupId> new_group,
    tabs::TabInterface* tab,
    int index) {
  ScheduleDebouncedSnapshot();
}

void BoringSessionRecoveryBridge::OnTabStripModelDestroyed(
    TabStripModel* tab_strip_model) {
  if (tab_strip_model) {
    tab_strip_model->RemoveObserver(this);
  }
}

// GN-cycle-free Safe Restore Picker bridge functions declared in
// components/boring/protection/protection_ui.h:

SafeRestoreState GetSafeRestoreState(content::BrowserContext* context) {
  SafeRestoreState state;
  if (!context || context->IsOffTheRecord()) {
    return state;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || !profile->IsRegularProfile()) {
    return state;
  }
  state.available = true;
  BoringSessionRecoveryBridge* bridge =
      BoringSessionRecoveryBridge::FromProfile(profile);
  if (!bridge) {
    return state;
  }
  const session_guard::StartupRecoveryResult& startup =
      bridge->startup_result();
  state.picker_active = bridge->picker_active();
  state.crash_loop_detected = startup.decision.crash_loop_detected;
  state.used_previous_backup = startup.used_previous_backup;
  state.recent_crash_count = startup.decision.recent_crash_count;

  const session_guard::SessionSnapshot& source_snapshot =
      (bridge->picker_active() && !startup.snapshot.IsEmpty())
          ? startup.snapshot
          : bridge->latest_snapshot();
  state.captured_at_ms = source_snapshot.captured_at_ms;
  state.tabs = ExtractSafeRestoreTabs(source_snapshot);
  return state;
}

size_t RestoreSelectedSessionTabs(content::BrowserContext* context,
                                  const std::vector<std::string>& urls) {
  if (!context || context->IsOffTheRecord() || urls.empty()) {
    return 0;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || !profile->IsRegularProfile()) {
    return 0;
  }
  ProfileBrowserCollection* collection =
      ProfileBrowserCollection::GetForProfile(profile);
  BrowserWindowInterface* browser =
      collection ? collection->FindTabbedBrowser(/*match_original=*/false)
                 : nullptr;
  if (!browser) {
    return 0;
  }

  size_t opened = 0;
  for (const std::string& raw_url : urls) {
    if (opened >= kMaxTabsRestoredPerAction) {
      break;
    }
    const std::optional<std::string> clean_url =
        session_guard::SanitizeSessionUrl(raw_url);
    if (!clean_url) {
      continue;
    }
    const GURL gurl(*clean_url);
    if (!gurl.is_valid() || !gurl.SchemeIsHTTPOrHTTPS()) {
      continue;
    }
    browser->OpenGURL(gurl,
                      ui::mojom::WindowOpenDisposition::kNewBackgroundTab);
    ++opened;
  }

  if (BoringSessionRecoveryBridge* bridge =
          BoringSessionRecoveryBridge::FromProfile(profile)) {
    bridge->ClearPickerState();
  }
  return opened;
}

void DismissSafeRestorePicker(content::BrowserContext* context) {
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (BoringSessionRecoveryBridge* bridge =
          BoringSessionRecoveryBridge::FromProfile(profile)) {
    bridge->ClearPickerState();
  }
}

}  // namespace boring
