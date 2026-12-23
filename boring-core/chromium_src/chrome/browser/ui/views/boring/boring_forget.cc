// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_forget.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/barrier_callback.h"
#include "base/barrier_closure.h"
#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/functional/callback_helpers.h"
#include "base/logging.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/process/process.h"
#include "base/scoped_observation.h"
#include "base/supports_user_data.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/timer/timer.h"
#include "base/uuid.h"
#include "chrome/browser/browsing_data/chrome_browsing_data_remover_constants.h"
#include "chrome/browser/content_settings/host_content_settings_map_factory.h"
#include "chrome/browser/lifetime/application_lifetime_desktop.h"
#include "chrome/browser/profiles/keep_alive/profile_keep_alive_types.h"
#include "chrome/browser/profiles/keep_alive/scoped_profile_keep_alive.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/sessions/app_session_service.h"
#include "chrome/browser/sessions/app_session_service_factory.h"
#include "chrome/browser/sessions/session_service.h"
#include "chrome/browser/sessions/session_service_factory.h"
#include "chrome/browser/sessions/tab_restore_service_factory.h"
#include "chrome/browser/sync/data_type_store_service_factory.h"
#include "chrome/browser/tab_group_sync/tab_group_sync_service_factory.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_commands.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/views/boring/boring_session_recovery_bridge.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_service.h"
#include "components/boring/passport/registry_answers.h"
#include "components/boring/scam/lookalike_blocking_page.h"
#include "components/boring/scam/scam_service.h"
#include "components/boring/session_guard/session_recovery_store.h"
#include "components/constrained_window/constrained_window_views.h"
#include "components/content_settings/core/browser/content_settings_info.h"
#include "components/content_settings/core/browser/host_content_settings_map.h"
#include "components/content_settings/core/browser/permission_settings_registry.h"
#include "components/content_settings/core/browser/website_settings_info.h"
#include "components/content_settings/core/common/content_settings_pattern.h"
#include "components/keep_alive_registry/keep_alive_types.h"
#include "components/keep_alive_registry/scoped_keep_alive.h"
#include "components/saved_tab_groups/public/saved_tab_group.h"
#include "components/saved_tab_groups/public/saved_tab_group_tab.h"
#include "components/saved_tab_groups/public/tab_group_sync_service.h"
#include "components/sessions/core/tab_restore_service.h"
#include "components/sync/model/data_type_store_service.h"
#include "content/public/browser/browsing_data_filter_builder.h"
#include "content/public/browser/browsing_data_remover.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/reload_type.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/browser/web_contents.h"
#include "ui/base/base_window.h"
#include "ui/base/models/dialog_model.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "url/gurl.h"

namespace boring {

namespace {

namespace remover = chrome_browsing_data_remover;
using content::BrowsingDataRemover;

// Everything a site keeps about a visit: cookies and storage, and the
// cache.
constexpr uint64_t kSiteData =
    remover::DATA_TYPE_SITE_DATA | BrowsingDataRemover::DATA_TYPE_CACHE;
// Partition-scoped subset safe for non-default StoragePartition removals
// (Chromium 159 enforces !(remove_mask & ~DATA_TYPE_ON_STORAGE_PARTITION)).
constexpr uint64_t kContainerPartitionDataMask =
    kSiteData & BrowsingDataRemover::DATA_TYPE_ON_STORAGE_PARTITION;
// What the person browsed this session: the history too.
constexpr uint64_t kSessionData = kSiteData | remover::DATA_TYPE_HISTORY;
constexpr uint64_t kOrigins = BrowsingDataRemover::ORIGIN_TYPE_UNPROTECTED_WEB |
                              BrowsingDataRemover::ORIGIN_TYPE_PROTECTED_WEB;

// Collects StoragePartitionConfigs for every active non-default Cookie
// Container on `profile` so "Forget this site" and "Forget this session" never
// leave isolated container cookies/storage behind.
std::vector<content::StoragePartitionConfig>
CollectNonDefaultContainerPartitions(Profile* profile) {
  std::vector<content::StoragePartitionConfig> configs;
  if (!profile) {
    return configs;
  }
  containers::ContainerService* service =
      containers::ContainerService::GetForBrowserContext(profile);
  if (!service) {
    return configs;
  }
  for (const containers::Container& container : service->model().containers()) {
    if (container.is_default || container.id.empty() ||
        container.id == containers::kDefaultContainerId) {
      continue;
    }
    const content::StoragePartitionConfig config =
        service->BuildPartitionConfigForContainer(profile, container.id);
    if (!config.is_default()) {
      configs.push_back(config);
    }
  }
  return configs;
}

// One run of the browsing data remover. Keeps the profile and the
// browser alive until it is done, tells `done` and goes away. It owns
// itself, since nothing else outlives the dialog or the panel that
// started it.
class RemovalJob : public BrowsingDataRemover::Observer {
 public:
  RemovalJob(Profile* profile, base::OnceClosure done)
      : profile_keep_alive_(
            profile,
            ProfileKeepAliveOrigin::kClearingBrowsingData),
        done_(std::move(done)),
        remover_(profile->GetBrowsingDataRemover()) {
    observation_.Observe(remover_);
  }

  // `filter` is null to match every site.
  void Start(base::Time begin,
             uint64_t mask,
             std::unique_ptr<content::BrowsingDataFilterBuilder> filter) {
    if (filter) {
      remover_->RemoveWithFilterAndReply(begin, base::Time::Max(), mask,
                                         kOrigins, std::move(filter), this);
    } else {
      remover_->RemoveAndReply(begin, base::Time::Max(), mask, kOrigins, this);
    }
  }

 private:
  // content::BrowsingDataRemover::Observer:
  void OnBrowsingDataRemoverDone(uint64_t failed_data_types) override {
    VLOG(1) << "boring_forget: data removed, failed types " << failed_data_types;
    // The remover is still walking its observers, so the job goes once it
    // has finished.
    base::SingleThreadTaskRunner::GetCurrentDefault()->DeleteSoon(FROM_HERE,
                                                                  this);
    std::move(done_).Run();
  }

  ScopedProfileKeepAlive profile_keep_alive_;
  base::OnceClosure done_;
  raw_ptr<BrowsingDataRemover> remover_;
  base::ScopedObservation<BrowsingDataRemover, BrowsingDataRemover::Observer>
      observation_{this};
};

// What the person allowed or blocked for the page (camera, location,
// notifications and the rest of the permissions Chromium lists on its
// site settings page), as Chromium's own "clear site settings" walks
// them, but only the rules that name this site. A rule for every site
// is not about this one and stays.
void ResetPermissions(Profile* profile, const GURL& url) {
  HostContentSettingsMap* map =
      HostContentSettingsMapFactory::GetForProfile(profile);
  if (!map || !url.is_valid()) {
    return;
  }
  for (const content_settings::PermissionSettingsInfo* info :
       *content_settings::PermissionSettingsRegistry::GetInstance()) {
    map->ClearSettingsForOneTypeWithPredicate(
        info->website_settings_info()->type(),
        [&url](const ContentSettingPatternSource& setting) {
          return !setting.primary_pattern.MatchesAllHosts() &&
                 setting.primary_pattern.Matches(url);
        });
  }
}

void ReloadTab(base::WeakPtr<content::WebContents> tab) {
  if (tab) {
    tab->GetController().Reload(content::ReloadType::NORMAL,
                                /*check_for_repost=*/true);
  }
}

// How many windows of the profile are still open, an incognito window
// of it included.
size_t OpenWindows(Profile* profile) {
  size_t count = 0;
  GlobalBrowserCollection::GetInstance()->ForEach(
      [&](BrowserWindowInterface* browser) {
        if (browser->GetProfile()->GetOriginalProfile() ==
            profile->GetOriginalProfile()) {
          ++count;
        }
        return true;
      });
  return count;
}

// A saved tab group with no window open on it, and not one shared with other
// people (this browser has none).
bool IsClosedGroup(const tab_groups::SavedTabGroup& group) {
  return !group.local_group_id() && !group.is_shared_tab_group();
}

// Not on disk when the browser started.
bool IsTabOfThisSession(const tab_groups::SavedTabGroupTab& tab) {
  return tab.loaded_url().is_empty();
}

// Puts the saved tab groups back to what they were when the browser started.
// Chromium saves every tab group by itself, with the addresses of its tabs,
// and the Shelf (and the bookmarks bar, if groups are turned on there) lists
// it after its window is gone. A tab saved in this session goes, and a group
// with nothing else in it goes with it. A tab from before that went somewhere
// else gets its old address back. Groups keep the order they are in. Groups
// deleted in this session stay deleted.
void ForgetSavedGroups(Profile* profile) {
  tab_groups::TabGroupSyncService* service =
      tab_groups::TabGroupSyncServiceFactory::GetForProfile(profile);
  if (!service) {
    return;
  }
  for (const tab_groups::SavedTabGroup& group : service->GetAllGroups()) {
    if (IsClosedGroup(group) &&
        std::ranges::all_of(group.saved_tabs(), &IsTabOfThisSession)) {
      service->RemoveGroup(group.saved_guid());
    }
  }
  // Asked again, for the order the groups that are left have now.
  std::vector<tab_groups::SavedTabGroup> groups = service->GetAllGroups();
  for (size_t i = 0; i < groups.size(); ++i) {
    tab_groups::SavedTabGroup& group = groups[i];
    if (!IsClosedGroup(group)) {
      continue;
    }
    std::vector<base::Uuid> new_tabs;
    bool moved = false;
    for (tab_groups::SavedTabGroupTab& tab : group.saved_tabs()) {
      if (IsTabOfThisSession(tab)) {
        new_tabs.push_back(tab.saved_tab_guid());
      } else if (tab.url() != tab.loaded_url() ||
                 tab.title() != tab.loaded_title()) {
        tab.SetURL(tab.loaded_url());
        tab.SetTitle(tab.loaded_title());
        tab.SetFavicon(std::nullopt);
        tab.SetRedirectURLChain({});
        moved = true;
      }
    }
    if (!moved && new_tabs.empty()) {
      continue;
    }
    for (const base::Uuid& id : new_tabs) {
      group.RemoveTabLocally(id);
    }
    // The service has no calls to change the tabs of a closed group, so it is
    // taken out and put back.
    service->RemoveGroup(group.saved_guid());
    service->AddGroup(group);
    // That loses the place of a pinned group: taking one out renumbers the
    // others and makes them newer, so the same number puts it behind them. It
    // goes back to its neighbour, and this also saves the numbers of them all.
    // Groups that are not pinned have no place, they are sorted by time.
    if (!group.is_pinned()) {
      continue;
    }
    if (i > 0) {
      service->ReorderGroupAfter(group.saved_guid(),
                                 groups[i - 1].saved_guid());
    } else if (groups.size() > 1) {
      service->ReorderGroupBefore(group.saved_guid(), groups[1].saved_guid());
    }
  }
}

// Throws away what is kept of the windows that just closed, in memory and on
// disk: the last session, the recently closed list, the app windows and the
// tab groups. Then runs `done` with whether every file that held it is gone.
//
// A window opened while none is open counts as a fresh start, and by default
// a start continues where the last session ended, so without this the old
// tabs come straight back, and Ctrl+Shift+T would still reopen them. Closing
// every window of a profile shuts its session services down, which saves the
// windows as the last session. That is what a new service reads next, so new
// ones are made now, for the session restore variant of the lookup. Each
// deletes its files where it writes them, on its own sequence, so nothing is
// deleted under an open file.
void DeleteSavedTabs(Profile* profile, base::OnceCallback<void(bool)> done) {
  const auto deleted = base::BarrierCallback<bool>(
      4, base::BindOnce(
             [](base::OnceCallback<void(bool)> done, std::vector<bool> all) {
               std::move(done).Run(std::ranges::find(all, false) == all.end());
             },
             std::move(done)));

  // A service there is none of (a guest window) has no files either.
  if (SessionService* session_service =
          SessionServiceFactory::GetForProfileForSessionRestore(profile)) {
    session_service->DeleteAllButCurrentFiles(deleted);
  } else {
    VLOG(1) << "boring_forget: no session service";
    deleted.Run(true);
  }
  if (AppSessionService* app_service =
          AppSessionServiceFactory::GetForProfileForSessionRestore(profile)) {
    app_service->DeleteAllButCurrentFiles(deleted);
  } else {
    deleted.Run(true);
  }
  if (sessions::TabRestoreService* tab_restore =
          TabRestoreServiceFactory::GetForProfile(profile)) {
    const size_t before = tab_restore->entries().size();
    tab_restore->ClearEntriesAndFiles(deleted);
    VLOG(1) << "boring_forget: recently closed entries were " << before
            << ", now " << tab_restore->entries().size();
  } else {
    deleted.Run(true);
  }
  ForgetSavedGroups(profile);
  if (syncer::DataTypeStoreService* store =
          DataTypeStoreServiceFactory::GetForProfile(profile)) {
    store->EraseDeletedData(deleted);
  } else {
    deleted.Run(true);
  }
}

// Unconditionally zero-overwrites and deletes Boring's rolling crash-safe
// session backup files (boring_session_backup.json, .prev.json, .corrupt.bak,
// crash-state marker, and any orphaned temp files) on a blocking worker thread.
bool PurgeSessionRecoveryBackupsOnWorker(base::FilePath profile_path) {
  const std::string profile_dir_utf8 = profile_path.AsUTF8Unsafe();
  if (profile_dir_utf8.empty()) {
    return false;
  }
  boring::session_guard::SessionRecoveryStore store(profile_dir_utf8);
  const boring::session_guard::PurgeResult result =
      store.PurgeForForgetSession();
  if (!result.ok) {
    LOG(ERROR) << "boring_forget: failed to purge session recovery backups ("
               << result.failed_paths.size() << " failed)";
  }
  return result.ok;
}

void PurgeSessionRecoveryBackups(Profile* profile,
                                 base::OnceCallback<void(bool)> done) {
  // Cancel any pending debounced snapshot write and sequence the purge on the
  // bridge's own I/O task runner so any already-started SaveSnapshot() finishes
  // strictly before PurgeForForgetSession() touches the backup files.
  scoped_refptr<base::SequencedTaskRunner> io_task_runner =
      BoringSessionRecoveryBridge::CancelPendingWritesForForgetSession(profile);
  const base::FilePath profile_path = profile->GetPath();
  if (profile_path.empty()) {
    std::move(done).Run(true);
    return;
  }
  const bool posted =
      io_task_runner
          ? io_task_runner->PostTaskAndReplyWithResult(
                FROM_HERE,
                base::BindOnce(&PurgeSessionRecoveryBackupsOnWorker,
                               profile_path),
                std::move(done))
          : base::ThreadPool::PostTaskAndReplyWithResult(
                FROM_HERE,
                {base::MayBlock(), base::TaskPriority::USER_BLOCKING,
                 base::TaskShutdownBehavior::BLOCK_SHUTDOWN},
                base::BindOnce(&PurgeSessionRecoveryBackupsOnWorker,
                               profile_path),
                std::move(done));
  if (!posted) {
    LOG(ERROR) << "boring_forget: could not schedule session backup purge";
  }
}

// On the profile while a SessionJob runs for it: its address is the key.
const int kSessionJobKey = 0;

// The steps of "Forget this session", in the order they have to happen:
// the windows go first so nothing writes history or storage again while it
// is being deleted, then the saved tabs, then the data, then one new tab.
// Holds the browser open meanwhile, because with no window left it would
// quit.
//
// The saved tabs go before the data because they bring everything else back:
// stopped halfway (a crash, the power), the next start has some of the
// history left but does not open the forgotten tabs again.
class SessionJob {
 public:
  // Starts one, unless one is running for the profile: Forget can be pressed
  // in the dialogs of two windows.
  static void Run(Profile* profile) {
    if (profile->GetUserData(&kSessionJobKey)) {
      VLOG(1) << "boring_forget: already running";
      return;
    }
    // Owns itself.
    (new SessionJob(profile))->Start();
  }

 private:
  explicit SessionJob(Profile* profile)
      : profile_(profile),
        keep_alive_(KeepAliveOrigin::BROWSER,
                    KeepAliveRestartOption::DISABLED),
        profile_keep_alive_(profile,
                            ProfileKeepAliveOrigin::kClearingBrowsingData) {
    profile_->SetUserData(&kSessionJobKey,
                          std::make_unique<base::SupportsUserData::Data>());
  }

  ~SessionJob() { profile_->RemoveUserData(&kSessionJobKey); }

  void Start() {
    chrome::CloseAllBrowsersWithProfile(
        profile_, /*skip_beforeunload=*/true,
        base::BindRepeating(&SessionJob::OnClosed, weak_factory_.GetWeakPtr()),
        base::BindRepeating(&SessionJob::OnAborted,
                            weak_factory_.GetWeakPtr()));
  }

  // Every window agreed to close. They are only asked to, right after this
  // returns, so look until they are gone.
  void OnClosed(const base::FilePath& profile_dir) {
    VLOG(1) << "boring_forget: windows agreed to close, open "
            << OpenWindows(profile_) << ", first call " << !closed_;
    if (!closed_) {
      closed_ = true;
      WaitForWindows(kWindowChecks);
    }
  }

  void OnAborted(const base::FilePath& profile_dir) {
    VLOG(1) << "boring_forget: closing the windows was stopped";
    delete this;
  }

  void WaitForWindows(int checks_left) {
    if (OpenWindows(profile_) > 0 && checks_left > 0) {
      base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
          FROM_HERE,
          base::BindOnce(&SessionJob::WaitForWindows,
                         weak_factory_.GetWeakPtr(), checks_left - 1),
          kWindowCheckEvery);
      return;
    }
    VLOG(1) << "boring_forget: deleting, windows still open "
            << OpenWindows(profile_) << ", checks left " << checks_left;
    if (OpenWindows(profile_) > 0) {
      // New session services would take these windows up as the new session.
      // OnRemoved() deletes the saved tabs.
      RemoveData();
      return;
    }
    DeleteSavedTabsThen(base::BindOnce(
        [](SessionJob* job, bool deleted) { job->RemoveData(); },
        base::Unretained(this)));
  }

  // Runs `next` once the saved tabs are deleted, could not be, or took too
  // long, with whether they are. The browser has no window meanwhile, so it
  // never waits for good.
  void DeleteSavedTabsThen(base::OnceCallback<void(bool)> next) {
    next_ = std::move(next);
    delete_timer_.Start(FROM_HERE, kDeleteTimeout,
                        base::BindOnce(&SessionJob::OnSavedTabsDeleted,
                                       base::Unretained(this), false));
    const auto all_done = base::BarrierCallback<bool>(
        2, base::BindOnce(
               [](base::WeakPtr<SessionJob> job, std::vector<bool> results) {
                 if (job) {
                   job->OnSavedTabsDeleted(
                       std::ranges::find(results, false) == results.end());
                 }
               },
               delete_weak_factory_.GetWeakPtr()));
    DeleteSavedTabs(profile_, all_done);
    PurgeSessionRecoveryBackups(profile_, all_done);
  }

  void OnSavedTabsDeleted(bool deleted) {
    VLOG(1) << "boring_forget: saved tabs deleted from disk " << deleted;
    delete_timer_.Stop();
    // An answer after the time is up is not for the next step.
    delete_weak_factory_.InvalidateWeakPtrs();
    std::move(next_).Run(deleted);
  }

  void RemoveData() {
    // Since the browser started, as far as the process says. If it does
    // not say, the time stays null, which deletes from the beginning:
    // all of it, the conservative reading of "forget".
    base::Time since;
    const base::Process self = base::Process::Current();
    if (self.IsValid()) {
      since = self.CreationTime();
    }
    const std::vector<content::StoragePartitionConfig> container_configs =
        CollectNonDefaultContainerPartitions(profile_);
    base::RepeatingClosure on_removed = base::BarrierClosure(
        1 + container_configs.size(),
        base::BindOnce(&SessionJob::OnRemoved, weak_factory_.GetWeakPtr()));
    // Owns itself, see RemovalJob.
    (new RemovalJob(profile_, on_removed))->Start(since, kSessionData, nullptr);
    for (const content::StoragePartitionConfig& config : container_configs) {
      auto container_filter = content::BrowsingDataFilterBuilder::Create(
          content::BrowsingDataFilterBuilder::Mode::kPreserve);
      container_filter->SetStoragePartitionConfig(config);
      (new RemovalJob(profile_, on_removed))
          ->Start(since, kContainerPartitionDataMask,
                  std::move(container_filter));
    }
  }

  void OnRemoved() {
    // Once more, for what came after the first time: deleting the history
    // writes the recently closed list again, and a window that was slow to
    // close is in it. A file that was held by another program gets a second
    // chance too.
    DeleteSavedTabsThen(
        base::BindOnce(&SessionJob::OpenWindow, base::Unretained(this)));
  }

  void OpenWindow(bool deleted) {
    if (!deleted) {
      LOG(ERROR) << "boring_forget: not every file with the addresses of this "
                    "session could be deleted";
    }
    VLOG(1) << "boring_forget: opening the new window, open now "
            << OpenWindows(profile_);
    chrome::NewEmptyWindow(profile_, /*should_trigger_session_restore=*/false);
    delete this;
  }

  // Ten seconds, which is far more than closing windows takes. Looked at
  // often: between the last window closing and the saved tabs going, a link
  // opened by another program would bring the old tabs back.
  static constexpr base::TimeDelta kWindowCheckEvery = base::Milliseconds(10);
  static constexpr int kWindowChecks = 1000;
  // Deleting a handful of small files.
  static constexpr base::TimeDelta kDeleteTimeout = base::Seconds(10);

  const raw_ptr<Profile> profile_;
  bool closed_ = false;
  base::OnceCallback<void(bool)> next_;
  base::OneShotTimer delete_timer_;
  ScopedKeepAlive keep_alive_;
  ScopedProfileKeepAlive profile_keep_alive_;
  base::WeakPtrFactory<SessionJob> weak_factory_{this};
  base::WeakPtrFactory<SessionJob> delete_weak_factory_{this};
};

}  // namespace

void ForgetSite(Profile* profile,
                const std::string& site,
                const GURL& url,
                base::WeakPtr<content::WebContents> tab) {
  if (site.empty()) {
    return;
  }
  ResetPermissions(profile, url);
  // A remembered "Continue anyway" on the look-alike warning goes too.
  ForgetLookalike(profile, site);
  // And so does a "Continue anyway" on the scam warning, kept until restart.
  ScamService::GetInstance()->ForgetSiteForSession(profile, site);
  // And what its registry answered, if the person asked it.
  passport::RegistryAnswers::Get(profile)->Forget(site);
  const std::vector<content::StoragePartitionConfig> container_configs =
      CollectNonDefaultContainerPartitions(profile);
  base::RepeatingClosure on_done = base::BarrierClosure(
      1 + container_configs.size(),
      base::BindOnce(&ReloadTab, std::move(tab)));

  auto filter = content::BrowsingDataFilterBuilder::Create(
      content::BrowsingDataFilterBuilder::Mode::kDelete);
  filter->AddRegisterableDomain(site);
  // Owns itself, see RemovalJob.
  (new RemovalJob(profile, on_done))
      ->Start(base::Time(), kSiteData, std::move(filter));
  for (const content::StoragePartitionConfig& config : container_configs) {
    auto container_filter = content::BrowsingDataFilterBuilder::Create(
        content::BrowsingDataFilterBuilder::Mode::kDelete);
    container_filter->AddRegisterableDomain(site);
    container_filter->SetStoragePartitionConfig(config);
    (new RemovalJob(profile, on_done))
        ->Start(base::Time(), kContainerPartitionDataMask,
                std::move(container_filter));
  }
}

void ShowForgetSessionDialog(BrowserWindowInterface* browser) {
  // The original profile: from an incognito window too, the question is
  // about the person's browsing, and the window that is left is a plain one.
  Profile* profile = browser->GetProfile()->GetOriginalProfile();
  auto accept = base::BindOnce(
      [](base::WeakPtr<Profile> weak_profile) {
        if (Profile* p = weak_profile.get()) {
          SessionJob::Run(p);
        }
      },
      profile->GetWeakPtr());
  auto model =
      ui::DialogModel::Builder()
          .SetTitle(u"Forget this session?")
          .AddParagraph(ui::DialogModelLabel(
              u"This closes every tab and window and clears the history, "
              u"tab groups, cookies, site data and cache from this session. "
              u"Bookmarks, passwords and sign-ins from before this session "
              u"stay."))
          .AddOkButton(std::move(accept),
                       ui::DialogModel::Button::Params().SetLabel(u"Forget"))
          .AddCancelButton(
              base::DoNothing(),
              ui::DialogModel::Button::Params().SetLabel(u"Cancel"))
          // Enter keeps everything; deleting takes a deliberate choice.
          .OverrideDefaultButton(ui::mojom::DialogButton::kCancel)
          .Build();
  constrained_window::ShowBrowserModal(
      std::move(model), browser->GetWindow()->GetNativeWindow());
}

}  // namespace boring
