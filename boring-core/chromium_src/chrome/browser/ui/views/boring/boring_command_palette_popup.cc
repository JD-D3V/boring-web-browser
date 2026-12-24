// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_command_palette_popup.h"

#include <algorithm>
#include <map>
#include <utility>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/no_destructor.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "chrome/app/chrome_command_ids.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/bookmarks/bookmark_model_factory.h"
#include "chrome/browser/download/download_prefs.h"
#include "chrome/browser/history/history_service_factory.h"
#include "chrome/browser/media/webrtc/media_capture_devices_dispatcher.h"
#include "chrome/browser/media/webrtc/media_stream_capture_indicator.h"
#include "chrome/browser/performance_manager/mechanisms/page_discarder.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/reader_mode/tab_utils.h"
#include "chrome/browser/resource_coordinator/lifecycle_unit_state.mojom.h"
#include "chrome/browser/ui/browser_commands.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/navigator/browser_navigator.h"
#include "chrome/browser/ui/navigator/browser_navigator_params.h"
#include "chrome/browser/ui/performance_controls/tab_resource_usage_tab_helper.h"
#include "chrome/browser/ui/tabs/tab_enums.h"
#include "chrome/browser/ui/tabs/tab_group_model.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/tabs/tab_strip_user_gesture_details.h"
#include "chrome/browser/ui/views/boring/boring_earlier_tabs_service.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "chrome/browser/ui/views/frame/browser_view.h"
#include "chrome/browser/ui/views/location_bar/location_bar_view.h"
#include "chrome/browser/ui/views/toolbar/toolbar_view.h"
#include "chrome/common/chrome_isolated_world_ids.h"
#include "components/bookmarks/browser/bookmark_model.h"
#include "components/bookmarks/browser/bookmark_node.h"
#include "components/bookmarks/browser/bookmark_utils.h"
#include "components/boring/command_palette/panic_lockdown.h"
#include "components/boring/command_palette/tab_cleanup_planner.h"
#include "components/boring/command_palette/tab_group_planner.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_partition_router.h"
#include "components/boring/containers/container_service.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/boring/media/media_hub_controller.h"
#include "components/boring/reader/reader_scroll_keeper.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/screenshot/screenshot_service.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "components/boring/session_guard/session_snapshot.h"
#include "components/boring/translate/translate_tab_helper.h"
#include "components/boring/workspaces/workspace_controller.h"
#include "components/history/core/browser/history_service.h"
#include "components/history/core/browser/history_types.h"
#include "components/keyed_service/core/service_access_type.h"
#include "components/performance_manager/public/decorators/page_live_state_decorator.h"
#include "components/performance_manager/public/graph/page_node.h"
#include "components/performance_manager/public/performance_manager.h"
#include "components/performance_manager/public/user_tuning/prefs.h"
#include "components/prefs/pref_service.h"
#include "components/sessions/core/session_id.h"
#include "components/split_tabs/split_tab_visual_data.h"
#include "components/tab_groups/tab_group_color.h"
#include "components/tab_groups/tab_group_id.h"
#include "components/tab_groups/tab_group_visual_data.h"
#include "components/tabs/public/split_tab_data.h"
#include "components/tabs/public/tab_interface.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/site_instance.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/browser/web_contents.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/base_window.h"
#include "ui/base/clipboard/clipboard.h"
#include "ui/base/clipboard/scoped_clipboard_writer.h"
#include "ui/base/data_transfer_policy/data_transfer_endpoint.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/models/image_model.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/page_transition_types.h"
#include "ui/base/window_open_disposition.h"
#include "ui/color/color_provider.h"
#include "ui/events/event.h"
#include "ui/events/keycodes/keyboard_codes.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/range/range.h"
#include "ui/gfx/vector_icon_types.h"
#include "ui/native_theme/native_theme.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/controls/button/button.h"
#include "ui/views/controls/focus_ring.h"
#include "ui/views/controls/highlight_path_generator.h"
#include "ui/views/controls/image_view.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/scroll_view.h"
#include "ui/views/controls/separator.h"
#include "ui/views/controls/textfield/textfield.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view.h"
#include "url/gurl.h"

namespace {

namespace cp = boring::command_palette;
namespace sg = boring::session_guard;

void* CreateSharedNamedSessionsIoTaskRunner() {
  return new scoped_refptr<base::SequencedTaskRunner>(
      base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN}));
}

scoped_refptr<base::SequencedTaskRunner> NamedSessionsIoTaskRunner() {
  auto* holder = static_cast<scoped_refptr<base::SequencedTaskRunner>*>(
      sg::GetOrInitSharedNamedSessionsRunnerSlot(
          &CreateSharedNamedSessionsIoTaskRunner));
  return *holder;
}

bool IsRegularNamedSessionProfile(const Profile* profile) {
  return profile && !profile->IsOffTheRecord() && !profile->IsGuestSession() &&
         profile->IsRegularProfile();
}

bool IsCapturableNormalWindow(const BrowserWindowInterface* candidate) {
  if (!candidate || candidate->IsDeleteScheduled()) {
    return false;
  }
  const auto window_type = candidate->GetType();
  if (window_type == BrowserWindowInterface::TYPE_DEVTOOLS ||
      window_type == BrowserWindowInterface::TYPE_POPUP ||
      window_type == BrowserWindowInterface::TYPE_APP_POPUP) {
    return false;
  }
  return window_type == BrowserWindowInterface::TYPE_NORMAL;
}

sg::NamedSessionsLoadResult LoadNamedSessionsOnWorker(
    std::string profile_dir_utf8,
    std::shared_ptr<std::atomic<bool>> alive_guard) {
  sg::NamedSessionsLoadResult result;
  if (!alive_guard || !alive_guard->load(std::memory_order_acquire) ||
      profile_dir_utf8.empty()) {
    result.status = sg::NamedSessionsStatus::kOffTheRecordRefused;
    return result;
  }
  sg::NamedSessionsStore store(std::move(profile_dir_utf8),
                               /*is_off_the_record=*/false);
  return store.Load();
}

void SaveNamedSessionOnWorker(std::string profile_dir_utf8,
                              std::string name,
                              sg::SessionSnapshot snapshot,
                              int64_t now_ms) {
  if (profile_dir_utf8.empty() || snapshot.IsEmpty()) {
    return;
  }
  (void)sg::SaveSessionToDiskAtomic(profile_dir_utf8, name, snapshot, now_ms,
                                    /*is_off_the_record=*/false);
}

void DeleteNamedSessionOnWorker(std::string profile_dir_utf8,
                                std::string session_id) {
  if (profile_dir_utf8.empty() || session_id.empty()) {
    return;
  }
  (void)sg::DeleteSessionFromDiskAtomic(profile_dir_utf8, session_id,
                                        /*is_off_the_record=*/false);
}

sg::SessionSnapshot CaptureAllNormalWindowsForProfile(Profile* profile,
                                                      int64_t now_ms) {
  if (!IsRegularNamedSessionProfile(profile)) {
    return {};
  }
  GlobalBrowserCollection* collection = GlobalBrowserCollection::GetInstance();
  if (!collection) {
    return {};
  }

  sg::SessionSnapshot snapshot;
  snapshot.schema_version = sg::kSnapshotSchemaVersion;
  snapshot.captured_at_ms = now_ms;
  snapshot.active_window_index = 0;

  uint64_t fallback_window_id = 1;
  size_t captured_tabs = 0;

  collection->ForEach(
      [&](BrowserWindowInterface* candidate) {
        if (snapshot.windows.size() >= sg::kMaxNamedSessionWindows ||
            captured_tabs >= sg::kMaxNamedSessionTabs) {
          return false;
        }
        if (!IsCapturableNormalWindow(candidate)) {
          return true;
        }
        Profile* candidate_profile = candidate->GetProfile();
        if (!IsRegularNamedSessionProfile(candidate_profile) ||
            candidate_profile != profile ||
            candidate_profile->GetOriginalProfile() !=
                profile->GetOriginalProfile()) {
          return true;
        }
        TabStripModel* strip = candidate->GetTabStripModel();
        if (!strip || strip->empty() || strip->closing_all()) {
          return true;
        }

        sg::SessionWindow win;
        const SessionID::id_type raw_id = candidate->GetSessionID().id();
        win.window_id =
            raw_id > 0 ? static_cast<uint64_t>(raw_id) : fallback_window_id++;
        win.is_incognito = false;

        const int active_index = strip->active_index();
        size_t mapped_active_index = 0;
        for (int i = 0;
             i < strip->count() && captured_tabs < sg::kMaxNamedSessionTabs;
             ++i) {
          content::WebContents* wc = strip->GetWebContentsAt(i);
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
              sg::SanitizeSessionUrl(raw_url.spec());
          if (!clean_url.has_value()) {
            continue;
          }
          if (i == active_index) {
            mapped_active_index = win.tabs.size();
          }
          sg::SessionTab tab;
          tab.url = *clean_url;
          tab.title = base::UTF16ToUTF8(wc->GetTitle());
          tab.pinned = strip->IsTabPinned(i);
          if (const std::optional<tab_groups::TabGroupId> group =
                  strip->GetTabGroupForTab(i)) {
            tab.tab_group_id = group->ToString();
          }
          tab.last_active_ms = now_ms;
          win.tabs.push_back(std::move(tab));
          ++captured_tabs;
        }

        if (!win.tabs.empty()) {
          win.active_tab_index =
              std::min(mapped_active_index, win.tabs.size() - 1);
          if (candidate->GetWindow() && candidate->GetWindow()->IsActive()) {
            snapshot.active_window_index = snapshot.windows.size();
          }
          snapshot.windows.push_back(std::move(win));
        }
        return true;
      },
      BrowserCollection::Order::kActivation);

  return sg::SanitizeNamedSessionSnapshot(snapshot);
}

size_t RestoreNamedSessionIntoNewWindows(Profile* profile,
                                         const sg::NamedSession& session) {
  if (!IsRegularNamedSessionProfile(profile)) {
    return 0;
  }

  const sg::SessionSnapshot clean =
      sg::SanitizeNamedSessionSnapshot(session.snapshot);
  if (clean.IsEmpty()) {
    return 0;
  }

  size_t restored_windows = 0;
  size_t restored_tabs = 0;
  BrowserWindowInterface* active_restored_browser = nullptr;

  for (size_t wi = 0; wi < clean.windows.size(); ++wi) {
    if (restored_windows >= sg::kMaxNamedSessionWindows ||
        restored_tabs >= sg::kMaxNamedSessionTabs) {
      break;
    }
    const sg::SessionWindow& win = clean.windows[wi];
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
         restored_tabs + valid_tabs.size() < sg::kMaxNamedSessionTabs;
         ++ti) {
      const sg::SessionTab& tab = win.tabs[ti];
      const std::optional<std::string> clean_url =
          sg::SanitizeSessionUrl(tab.url);
      if (!clean_url.has_value()) {
        continue;
      }
      const GURL gurl(*clean_url);
      if (!gurl.is_valid() || !gurl.SchemeIsHTTPOrHTTPS() ||
          gurl.has_username() || gurl.has_password()) {
        continue;
      }
      valid_tabs.push_back({gurl, tab.pinned, ti == win.active_tab_index});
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
      if (restored_tabs >= sg::kMaxNamedSessionTabs) {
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

std::map<BrowserWindowInterface*, std::unique_ptr<BoringCommandPalettePopup>>&
LivePalettes() {
  static base::NoDestructor<
      std::map<BrowserWindowInterface*,
               std::unique_ptr<BoringCommandPalettePopup>>>
      palettes;
  return *palettes;
}

uint64_t NextPaletteInstanceId() {
  static uint64_t next_id = 1;
  return next_id++;
}

boring::screenshot::CaptureRequest BuildScreenshotRequest(
    Profile* profile,
    boring::screenshot::CaptureMode mode) {
  boring::screenshot::CaptureRequest request;
  request.mode = mode;
  if (profile && !profile->IsOffTheRecord()) {
    if (DownloadPrefs* download_prefs =
            DownloadPrefs::FromBrowserContext(profile)) {
      const base::FilePath dir = download_prefs->DownloadPath();
      if (!dir.empty()) {
        request.output_directory = dir;
        request.destination =
            boring::screenshot::CaptureDestination::kClipboardAndSavePng;
        return request;
      }
    }
  }
  request.destination = boring::screenshot::CaptureDestination::kClipboard;
  return request;
}

void LaunchScreenshotForContents(base::WeakPtr<content::WebContents> contents,
                                 bool interactive_region) {
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  Profile* profile = Profile::FromBrowserContext(contents->GetBrowserContext());
  boring::screenshot::ScreenshotService::CreateForWebContents(contents.get());
  boring::screenshot::ScreenshotService* service =
      boring::screenshot::ScreenshotService::FromWebContents(contents.get());
  if (!service) {
    return;
  }
  if (interactive_region) {
    service->StartInteractiveRegionCapture(
        BuildScreenshotRequest(profile,
                               boring::screenshot::CaptureMode::kRegion),
        base::DoNothing());
  } else {
    service->Capture(
        BuildScreenshotRequest(profile,
                               boring::screenshot::CaptureMode::kFullPage),
        base::DoNothing());
  }
}

void LaunchReaderModeForContents(content::WebContents* contents) {
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  if (!contents->GetLastCommittedURL().SchemeIsHTTPOrHTTPS()) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive()) {
    DistillCurrentPageAndViewIfSuccessful(contents, base::DoNothing());
    return;
  }
  base::WeakPtr<content::WebContents> weak_contents = contents->GetWeakPtr();
  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(std::string(boring::kReaderAnchorScript)),
      base::BindOnce(
          [](base::WeakPtr<content::WebContents> wc, base::Value result) {
            if (!wc || wc->IsBeingDestroyed()) {
              return;
            }
            boring::ReaderScrollKeeper::Remember(wc.get(), result);
            DistillCurrentPageAndViewIfSuccessful(wc.get(), base::DoNothing());
          },
          weak_contents),
      ISOLATED_WORLD_ID_CHROME_INTERNAL);
}

constexpr int kPopupWidth = 560;
constexpr int kPopupMargin = 10;
constexpr int kMaxResultsHeight = 360;
constexpr int kRowIconSize = 15;
constexpr int kSearchIconSize = 16;
constexpr int kPageJumpStep = 5;
constexpr size_t kMaxIndexedBookmarks = 512;
constexpr int kMaxHistoryResults = 20;
constexpr int kHistorySearchDays = 90;
constexpr base::TimeDelta kHistoryQueryDebounce = base::Milliseconds(80);
constexpr size_t kMinHistoryQueryLength = 2;
// Matches display::kInvalidDisplayId (-1) so ForSecurityDropFullscreen drops
// fullscreen across all displays without adding an extra //ui/display dep.
constexpr int64_t kDropFullscreenAllDisplays = -1;

uint32_t ReadSafetyGpoLockFlags(const PrefService* prefs) {
  if (!prefs) {
    return cp::kGpoLockNone;
  }
  uint32_t mask = cp::kGpoLockNone;
  auto check = [&](const char* pref_name, uint32_t flag) {
    if (prefs->FindPreference(pref_name) &&
        prefs->IsManagedPreference(pref_name)) {
      mask |= flag;
    }
  };
  check(boring::prefs::kStopTakeovers, cp::kGpoLockStopTakeovers);
  check(boring::prefs::kWarnScamTricks, cp::kGpoLockWarnScamTricks);
  check(boring::prefs::kNoScamBypass, cp::kGpoLockNoScamBypass);
  check(boring::kHttpsOnlyModeEnabledPref, cp::kGpoLockHttpsOnlyMode);
  check(boring::prefs::kHideSponsoredResults,
        cp::kGpoLockHideSponsoredResults);
  check(boring::prefs::kSkipRedirects, cp::kGpoLockSkipRedirects);
  check(boring::prefs::kFingerprintNoise, cp::kGpoLockFingerprintNoise);
  check(boring::prefs::kStripTrackingParams, cp::kGpoLockStripTrackingParams);
  check(boring::prefs::kBoringBlockCookieBanners,
        cp::kGpoLockBlockCookieBanners);
  check(boring::prefs::kBoringBlockingLevel, cp::kGpoLockBlockingLevel);
  check(boring::prefs::kListUpdates, cp::kGpoLockListUpdates);
  return mask;
}

cp::ProtectionSwitchState ReadProtectionSwitch(const PrefService* prefs,
                                               const char* pref_name,
                                               bool fallback_value) {
  cp::ProtectionSwitchState state;
  if (!prefs || !prefs->FindPreference(pref_name)) {
    state.enabled = fallback_value;
    state.gpo_locked = false;
    return state;
  }
  state.enabled = prefs->GetBoolean(pref_name);
  state.gpo_locked = prefs->IsManagedPreference(pref_name);
  return state;
}

cp::FamilySafetyAuditInput BuildBaseFamilySafetyAuditInput(Profile* profile) {
  cp::FamilySafetyAuditInput input;
  const bool is_otr =
      !profile || profile->IsOffTheRecord() || profile->IsGuestSession();
  input.is_otr = is_otr;
  input.generated_at_utc_sec =
      base::Time::Now().InMillisecondsSinceUnixEpoch() / 1000;
  input.safety_log_available = !is_otr;

  const PrefService* prefs = profile ? profile->GetPrefs() : nullptr;
  input.stop_takeovers =
      ReadProtectionSwitch(prefs, boring::prefs::kStopTakeovers, true);
  input.warn_scam_tricks =
      ReadProtectionSwitch(prefs, boring::prefs::kWarnScamTricks, true);
  input.no_scam_bypass =
      ReadProtectionSwitch(prefs, boring::prefs::kNoScamBypass, false);
  input.https_only_mode =
      ReadProtectionSwitch(prefs, boring::kHttpsOnlyModeEnabledPref, false);
  input.hide_sponsored_results =
      ReadProtectionSwitch(prefs, boring::prefs::kHideSponsoredResults, true);
  input.skip_redirects =
      ReadProtectionSwitch(prefs, boring::prefs::kSkipRedirects, true);
  input.strip_tracking_params =
      ReadProtectionSwitch(prefs, boring::prefs::kStripTrackingParams, true);
  input.fingerprint_noise =
      ReadProtectionSwitch(prefs, boring::prefs::kFingerprintNoise, true);
  input.block_cookie_banners = ReadProtectionSwitch(
      prefs, boring::prefs::kBoringBlockCookieBanners, true);
  input.list_updates =
      ReadProtectionSwitch(prefs, boring::prefs::kListUpdates, true);

  if (prefs && prefs->FindPreference(boring::prefs::kBoringBlockingLevel)) {
    input.aggressive_blocking =
        prefs->GetInteger(boring::prefs::kBoringBlockingLevel) > 0;
    input.blocking_level_gpo_locked =
        prefs->IsManagedPreference(boring::prefs::kBoringBlockingLevel);
  }
  return input;
}

cp::FamilySafetyAuditInput EnrichFamilySafetyAuditOnWorker(
    std::string profile_dir_utf8,
    cp::FamilySafetyAuditInput input) {
  if (input.is_otr || profile_dir_utf8.empty()) {
    input.safety_log_available = false;
    input.safety_event_counts.clear();
    return input;
  }

  const boring::FamilySafeSnapshotStore fsm_store(profile_dir_utf8,
                                                  /*is_off_the_record=*/false);
  const boring::FamilySafeLoadResult fsm_loaded = fsm_store.Load();
  if (fsm_loaded.ok() ||
      fsm_loaded.status == boring::FamilySafeStoreStatus::kRecoveredPartial) {
    input.family_safe_mode_active = fsm_loaded.snapshot.active;
  }

  const boring::SafetyLogStore log_store(profile_dir_utf8,
                                         /*is_off_the_record=*/false);
  const boring::SafetyLogLoadResult log_loaded = log_store.Load();
  if (log_loaded.status == boring::SafetyLogStatus::kOk ||
      log_loaded.status == boring::SafetyLogStatus::kRecoveredPartial ||
      log_loaded.status == boring::SafetyLogStatus::kNotFound) {
    std::map<std::string_view, uint64_t> counts_by_category;
    for (const boring::SafetyLogEntry& entry : log_loaded.entries) {
      const char* raw_cat = boring::SafetyEventCategoryToString(entry.category);
      const std::string_view canon =
          cp::CanonicalSafetyCategoryKey(raw_cat ? raw_cat : "");
      ++counts_by_category[canon];
    }
    input.safety_event_counts.clear();
    input.safety_event_counts.reserve(counts_by_category.size());
    for (const auto& [key, count] : counts_by_category) {
      input.safety_event_counts.push_back(
          {.category_key = std::string(key), .count = count});
    }
    input.safety_log_available = true;
  } else {
    input.safety_log_available = false;
    input.safety_event_counts.clear();
  }
  return input;
}

void WriteFamilySafetyAuditToClipboard(const cp::FamilySafetyAuditInput& input) {
  if (!ui::Clipboard::GetForCurrentThread()) {
    return;
  }
  const std::string markdown = cp::FormatFamilySafetyAuditMarkdown(input);
  if (markdown.empty()) {
    return;
  }
  ui::DataTransferEndpointOptions dte_options;
  dte_options.notify_if_restricted = false;
  dte_options.off_the_record = input.is_otr;
  auto endpoint = std::make_unique<ui::DataTransferEndpoint>(
      ui::EndpointType::kDefault, dte_options);
  ui::ScopedClipboardWriter scw(ui::ClipboardBuffer::kCopyPaste,
                                std::move(endpoint));
  if (input.is_otr) {
    scw.MarkAsOffTheRecord();
  }
  scw.WriteText(base::UTF8ToUTF16(markdown));
}

bool IsPaletteEligibleWindow(const BrowserWindowInterface* candidate) {
  if (!candidate || candidate->IsDeleteScheduled()) {
    return false;
  }
  const auto window_type = candidate->GetType();
  return window_type != BrowserWindowInterface::TYPE_DEVTOOLS &&
         window_type != BrowserWindowInterface::TYPE_POPUP &&
         window_type != BrowserWindowInterface::TYPE_APP_POPUP;
}

uint64_t ReadTabMemoryBytes(tabs::TabInterface* tab) {
  if (!tab) {
    return 0;
  }
  TabResourceUsageTabHelper* helper = TabResourceUsageTabHelper::From(tab);
  if (!helper) {
    return 0;
  }
  return helper->GetMemoryUsage().InBytes();
}

bool ProfilesMatchForPalette(Profile* current, Profile* candidate) {
  if (!current || !candidate) {
    return false;
  }
  if (current->IsOffTheRecord() != candidate->IsOffTheRecord() ||
      current->IsGuestSession() != candidate->IsGuestSession()) {
    return false;
  }
  return current == candidate &&
         current->GetOriginalProfile() == candidate->GetOriginalProfile();
}

bool ActivateTabInBrowser(BrowserWindowInterface* target_browser,
                          cp::TabId tab_id) {
  if (!target_browser || target_browser->IsDeleteScheduled()) {
    return false;
  }
  TabStripModel* strip = target_browser->GetTabStripModel();
  if (!strip) {
    return false;
  }
  for (int i = 0; i < strip->count(); ++i) {
    tabs::TabInterface* tab = strip->GetTabAtIndex(i);
    if (!tab) {
      continue;
    }
    const int32_t raw = tab->GetHandle().raw_value();
    if (raw > 0 && static_cast<cp::TabId>(raw) == tab_id) {
      strip->ActivateTabAt(
          i, TabStripUserGestureDetails(
                 TabStripUserGestureDetails::GestureType::kOther));
      if (ui::BaseWindow* window = target_browser->GetWindow()) {
        window->Activate();
      }
      return true;
    }
  }
  return false;
}

void SetLabelFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

int64_t NowEpochMs() {
  return base::Time::Now().InMillisecondsSinceUnixEpoch();
}

cp::TabId TabIdFromInterface(const tabs::TabInterface* tab) {
  if (!tab) {
    return cp::kInvalidTabId;
  }
  const int32_t raw = tab->GetHandle().raw_value();
  return raw > 0 ? static_cast<cp::TabId>(raw) : cp::kInvalidTabId;
}

const gfx::VectorIcon& VectorIconForItem(const cp::PaletteItem& item) {
  switch (item.kind) {
    case cp::ItemKind::kOpenTab:
      return kBoringTabIcon;
    case cp::ItemKind::kEarlierTab:
      return kBoringClockIcon;
    case cp::ItemKind::kBookmark:
      return kBoringMarkIcon;
    case cp::ItemKind::kHistory:
      return kBoringClockIcon;
    case cp::ItemKind::kWorkspaceSwitch:
    case cp::ItemKind::kWorkspaceMoveTab:
      return kBoringFolderIcon;
    case cp::ItemKind::kContainerOpen:
      return kBoringBoxIcon;
    case cp::ItemKind::kContainerClearCookies:
      return kBoringEraseIcon;
    case cp::ItemKind::kSessionSave:
      return kBoringSaveIcon;
    case cp::ItemKind::kSessionRestore:
      return kBoringTabIcon;
    case cp::ItemKind::kSessionDelete:
      return kBoringTrashIcon;
    case cp::ItemKind::kPanicLockdown:
    case cp::ItemKind::kFamilySafetyAudit:
      return kBoringProtectionIcon;
    case cp::ItemKind::kQuickAction:
      switch (item.action_id) {
        case cp::BuiltinActionId::kCaptureScreenshotRegion:
        case cp::BuiltinActionId::kCaptureScreenshotFullPage:
          return kBoringSaveIcon;
        case cp::BuiltinActionId::kTranslatePage:
          return kBoringLangIcon;
        case cp::BuiltinActionId::kToggleReaderMode:
          return kBoringBookIcon;
        case cp::BuiltinActionId::kForgetSession:
          return kBoringTrashIcon;
        case cp::BuiltinActionId::kMuteAllMediaTabs:
          return kBoringSlidersIcon;
        case cp::BuiltinActionId::kSyncEncryptedFolderNow:
          return kBoringCloudIcon;
        case cp::BuiltinActionId::kOpenProtectionSettings:
          return kBoringProtectionIcon;
        case cp::BuiltinActionId::kToggleSideTabs:
          return kBoringShelfIcon;
        case cp::BuiltinActionId::kToggleSplitView:
          return kBoringTwinIcon;
        case cp::BuiltinActionId::kCloseDuplicateTabs:
          return kBoringTrashIcon;
        case cp::BuiltinActionId::kSleepBackgroundTabs:
        case cp::BuiltinActionId::kSleepHeavyTabs:
          return kBoringClockIcon;
        case cp::BuiltinActionId::kMuteOtherTabs:
          return kBoringSlidersIcon;
        case cp::BuiltinActionId::kReopenClosedTab:
          return kBoringTabIcon;
        case cp::BuiltinActionId::kOpenCrashDiagnostics:
          return kBoringToolsIcon;
        case cp::BuiltinActionId::kOpenGraphicsDiagnostics:
          return kBoringProtectionIcon;
        case cp::BuiltinActionId::kAutoGroupTabsBySite:
          return kBoringFolderIcon;
        case cp::BuiltinActionId::kSplitSwapPanes:
        case cp::BuiltinActionId::kSplitToggleLayout:
        case cp::BuiltinActionId::kSplitCycleRatio:
        case cp::BuiltinActionId::kSplitUnsplit:
          return kBoringTwinIcon;
        case cp::BuiltinActionId::kNone:
          return kBoringToolsIcon;
      }
      return kBoringToolsIcon;
  }
  return kBoringToolsIcon;
}

std::u16string BuildAccessibleRowName(const cp::PaletteItem& item) {
  std::u16string name = base::UTF8ToUTF16(cp::CategoryLabel(item.kind));
  name += u", ";
  name += base::UTF8ToUTF16(item.title);
  if (!item.subtitle.empty()) {
    name += u", ";
    name += base::UTF8ToUTF16(item.subtitle);
  }
  if (!item.memory_badge.empty()) {
    name += u", memory ";
    name += base::UTF8ToUTF16(item.memory_badge);
  }
  if (!item.shortcut_hint.empty()) {
    name += u", shortcut ";
    name += base::UTF8ToUTF16(item.shortcut_hint);
  }
  return name;
}

std::u16string FormatStatusText(const cp::SearchResponse& response) {
  if (response.parsed_query.query.empty() &&
      response.parsed_query.scope == cp::FilterScope::kAll) {
    return u"> Actions   @ Tabs   # Workspaces & Containers   * Bookmarks";
  }
  if (response.results.empty()) {
    return u"No matching commands or tabs";
  }
  std::u16string text = base::NumberToString16(response.total_matches);
  text += (response.total_matches == 1 ? u" match" : u" matches");
  if (response.total_matches > response.results.size()) {
    text += u" (showing top ";
    text += base::NumberToString16(response.results.size());
    text += u")";
  }
  return text;
}

void CollectBookmarksFromNode(const bookmarks::BookmarkNode* node,
                              const std::string& folder_name,
                              cp::CommandPaletteModel* model,
                              size_t* added_count) {
  if (!node || !model || !added_count || *added_count >= kMaxIndexedBookmarks) {
    return;
  }
  if (node->is_url()) {
    cp::BookmarkInput input;
    input.bookmark_id = base::NumberToString(node->id());
    input.title = base::UTF16ToUTF8(node->GetTitle());
    input.url_or_host = node->url().spec();
    input.folder_name = folder_name;
    const base::Time last_used = node->date_last_used().is_null()
                                     ? node->date_added()
                                     : node->date_last_used();
    if (!last_used.is_null()) {
      input.last_used_ms = last_used.InMillisecondsSinceUnixEpoch();
    }
    if (model->AddBookmark(input)) {
      ++(*added_count);
    }
    return;
  }

  const std::string next_folder =
      node->GetTitle().empty() ? folder_name
                               : base::UTF16ToUTF8(node->GetTitle());
  for (const auto& child : node->children()) {
    if (*added_count >= kMaxIndexedBookmarks) {
      break;
    }
    CollectBookmarksFromNode(child.get(), next_folder, model, added_count);
  }
}

std::vector<cp::TabCleanupEntry> SnapshotTabStripEntries(TabStripModel* strip) {
  std::vector<cp::TabCleanupEntry> entries;
  if (!strip || strip->count() <= 0) {
    return entries;
  }

  const int count = strip->count();
  const int active_index = strip->active_index();
  entries.reserve(static_cast<size_t>(count));

  scoped_refptr<MediaStreamCaptureIndicator> capture_indicator;
  if (MediaCaptureDevicesDispatcher* dispatcher =
          MediaCaptureDevicesDispatcher::GetInstance()) {
    capture_indicator = dispatcher->GetMediaStreamCaptureIndicator();
  }
  const bool pm_available =
      performance_manager::PerformanceManager::IsAvailable();

  for (int i = 0; i < count; ++i) {
    content::WebContents* wc = strip->GetWebContentsAt(i);
    if (!wc || wc->IsBeingDestroyed()) {
      continue;
    }
    const GURL& url = wc->GetLastCommittedURL().is_valid()
                          ? wc->GetLastCommittedURL()
                          : wc->GetVisibleURL();

    cp::TabCleanupEntry entry;
    entry.index = i;
    entry.url = url.spec();
    entry.origin_host = url.is_valid() ? url.GetHost() : std::string();
    entry.is_active = (i == active_index);
    entry.is_pinned = strip->IsTabPinned(i);
    entry.is_audible = wc->IsCurrentlyAudible();
    entry.is_muted = wc->IsAudioMuted();
    entry.is_discarded = wc->WasDiscarded();
    entry.is_internal_url = !url.is_valid() || !url.SchemeIsHTTPOrHTTPS();
    entry.memory_bytes = ReadTabMemoryBytes(strip->GetTabAtIndex(i));
    entry.has_unsaved_form_or_beforeunload =
        wc->NeedToFireBeforeUnloadOrUnloadEvents();
    entry.has_active_media_capture =
        wc->IsBeingCaptured() || wc->HasPictureInPictureVideo() ||
        wc->HasPictureInPictureDocument();

    if (capture_indicator &&
        (capture_indicator->IsCapturingUserMedia(wc) ||
         capture_indicator->IsCapturingVideo(wc) ||
         capture_indicator->IsCapturingAudio(wc) ||
         capture_indicator->IsBeingMirrored(wc) ||
         capture_indicator->IsCapturingTab(wc) ||
         capture_indicator->IsCapturingWindow(wc) ||
         capture_indicator->IsCapturingDisplay(wc))) {
      entry.has_active_media_capture = true;
    }

    if (pm_available) {
      if (base::WeakPtr<performance_manager::PageNode> page =
              performance_manager::PerformanceManager::
                  GetPrimaryPageNodeForWebContents(wc)) {
        if (page->HadFormInteraction() || page->HadUserEdits()) {
          entry.has_unsaved_form_or_beforeunload = true;
        }
        if (const auto* live =
                performance_manager::PageLiveStateDecorator::Data::FromPageNode(
                    page.get())) {
          if (live->IsDiscarded()) {
            entry.is_discarded = true;
          }
          if (live->IsCapturingVideo() || live->IsCapturingAudio() ||
              live->IsBeingMirrored() || live->IsCapturingWindow() ||
              live->IsCapturingDisplay()) {
            entry.has_active_media_capture = true;
          }
        }
      }
    }

    entries.push_back(std::move(entry));
  }
  return entries;
}

std::vector<std::string> CollectNeverSleepSites(Profile* profile) {
  std::vector<std::string> sites;
  if (!profile) {
    return sites;
  }
  const PrefService* prefs = profile->GetPrefs();
  if (!prefs) {
    return sites;
  }
  auto append_list = [&](const char* pref_name) {
    if (!prefs->FindPreference(pref_name)) {
      return;
    }
    for (const base::Value& entry : prefs->GetList(pref_name)) {
      if (const std::string* s = entry.GetIfString(); s && !s->empty()) {
        sites.push_back(*s);
      }
    }
  };
  append_list(boring::prefs::kBoringNeverSleepSites);
  append_list(
      performance_manager::user_tuning::prefs::kTabDiscardingExceptions);
  append_list(
      performance_manager::user_tuning::prefs::kManagedTabDiscardingExceptions);
  if (prefs->FindPreference(performance_manager::user_tuning::prefs::
                                kTabDiscardingExceptionsWithTime)) {
    for (const auto [site, _] :
         prefs->GetDict(performance_manager::user_tuning::prefs::
                            kTabDiscardingExceptionsWithTime)) {
      if (!site.empty()) {
        sites.push_back(site);
      }
    }
  }
  return sites;
}

std::optional<split_tabs::SplitTabId> ResolveActiveSplitId(
    BrowserWindowInterface* browser,
    TabStripModel** out_strip) {
  if (!browser || browser->IsDeleteScheduled()) {
    return std::nullopt;
  }
  TabStripModel* strip = browser->GetTabStripModel();
  if (!strip || strip->empty()) {
    return std::nullopt;
  }
  const int active_index = strip->active_index();
  if (active_index == TabStripModel::kNoTab ||
      !strip->ContainsIndex(active_index)) {
    return std::nullopt;
  }
  const std::optional<split_tabs::SplitTabId> split_id =
      strip->GetSplitForTab(active_index);
  if (!split_id.has_value() || !strip->ContainsSplit(*split_id)) {
    return std::nullopt;
  }
  if (out_strip) {
    *out_strip = strip;
  }
  return split_id;
}

// One ranked result row inside BoringCommandPalettePopup.
// Renders leading icon, category pill, primary title + sanitized host/context
// subtitle, and optional right-aligned shortcut hint badge.
class PaletteRowButton : public views::Button {
  METADATA_HEADER(PaletteRowButton, views::Button)

 public:
  PaletteRowButton(PressedCallback callback,
                   const cp::PaletteItem& item,
                   size_t row_index,
                   size_t total_rows,
                   bool selected,
                   base::WeakPtr<views::Widget> owner_widget)
      : views::Button(std::move(callback)),
        owner_widget_(std::move(owner_widget)),
        selected_(selected) {
    // Keep keyboard focus in the search Textfield while Up/Down moves the
    // active highlight across rows.
    SetFocusBehavior(FocusBehavior::ACCESSIBLE_ONLY);

    auto* layout = SetLayoutManager(std::make_unique<views::BoxLayout>(
        views::BoxLayout::Orientation::kHorizontal, gfx::Insets::VH(7, 10),
        10));
    layout->set_cross_axis_alignment(
        views::BoxLayout::CrossAxisAlignment::kCenter);

    auto* icon = AddChildView(std::make_unique<views::ImageView>());
    icon->SetImage(ui::ImageModel::FromVectorIcon(
        VectorIconForItem(item), kColorBoringShelfHeading, kRowIconSize));
    icon->SetCanProcessEventsWithinSubtree(false);

    // Category pill (Tab / Earlier / Bookmark / Workspace / Container / Action).
    auto* category_pill =
        AddChildView(std::make_unique<views::BoxLayoutView>());
    category_pill->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
    category_pill->SetCrossAxisAlignment(
        views::BoxLayout::CrossAxisAlignment::kCenter);
    category_pill->SetInsideBorderInsets(gfx::Insets::VH(2, 7));
    category_pill->SetBackground(
        boring_ui::CreateTonalChipBackground(owner_widget_.get(), -1.0f, 0x20));
    category_pill->SetCanProcessEventsWithinSubtree(false);

    auto* category_label = category_pill->AddChildView(
        std::make_unique<views::Label>(
            base::UTF8ToUTF16(cp::CategoryLabel(item.kind))));
    category_label->SetEnabledColor(kColorBoringShelfHeading);
    category_label->SetCanProcessEventsWithinSubtree(false);
    SetLabelFont(category_label, 11, gfx::Font::Weight::SEMIBOLD);

    // Primary text column: title + optional subtitle (host or context).
    auto* text_col = AddChildView(std::make_unique<views::BoxLayoutView>());
    text_col->SetOrientation(views::BoxLayout::Orientation::kVertical);
    text_col->SetCrossAxisAlignment(
        views::BoxLayout::CrossAxisAlignment::kStretch);
    text_col->SetBetweenChildSpacing(1);
    text_col->SetCanProcessEventsWithinSubtree(false);
    layout->SetFlexForView(text_col, 1);

    title_label_ = text_col->AddChildView(
        std::make_unique<views::Label>(base::UTF8ToUTF16(item.title)));
    title_label_->SetEnabledColor(kColorBoringShelfText);
    title_label_->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    title_label_->SetElideBehavior(gfx::ELIDE_TAIL);
    title_label_->SetMultiLine(false);
    title_label_->SetCanProcessEventsWithinSubtree(false);

    if (!item.subtitle.empty()) {
      auto* sub = text_col->AddChildView(
          std::make_unique<views::Label>(base::UTF8ToUTF16(item.subtitle)));
      sub->SetEnabledColor(kColorBoringShelfHeading);
      sub->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      sub->SetElideBehavior(gfx::ELIDE_TAIL);
      sub->SetMultiLine(false);
      sub->SetCanProcessEventsWithinSubtree(false);
      SetLabelFont(sub, 11, gfx::Font::Weight::NORMAL);
    }

    // Optional right-aligned memory footprint badge pill (e.g. "420 MB").
    if (!item.memory_badge.empty()) {
      auto* mem_pill =
          AddChildView(std::make_unique<views::BoxLayoutView>());
      mem_pill->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
      mem_pill->SetCrossAxisAlignment(
          views::BoxLayout::CrossAxisAlignment::kCenter);
      mem_pill->SetInsideBorderInsets(gfx::Insets::VH(2, 6));
      mem_pill->SetBackground(boring_ui::CreateTonalChipBackground(
          owner_widget_.get(), 6.0f, 0x22));
      mem_pill->SetCanProcessEventsWithinSubtree(false);

      auto* mem_label = mem_pill->AddChildView(
          std::make_unique<views::Label>(base::UTF8ToUTF16(item.memory_badge)));
      mem_label->SetEnabledColor(kColorBoringShelfHeading);
      mem_label->SetCanProcessEventsWithinSubtree(false);
      SetLabelFont(mem_label, 11, gfx::Font::Weight::MEDIUM);
    }

    // Optional right-aligned shortcut hint keycap.
    if (!item.shortcut_hint.empty()) {
      auto* shortcut_pill =
          AddChildView(std::make_unique<views::BoxLayoutView>());
      shortcut_pill->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
      shortcut_pill->SetCrossAxisAlignment(
          views::BoxLayout::CrossAxisAlignment::kCenter);
      shortcut_pill->SetInsideBorderInsets(gfx::Insets::VH(2, 6));
      shortcut_pill->SetBackground(boring_ui::CreateTonalChipBackground(
          owner_widget_.get(), 6.0f, 0x22));
      shortcut_pill->SetCanProcessEventsWithinSubtree(false);

      auto* shortcut_label = shortcut_pill->AddChildView(
          std::make_unique<views::Label>(
              base::UTF8ToUTF16(item.shortcut_hint)));
      shortcut_label->SetEnabledColor(kColorBoringShelfHeading);
      shortcut_label->SetCanProcessEventsWithinSubtree(false);
      SetLabelFont(shortcut_label, 11, gfx::Font::Weight::MEDIUM);
    }

    views::InstallRoundRectHighlightPathGenerator(
        this, gfx::Insets(), boring_ui::kPopupRowRadius);
    if (views::FocusRing* ring = views::FocusRing::Get(this)) {
      ring->SetOutsetFocusRingDisabled(true);
      ring->SetHaloInset(1);
    }

    GetViewAccessibility().SetRole(ax::mojom::Role::kListBoxOption);
    GetViewAccessibility().SetIsSelected(selected_);
    GetViewAccessibility().SetPosInSet(static_cast<int>(row_index + 1));
    GetViewAccessibility().SetSetSize(static_cast<int>(total_rows));
    GetViewAccessibility().SetName(BuildAccessibleRowName(item));
    SetTooltipText(base::UTF8ToUTF16(item.title));

    UpdateLook();
  }

  PaletteRowButton(const PaletteRowButton&) = delete;
  PaletteRowButton& operator=(const PaletteRowButton&) = delete;
  ~PaletteRowButton() override = default;

  void SetSelected(bool selected) {
    if (selected_ == selected) {
      return;
    }
    selected_ = selected;
    GetViewAccessibility().SetIsSelected(selected_);
    UpdateLook();
  }

  void StateChanged(ButtonState old_state) override {
    views::Button::StateChanged(old_state);
    UpdateLook();
  }

  void OnThemeChanged() override {
    views::Button::OnThemeChanged();
    UpdateLook();
  }

 private:
  void UpdateLook() {
    if (title_label_) {
      SetLabelFont(title_label_, 13,
                   selected_ ? gfx::Font::Weight::SEMIBOLD
                             : gfx::Font::Weight::MEDIUM);
    }
    const ButtonState state = GetState();
    const bool hot = state == STATE_HOVERED || state == STATE_PRESSED;
    if (selected_) {
      SetBackground(views::CreateRoundedRectBackground(
          kColorBoringShelfRowHover, boring_ui::kPopupRowRadius));
      const ui::NativeTheme* native_theme =
          ui::NativeTheme::GetInstanceForNativeUi();
      const bool high_contrast =
          native_theme && native_theme->preferred_contrast() ==
                              ui::NativeTheme::PreferredContrast::kMore;
      SetBorder(views::CreateRoundedRectBorder(
          1, boring_ui::kPopupRowRadius,
          high_contrast ? kColorBoringEdge : kColorBoringShelfTileRing));
    } else if (hot) {
      SetBackground(views::CreateRoundedRectBackground(
          kColorBoringShelfRowHover, boring_ui::kPopupRowRadius));
      SetBorder(views::CreateEmptyBorder(gfx::Insets(1)));
    } else {
      SetBackground(nullptr);
      SetBorder(views::CreateEmptyBorder(gfx::Insets(1)));
    }
  }

  base::WeakPtr<views::Widget> owner_widget_;
  raw_ptr<views::Label> title_label_ = nullptr;
  bool selected_ = false;
};

BEGIN_METADATA(PaletteRowButton)
END_METADATA

}  // namespace

BoringCommandPalettePopup::BoringCommandPalettePopup(
    views::View* anchor,
    BrowserWindowInterface* browser,
    base::OnceClosure closed,
    ActionDelegate* action_delegate,
    std::optional<cp::CommandPaletteModel> initial_model)
    : browser_(browser),
      action_delegate_(action_delegate),
      owner_widget_(anchor && anchor->GetWidget()
                        ? anchor->GetWidget()->GetWeakPtr()
                        : nullptr),
      closed_(std::move(closed)),
      instance_id_(NextPaletteInstanceId()),
      alive_guard_(std::make_shared<std::atomic<bool>>(true)) {
  if (initial_model.has_value()) {
    using_custom_model_ = true;
    model_ = std::move(*initial_model);
  } else {
    PopulateModelFromBrowser();
  }

  delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      anchor, views::BubbleBorder::NONE);
  delegate_->SetAccessibleTitle(u"Quick Command Palette");
  delegate_->SetShowTitle(false);
  delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  // Up/Down/Enter/Escape are handled directly inside HandleKeyEvent so focus
  // stays inside the search Textfield while navigating results.
  delegate_->SetEnableArrowKeyTraversal(false);
  delegate_->set_margins(gfx::Insets());
  delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);
  delegate_->set_fixed_width(kPopupWidth);
  delegate_->set_close_on_deactivate(true);
  delegate_->set_adjust_if_offscreen(true);

  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      owner_widget_.get(), ui::kColorBubbleBackground));
  auto* layout = contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets(kPopupMargin), 8));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  contents_ = contents.get();

  // Search header card: search icon, optional prefix scope pill, Textfield,
  // and Esc hint badge.
  auto* search_bar =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  search_bar->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  search_bar->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  search_bar->SetBetweenChildSpacing(8);
  search_bar->SetInsideBorderInsets(gfx::Insets::VH(6, 10));
  search_bar->SetBackground(boring_ui::CreateTonalChipBackground(
      owner_widget_.get(), static_cast<float>(boring_ui::kPopupCardRadius)));

  auto* search_icon =
      search_bar->AddChildView(std::make_unique<views::ImageView>());
  search_icon->SetImage(ui::ImageModel::FromVectorIcon(
      kBoringFindIcon, kColorBoringShelfHeading, kSearchIconSize));
  search_icon->SetCanProcessEventsWithinSubtree(false);

  scope_pill_container_ =
      search_bar->AddChildView(std::make_unique<views::BoxLayoutView>());
  auto* scope_box =
      static_cast<views::BoxLayoutView*>(scope_pill_container_.get());
  scope_box->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  scope_box->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  scope_box->SetInsideBorderInsets(gfx::Insets::VH(2, 7));
  scope_box->SetBackground(
      boring_ui::CreateTonalChipBackground(owner_widget_.get(), -1.0f, 0x28));
  scope_pill_label_ =
      scope_box->AddChildView(std::make_unique<views::Label>(u""));
  scope_pill_label_->SetEnabledColor(kColorBoringShelfText);
  SetLabelFont(scope_pill_label_, 11, gfx::Font::Weight::SEMIBOLD);
  scope_pill_container_->SetVisible(false);

  search_field_ =
      search_bar->AddChildView(std::make_unique<views::Textfield>());
  search_field_->SetPlaceholderText(
      u"Search tabs, history, bookmarks, workspaces, or type > for actions");
  search_field_->SetBackgroundColor(std::nullopt);
  search_field_->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(3, 2)));
  const gfx::FontList tf_base = search_field_->GetFontList();
  search_field_->SetFontList(
      tf_base.DeriveWithSizeDelta(14 - tf_base.GetFontSize()));
  search_field_->SetController(this);
  search_field_->GetViewAccessibility().SetName(u"Command palette search");
  search_bar->SetFlexForView(search_field_, 1);

  auto* esc_pill =
      search_bar->AddChildView(std::make_unique<views::BoxLayoutView>());
  esc_pill->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  esc_pill->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  esc_pill->SetInsideBorderInsets(gfx::Insets::VH(2, 6));
  esc_pill->SetBackground(
      boring_ui::CreateTonalChipBackground(owner_widget_.get(), 6.0f, 0x20));
  auto* esc_label = esc_pill->AddChildView(std::make_unique<views::Label>(
      u"Esc"));
  esc_label->SetEnabledColor(kColorBoringShelfHeading);
  SetLabelFont(esc_label, 11, gfx::Font::Weight::MEDIUM);

  // Live ranked results ScrollView.
  scroll_view_ =
      contents_->AddChildView(std::make_unique<views::ScrollView>());
  scroll_view_->ClipHeightTo(0, kMaxResultsHeight);
  scroll_view_->SetBackgroundColor(std::nullopt);
  scroll_view_->SetDrawOverflowIndicator(false);

  auto list_container = std::make_unique<views::BoxLayoutView>();
  list_container->SetOrientation(views::BoxLayout::Orientation::kVertical);
  list_container->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  list_container->SetBetweenChildSpacing(3);
  list_container->GetViewAccessibility().SetRole(ax::mojom::Role::kListBox);
  list_container->GetViewAccessibility().SetName(u"Command palette results");
  results_container_ = scroll_view_->SetContents(std::move(list_container));

  // Subtle footer status & prefix hint strip.
  auto* separator =
      contents_->AddChildView(std::make_unique<views::Separator>());
  separator->SetColorId(kColorBoringShelfEdge);

  status_label_ =
      contents_->AddChildView(std::make_unique<views::Label>(u""));
  status_label_->SetEnabledColor(kColorBoringShelfHeading);
  status_label_->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  status_label_->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(1, 4)));
  SetLabelFont(status_label_, 11, gfx::Font::Weight::NORMAL);

  delegate_->SetInitiallyFocusedView(search_field_);
  delegate_->SetContentsView(std::move(contents));

  UpdateResults("");

  if (browser_) {
    browser_did_close_subscription_ = browser_->RegisterBrowserDidClose(
        base::BindRepeating(&BoringCommandPalettePopup::OnBrowserDidClose,
                            weak_factory_.GetWeakPtr()));
  }
}

BoringCommandPalettePopup::~BoringCommandPalettePopup() {
  weak_factory_.InvalidateWeakPtrs();
  if (alive_guard_) {
    alive_guard_->store(false, std::memory_order_release);
  }
  CancelPendingHistoryQueries();
  CancelPendingNamedSessionLoads();
  history_urls_by_id_.clear();
  named_sessions_by_id_.clear();
  browser_did_close_subscription_ = {};
  close_pending_ = true;
  closed_.Reset();
  action_delegate_ = nullptr;
  if (search_field_) {
    search_field_->SetController(nullptr);
    search_field_ = nullptr;
  }
  DetachChildReferences();
  widget_.reset();
  delegate_.reset();
  owner_widget_.reset();
  browser_ = nullptr;
}

void BoringCommandPalettePopup::Show(std::string_view initial_query) {
  if (close_pending_) {
    return;
  }
  if (!initial_query.empty()) {
    SetQuery(initial_query);
  }
  if (widget_) {
    if (!widget_->IsClosed()) {
      widget_->Show();
      if (search_field_) {
        search_field_->RequestFocus();
      }
    }
    return;
  }
  if (!delegate_) {
    return;
  }
  widget_ = views::BubbleDialogDelegate::CreateBubble(
      delegate_.get(),
      base::BindOnce(&BoringCommandPalettePopup::OnCloseRequested,
                     weak_factory_.GetWeakPtr()));
  widget_->Show();
  if (search_field_) {
    search_field_->RequestFocus();
  }
}

void BoringCommandPalettePopup::Close() {
  CancelPendingHistoryQueries();
  CancelPendingNamedSessionLoads();
  if (widget_ && !widget_->IsClosed()) {
    close_pending_ = true;
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

bool BoringCommandPalettePopup::IsShowing() const {
  return !close_pending_ && widget_ && !widget_->IsClosed() &&
         widget_->IsVisible();
}

// static
void BoringCommandPalettePopup::ShowForBrowser(
    BrowserWindowInterface* browser,
    std::string_view initial_query) {
  if (!browser || browser->IsDeleteScheduled()) {
    return;
  }
  auto& palettes = LivePalettes();
  auto existing = palettes.find(browser);
  if (existing != palettes.end() && existing->second) {
    if (existing->second->close_pending_ ||
        (existing->second->widget_ && existing->second->widget_->IsClosed())) {
      // Replace a closing popup cleanly instead of reusing a dying instance
      // whose pending close task would otherwise destroy the reopened palette.
      existing->second->closed_.Reset();
      std::unique_ptr<BoringCommandPalettePopup> doomed =
          std::move(existing->second);
      palettes.erase(existing);
      doomed.reset();
    } else {
      existing->second->PopulateModelFromBrowser();
      if (initial_query.empty()) {
        const std::string query =
            existing->second->search_field_
                ? base::UTF16ToUTF8(existing->second->search_field_->GetText())
                : "";
        existing->second->UpdateResults(query);
      }
      existing->second->Show(initial_query);
      return;
    }
  }

  BrowserView* browser_view = BrowserView::GetBrowserViewForBrowser(browser);
  if (!browser_view) {
    return;
  }
  views::View* anchor = browser_view->GetLocationBarView();
  if (!anchor || !anchor->GetWidget()) {
    anchor = browser_view->toolbar();
  }
  if (!anchor || !anchor->GetWidget()) {
    return;
  }

  auto popup = std::make_unique<BoringCommandPalettePopup>(
      anchor, browser, base::DoNothing());
  const uint64_t expected_id = popup->instance_id_;
  popup->closed_ = base::BindOnce(
      [](BrowserWindowInterface* b, uint64_t expected) {
        auto it = LivePalettes().find(b);
        if (it != LivePalettes().end() && it->second &&
            it->second->instance_id_ == expected) {
          LivePalettes().erase(it);
        }
      },
      browser, expected_id);

  palettes[browser] = std::move(popup);
  palettes[browser]->Show(initial_query);
}

// static
void BoringCommandPalettePopup::ShowWithInitialQuery(
    BrowserWindowInterface* browser,
    const std::u16string& initial_query) {
  ShowForBrowser(browser, base::UTF16ToUTF8(initial_query));
}

// static
void BoringCommandPalettePopup::ToggleForBrowser(
    BrowserWindowInterface* browser,
    std::string_view initial_query) {
  if (!browser || browser->IsDeleteScheduled()) {
    return;
  }
  auto& palettes = LivePalettes();
  auto existing = palettes.find(browser);
  if (existing != palettes.end() && existing->second &&
      existing->second->IsShowing()) {
    existing->second->Close();
    return;
  }
  ShowForBrowser(browser, initial_query);
}

// static
bool BoringCommandPalettePopup::AutoGroupTabsForBrowser(
    BrowserWindowInterface* browser) {
  if (!browser || browser->IsDeleteScheduled()) {
    return false;
  }
  TabStripModel* strip = browser->GetTabStripModel();
  if (!strip || !strip->SupportsTabGroups() || !strip->group_model() ||
      strip->count() < 2) {
    return false;
  }

  const int count = strip->count();
  std::vector<cp::TabGroupEntry> snapshot;
  snapshot.reserve(static_cast<size_t>(count));
  std::vector<tabs::TabInterface*> tabs_by_index(static_cast<size_t>(count),
                                                 nullptr);

  for (int i = 0; i < count; ++i) {
    tabs::TabInterface* tab = strip->GetTabAtIndex(i);
    content::WebContents* wc = strip->GetWebContentsAt(i);
    if (!tab || !wc || wc->IsBeingDestroyed()) {
      continue;
    }
    const GURL& url = wc->GetLastCommittedURL().is_valid()
                          ? wc->GetLastCommittedURL()
                          : wc->GetVisibleURL();

    cp::TabGroupEntry entry;
    entry.index = i;
    entry.url = url.spec();
    entry.origin_host = url.is_valid() ? url.GetHost() : std::string();
    entry.is_pinned = strip->IsTabPinned(i);
    entry.is_grouped = strip->GetTabGroupForTab(i).has_value();
    entry.is_split = strip->GetSplitForTab(i).has_value();
    entry.is_internal_url = !url.is_valid() || !url.SchemeIsHTTPOrHTTPS();
    snapshot.push_back(std::move(entry));
    tabs_by_index[static_cast<size_t>(i)] = tab;
  }

  const std::vector<cp::PlannedTabGroup> groups =
      cp::PlanAutoGroupTabsBySite(snapshot);
  if (groups.empty()) {
    return false;
  }

  bool created_any = false;
  for (const cp::PlannedTabGroup& planned : groups) {
    if (!browser || browser->IsDeleteScheduled()) {
      break;
    }
    TabStripModel* live_strip = browser->GetTabStripModel();
    if (!live_strip || !live_strip->SupportsTabGroups() ||
        !live_strip->group_model()) {
      break;
    }

    // Re-resolve live indices by TabInterface* before each AddToNewGroup call
    // because previous grouping calls reorder tabs in the strip.
    std::vector<int> live_indices;
    live_indices.reserve(planned.tab_indices.size());
    for (int snap_idx : planned.tab_indices) {
      if (snap_idx < 0 ||
          static_cast<size_t>(snap_idx) >= tabs_by_index.size()) {
        continue;
      }
      tabs::TabInterface* tab = tabs_by_index[static_cast<size_t>(snap_idx)];
      if (!tab) {
        continue;
      }
      const int cur_idx = live_strip->GetIndexOfTab(tab);
      if (cur_idx == TabStripModel::kNoTab ||
          !live_strip->ContainsIndex(cur_idx)) {
        continue;
      }
      if (live_strip->IsTabPinned(cur_idx) ||
          live_strip->GetTabGroupForTab(cur_idx).has_value() ||
          live_strip->GetSplitForTab(cur_idx).has_value()) {
        continue;
      }
      live_indices.push_back(cur_idx);
    }

    std::sort(live_indices.begin(), live_indices.end());
    live_indices.erase(std::unique(live_indices.begin(), live_indices.end()),
                       live_indices.end());
    if (live_indices.size() < cp::kMinTabsToAutoGroup) {
      continue;
    }

    const tab_groups::TabGroupId group_id =
        live_strip->AddToNewGroup(live_indices);
    if (live_strip->group_model() &&
        live_strip->group_model()->ContainsTabGroup(group_id)) {
      const uint32_t clamped_color =
          planned.color_index <
                  static_cast<uint32_t>(
                      tab_groups::TabGroupColorId::kNumEntries)
              ? planned.color_index
              : static_cast<uint32_t>(tab_groups::TabGroupColorId::kBlue);
      live_strip->ChangeTabGroupVisuals(
          group_id,
          tab_groups::TabGroupVisualData(
              base::UTF8ToUTF16(planned.title),
              static_cast<tab_groups::TabGroupColorId>(clamped_color),
              /*is_collapsed=*/false),
          /*is_customized=*/true);
      created_any = true;
    }
  }
  return created_any;
}

// static
bool BoringCommandPalettePopup::SwapSplitPanesForBrowser(
    BrowserWindowInterface* browser) {
  TabStripModel* strip = nullptr;
  const std::optional<split_tabs::SplitTabId> split_id =
      ResolveActiveSplitId(browser, &strip);
  if (!split_id.has_value() || !strip) {
    return false;
  }
  strip->ReverseTabsInSplit(*split_id);
  return true;
}

// static
bool BoringCommandPalettePopup::ToggleSplitLayoutForBrowser(
    BrowserWindowInterface* browser) {
  TabStripModel* strip = nullptr;
  const std::optional<split_tabs::SplitTabId> split_id =
      ResolveActiveSplitId(browser, &strip);
  if (!split_id.has_value() || !strip) {
    return false;
  }
  const split_tabs::SplitTabData* data = strip->GetSplitData(*split_id);
  if (!data || !data->visual_data()) {
    return false;
  }
  const split_tabs::SplitTabLayout next_layout =
      data->visual_data()->split_layout() ==
              split_tabs::SplitTabLayout::kSideBySide
          ? split_tabs::SplitTabLayout::kStacked
          : split_tabs::SplitTabLayout::kSideBySide;
  strip->UpdateSplitLayout(*split_id, next_layout);
  return true;
}

// static
bool BoringCommandPalettePopup::CycleSplitRatioForBrowser(
    BrowserWindowInterface* browser) {
  TabStripModel* strip = nullptr;
  const std::optional<split_tabs::SplitTabId> split_id =
      ResolveActiveSplitId(browser, &strip);
  if (!split_id.has_value() || !strip) {
    return false;
  }
  const split_tabs::SplitTabData* data = strip->GetSplitData(*split_id);
  if (!data || !data->visual_data()) {
    return false;
  }
  const double next_ratio =
      cp::PlanNextSplitRatio(data->visual_data()->split_ratio());
  strip->UpdateSplitRatio(*split_id, next_ratio, /*is_intermediate=*/false);
  return true;
}

// static
bool BoringCommandPalettePopup::UnsplitActiveTabForBrowser(
    BrowserWindowInterface* browser) {
  TabStripModel* strip = nullptr;
  const std::optional<split_tabs::SplitTabId> split_id =
      ResolveActiveSplitId(browser, &strip);
  if (!split_id.has_value() || !strip) {
    return false;
  }
  strip->RemoveSplit(*split_id);
  return true;
}

// static
cp::PanicLockdownPlan
BoringCommandPalettePopup::ExecutePanicLockdownForBrowser(
    BrowserWindowInterface* browser) {
  if (!browser || browser->IsDeleteScheduled()) {
    return {};
  }

  Profile* profile = browser->GetProfile();
  const bool is_otr =
      !profile || profile->IsOffTheRecord() || profile->IsGuestSession();

  std::vector<base::WeakPtr<content::WebContents>> weak_tabs;
  size_t audible_count = 0;
  bool fullscreen_active = false;

  auto collect_tabs = [&](BrowserWindowInterface* target) {
    if (!target || target->IsDeleteScheduled()) {
      return;
    }
    TabStripModel* strip = target->GetTabStripModel();
    if (!strip) {
      return;
    }
    for (int i = 0; i < strip->count(); ++i) {
      content::WebContents* wc = strip->GetWebContentsAt(i);
      if (!wc || wc->IsBeingDestroyed()) {
        continue;
      }
      if (wc->IsCurrentlyAudible() && !wc->IsAudioMuted()) {
        ++audible_count;
      }
      if (wc->IsFullscreen()) {
        fullscreen_active = true;
      }
      weak_tabs.push_back(wc->GetWeakPtr());
    }
  };

  collect_tabs(browser);
  if (profile) {
    if (GlobalBrowserCollection* collection =
            GlobalBrowserCollection::GetInstance()) {
      collection->ForEach([&](BrowserWindowInterface* candidate) {
        if (!candidate || candidate == browser ||
            !IsPaletteEligibleWindow(candidate)) {
          return true;
        }
        if (!ProfilesMatchForPalette(profile, candidate->GetProfile())) {
          return true;
        }
        collect_tabs(candidate);
        return true;
      });
    }
  }

  cp::PanicLockdownPosture posture;
  posture.is_otr = is_otr;
  posture.open_tab_count = weak_tabs.size();
  posture.audible_tab_count = audible_count;
  posture.fullscreen_active = fullscreen_active;
  posture.gpo_locked_flags =
      ReadSafetyGpoLockFlags(profile ? profile->GetPrefs() : nullptr);
  // Keep 1-click emergency lockdown reversible and strictly non-mutating on
  // persistent user/GPO preferences (never mutates prefs in OTR or GPO).
  posture.harden_unlocked_prefs = false;

  const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);

  // Step 1: Drop fullscreen across all collected browser tabs immediately.
  if (plan.drop_fullscreen) {
    for (const base::WeakPtr<content::WebContents>& wc : weak_tabs) {
      if (!wc || wc->IsBeingDestroyed()) {
        continue;
      }
      auto drop_fullscreen_guard =
          wc->ForSecurityDropFullscreen(kDropFullscreenAllDisplays);
      (void)drop_fullscreen_guard;
    }
  }

  // Step 2: Mute all audible tabs so fake-virus screaming pages go silent.
  if (plan.mute_audio_tabs || !weak_tabs.empty()) {
    if (profile) {
      if (boring::media::MediaHubController* media =
              boring::media::MediaHubController::GetForProfile(profile)) {
        media->MuteAll();
      }
    }
    for (const base::WeakPtr<content::WebContents>& wc : weak_tabs) {
      if (!wc || wc->IsBeingDestroyed()) {
        continue;
      }
      if (plan.mute_audio_tabs || wc->IsCurrentlyAudible()) {
        wc->SetAudioMuted(true);
      }
    }
  }

  // Step 3: Clear the system clipboard to purge any ClickFix/scam payload.
  if (plan.clear_clipboard) {
    if (ui::Clipboard* clipboard = ui::Clipboard::GetForCurrentThread()) {
      clipboard->Clear(ui::ClipboardBuffer::kCopyPaste);
    }
  }

  // Step 4: Trigger safe session forget (respecting OTR & GPO locks).
  if (plan.trigger_forget_session && !browser->IsDeleteScheduled()) {
    chrome::ExecuteCommand(browser, IDC_BORING_FORGET_SESSION);
  }

  return plan;
}

// static
void BoringCommandPalettePopup::CopyFamilySafetyAuditForBrowser(
    BrowserWindowInterface* browser) {
  if (!browser || browser->IsDeleteScheduled()) {
    return;
  }
  Profile* profile = browser->GetProfile();
  cp::FamilySafetyAuditInput input = BuildBaseFamilySafetyAuditInput(profile);

  // Strictly skip all disk I/O in Off-the-Record / Guest sessions and mark
  // clipboard writes with MarkAsOffTheRecord().
  if (input.is_otr || !profile || profile->GetPath().empty()) {
    input.safety_log_available = false;
    input.safety_event_counts.clear();
    WriteFamilySafetyAuditToClipboard(input);
    return;
  }

  // Regular profile: read aggregate non-PII safety log category counts off
  // the UI thread, then copy the formatted zero-PII Markdown on the UI thread.
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&EnrichFamilySafetyAuditOnWorker,
                     profile->GetPath().AsUTF8Unsafe(), std::move(input)),
      base::BindOnce(&WriteFamilySafetyAuditToClipboard));
}

void BoringCommandPalettePopup::SetQuery(std::string_view query) {
  if (search_field_) {
    search_field_->SetText(base::UTF8ToUTF16(query));
    search_field_->SetSelectedRange(
        gfx::Range(search_field_->GetText().size()));
  }
  UpdateResults(query);
}

void BoringCommandPalettePopup::RefreshModel(cp::CommandPaletteModel model) {
  CancelPendingHistoryQueries();
  CancelPendingNamedSessionLoads();
  history_urls_by_id_.clear();
  named_sessions_by_id_.clear();
  using_custom_model_ = true;
  model_ = std::move(model);
  const std::string query =
      search_field_ ? base::UTF16ToUTF8(search_field_->GetText()) : "";
  UpdateResults(query);
}

void BoringCommandPalettePopup::ClearActionDelegate() {
  action_delegate_ = nullptr;
}

void BoringCommandPalettePopup::ContentsChanged(
    views::Textfield* /*sender*/,
    const std::u16string& new_contents) {
  UpdateResults(base::UTF16ToUTF8(new_contents));
}

bool BoringCommandPalettePopup::HandleKeyEvent(views::Textfield* /*sender*/,
                                               const ui::KeyEvent& key_event) {
  if (key_event.type() != ui::EventType::kKeyPressed) {
    return false;
  }
  switch (key_event.key_code()) {
    case ui::VKEY_DOWN:
      MoveSelectionBy(1, /*wrap=*/true);
      return true;
    case ui::VKEY_UP:
      MoveSelectionBy(-1, /*wrap=*/true);
      return true;
    case ui::VKEY_NEXT:
      MoveSelectionBy(kPageJumpStep, /*wrap=*/false);
      return true;
    case ui::VKEY_PRIOR:
      MoveSelectionBy(-kPageJumpStep, /*wrap=*/false);
      return true;
    case ui::VKEY_TAB:
      MoveSelectionBy(key_event.IsShiftDown() ? -1 : 1, /*wrap=*/true);
      return true;
    case ui::VKEY_RETURN:
      ActivateSelectedResult();
      return true;
    case ui::VKEY_ESCAPE:
      Close();
      return true;
    default:
      return false;
  }
}

void BoringCommandPalettePopup::PopulateModelFromBrowser() {
  CancelPendingHistoryQueries();
  CancelPendingNamedSessionLoads();
  history_urls_by_id_.clear();
  named_sessions_by_id_.clear();
  model_.Clear();
  model_.AddBuiltInActions();
  model_.AddSafetyActions();

  if (!browser_ || browser_->IsDeleteScheduled()) {
    return;
  }

  const int64_t now_ms = NowEpochMs();
  bool has_active_tab = false;
  Profile* profile = browser_->GetProfile();

  auto index_browser_tabs = [&](BrowserWindowInterface* target_browser,
                                size_t window_index,
                                bool is_current_window) {
    if (!target_browser || target_browser->IsDeleteScheduled()) {
      return;
    }
    TabStripModel* strip = target_browser->GetTabStripModel();
    if (!strip) {
      return;
    }
    const int active_index = strip->active_index();
    if (is_current_window) {
      has_active_tab = active_index >= 0 && active_index < strip->count();
    }
    for (int i = 0; i < strip->count(); ++i) {
      tabs::TabInterface* tab = strip->GetTabAtIndex(i);
      const cp::TabId tid = TabIdFromInterface(tab);
      if (!tab || tid == cp::kInvalidTabId) {
        continue;
      }
      cp::OpenTabEntry input;
      input.tab_id = tid;
      input.title = base::UTF16ToUTF8(tab->GetTitle());
      input.url_or_host = tab->GetURL().spec();
      input.is_active = is_current_window && (i == active_index);
      input.window_index = window_index;
      input.is_current_window = is_current_window;
      input.memory_bytes = ReadTabMemoryBytes(tab);
      if (content::WebContents* wc = tab->GetContents()) {
        input.is_audible = wc->IsCurrentlyAudible();
        input.is_muted = wc->IsAudioMuted();
        const base::TimeTicks active_time = wc->GetLastActiveTimeTicks();
        if (!active_time.is_null()) {
          const int64_t age_ms =
              std::max<int64_t>(0, (base::TimeTicks::Now() - active_time)
                                       .InMilliseconds());
          input.last_used_ms = std::max<int64_t>(1, now_ms - age_ms);
        }
      }
      if (input.last_used_ms == 0) {
        input.last_used_ms = input.is_active ? now_ms : 1;
      }
      model_.AddOpenTab(input);
    }
  };

  // 1. Cross-window open tabs matching this profile & OTR isolation boundary
  //    (sanitized title, safe display host, window badge, and live memory).
  index_browser_tabs(browser_.get(), /*window_index=*/1,
                     /*is_current_window=*/true);
  if (profile) {
    if (GlobalBrowserCollection* collection =
            GlobalBrowserCollection::GetInstance()) {
      size_t next_window_index = 2;
      collection->ForEach([&](BrowserWindowInterface* candidate) {
        if (!candidate || candidate == browser_.get() ||
            !IsPaletteEligibleWindow(candidate)) {
          return true;
        }
        if (!ProfilesMatchForPalette(profile, candidate->GetProfile())) {
          return true;
        }
        index_browser_tabs(candidate, next_window_index++,
                           /*is_current_window=*/false);
        return true;
      });
    }
  }

  if (!profile) {
    return;
  }

  // 2. Earlier tabs (regular profiles only).
  if (boring::earlier::EarlierTabsService* earlier =
          boring::earlier::EarlierTabsService::Get(profile)) {
    for (const boring::earlier::EarlierEntry& entry : earlier->entries()) {
      cp::EarlierTabInput input;
      input.earlier_id = entry.id;
      input.title = base::UTF16ToUTF8(entry.title);
      input.url_or_host = entry.url.spec();
      if (!entry.last_used.is_null()) {
        input.last_used_ms = entry.last_used.InMillisecondsSinceUnixEpoch();
      }
      model_.AddEarlierTab(input);
    }
  }

  // 3. Workspaces (Switch to <Name> + Move tab to <Name>).
  if (boring::workspaces::WorkspaceController* ws_ctrl =
          boring::workspaces::WorkspaceController::GetForProfile(profile)) {
    for (const boring::workspaces::WorkspacePillSummary& summary :
         ws_ctrl->GetWorkspaceSummaries()) {
      cp::WorkspaceInput input;
      input.workspace_id = summary.id;
      input.name = summary.name;
      input.tab_count = summary.tab_count;
      input.display_index = summary.display_index;
      input.is_active = summary.is_active;
      input.has_movable_tab = has_active_tab;
      model_.AddWorkspace(input);
    }
  }

  // 4. Cookie Containers (regular profiles only: hide custom containers in
  //    OTR/Guest so private sessions never leak regular-profile container
  //    names or offer no-op container actions).
  if (!profile->IsOffTheRecord() && !profile->IsGuestSession()) {
    if (auto* container_service =
            boring::containers::ContainerService::GetForBrowserContext(profile)) {
      for (const boring::containers::Container& container :
           container_service->model().containers()) {
        cp::ContainerInput input;
        input.container_id = container.id;
        input.name = container.name;
        input.is_default = container.is_default;
        input.last_used_ms = container.updated_at_ms;
        model_.AddContainer(input);
      }
    } else {
      for (const boring::containers::ContainerPreset& preset :
           boring::containers::DefaultContainerPresets()) {
        cp::ContainerInput input;
        input.container_id = preset.id;
        input.name = preset.name;
        input.is_default = preset.is_default;
        model_.AddContainer(input);
      }
    }
  }

  // 5. Bookmarks (bounded traversal, display host only).
  if (bookmarks::BookmarkModel* bm =
          BookmarkModelFactory::GetForBrowserContextIfExists(profile);
      bm && bm->loaded()) {
    size_t added = 0;
    CollectBookmarksFromNode(bm->bookmark_bar_node(), "Bookmarks bar", &model_,
                             &added);
    CollectBookmarksFromNode(bm->other_node(), "Other bookmarks", &model_,
                             &added);
    CollectBookmarksFromNode(bm->mobile_node(), "Mobile bookmarks", &model_,
                             &added);
  }

  // 6. Named Session Snapshots (regular profiles only; strictly gated off in
  //    OTR/Guest so private sessions never expose or persist regular-profile
  //    snapshots, and disk I/O runs strictly off the UI thread).
  if (IsRegularNamedSessionProfile(profile)) {
    model_.AddSaveSessionAction(/*is_off_the_record=*/false);
    StartNamedSessionsLoad();
  }
}

void BoringCommandPalettePopup::ApplyModelSearchResults(
    std::string_view raw_query,
    bool preserve_selection) {
  std::string previous_selected_id;
  if (preserve_selection && selected_index_ < current_results_.size()) {
    previous_selected_id = current_results_[selected_index_].item.id;
  }

  cp::SearchOptions options;
  options.max_results = cp::kDefaultResultLimit;
  options.now_ms = NowEpochMs();

  cp::SearchResponse response = model_.Search(raw_query, options);
  last_parsed_query_ = std::move(response.parsed_query);
  current_results_ = std::move(response.results);
  selected_index_ = 0;
  if (preserve_selection && !previous_selected_id.empty()) {
    for (size_t i = 0; i < current_results_.size(); ++i) {
      if (current_results_[i].item.id == previous_selected_id) {
        selected_index_ = i;
        break;
      }
    }
  }

  if (scope_pill_container_ && scope_pill_label_) {
    const bool scoped = last_parsed_query_.scope != cp::FilterScope::kAll;
    scope_pill_container_->SetVisible(scoped);
    if (scoped) {
      scope_pill_label_->SetText(
          base::UTF8ToUTF16(cp::FilterScopeLabel(last_parsed_query_.scope)));
    }
  }

  if (status_label_) {
    cp::SearchResponse summary_view;
    summary_view.parsed_query = last_parsed_query_;
    summary_view.results = current_results_;
    summary_view.total_matches = response.total_matches;
    summary_view.total_indexed = response.total_indexed;
    status_label_->SetText(FormatStatusText(summary_view));
  }

  RebuildResultsList();
}

void BoringCommandPalettePopup::UpdateResults(std::string_view raw_query) {
  const cp::ParsedQuery parsed = cp::ParseQuery(raw_query);
  if ((parsed.scope != cp::FilterScope::kAll ||
       parsed.query.size() < kMinHistoryQueryLength) &&
      !history_urls_by_id_.empty()) {
    history_urls_by_id_.clear();
    model_.ClearHistoryEntries();
  }
  ApplyModelSearchResults(raw_query, /*preserve_selection=*/false);
  MaybeStartHistoryQuery(raw_query, last_parsed_query_);
}

void BoringCommandPalettePopup::MaybeStartHistoryQuery(
    std::string_view raw_query,
    const cp::ParsedQuery& parsed) {
  CancelPendingHistoryQueries();

  if (close_pending_ || using_custom_model_ || !browser_ ||
      browser_->IsDeleteScheduled()) {
    return;
  }

  if (parsed.scope != cp::FilterScope::kAll ||
      parsed.query.size() < kMinHistoryQueryLength) {
    return;
  }

  // Strictly skip History queries for Incognito / Off-The-Record / Guest
  // profiles so private sessions never query or expose browsing history.
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession()) {
    return;
  }

  const uint64_t generation = history_query_generation_;
  history_debounce_timer_.Start(
      FROM_HERE, kHistoryQueryDebounce,
      base::BindOnce(&BoringCommandPalettePopup::ExecuteHistoryQuery,
                     weak_factory_.GetWeakPtr(), generation,
                     std::string(raw_query), parsed.query));
}

void BoringCommandPalettePopup::ExecuteHistoryQuery(uint64_t generation,
                                                    std::string raw_query,
                                                    std::string parsed_query) {
  if (close_pending_ || generation != history_query_generation_ || !browser_ ||
      browser_->IsDeleteScheduled()) {
    return;
  }

  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession()) {
    return;
  }

  history::HistoryService* history_service =
      HistoryServiceFactory::GetForProfileIfExists(
          profile, ServiceAccessType::EXPLICIT_ACCESS);
  if (!history_service) {
    return;
  }

  history::QueryOptions options;
  options.max_count = kMaxHistoryResults;
  options.duplicate_policy = history::QueryOptions::REMOVE_ALL_DUPLICATES;
  options.SetRecentDayRange(kHistorySearchDays);

  history_service->QueryHistory(
      base::UTF8ToUTF16(parsed_query), options,
      base::BindOnce(&BoringCommandPalettePopup::OnHistoryQueryComplete,
                     weak_factory_.GetWeakPtr(), generation,
                     std::move(raw_query)),
      &history_task_tracker_);
}

void BoringCommandPalettePopup::OnHistoryQueryComplete(
    uint64_t generation,
    std::string raw_query,
    history::QueryResults results) {
  if (close_pending_ || generation != history_query_generation_ || !browser_ ||
      browser_->IsDeleteScheduled()) {
    return;
  }

  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession()) {
    return;
  }

  model_.ClearHistoryEntries();
  history_urls_by_id_.clear();

  for (const history::URLResult& row : results) {
    if (!row.url().is_valid() || !row.url().SchemeIsHTTPOrHTTPS()) {
      continue;
    }
    cp::HistoryEntry entry;
    entry.url = row.url().spec();
    entry.title = base::UTF16ToUTF8(row.title());
    entry.visit_count = row.visit_count();
    const base::Time visit_time =
        !row.visit_time().is_null() ? row.visit_time() : row.last_visit();
    if (!visit_time.is_null()) {
      entry.last_visit_ms = visit_time.InMillisecondsSinceUnixEpoch();
    }
    if (model_.AddHistoryEntry(entry)) {
      const std::string item_id = cp::HistoryItemIdForUrl(entry.url);
      if (!item_id.empty()) {
        history_urls_by_id_[item_id] = row.url();
      }
    }
  }

  ApplyModelSearchResults(raw_query, /*preserve_selection=*/true);
}

void BoringCommandPalettePopup::CancelPendingHistoryQueries() {
  ++history_query_generation_;
  history_debounce_timer_.Stop();
  history_task_tracker_.TryCancelAll();
}

void BoringCommandPalettePopup::StartNamedSessionsLoad() {
  if (close_pending_ || using_custom_model_ || !browser_ ||
      browser_->IsDeleteScheduled()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!IsRegularNamedSessionProfile(profile) || profile->GetPath().empty()) {
    return;
  }
  const uint64_t generation = ++named_sessions_generation_;
  NamedSessionsIoTaskRunner()->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&LoadNamedSessionsOnWorker,
                     profile->GetPath().AsUTF8Unsafe(), alive_guard_),
      base::BindOnce(&BoringCommandPalettePopup::OnNamedSessionsLoaded,
                     weak_factory_.GetWeakPtr(), generation));
}

void BoringCommandPalettePopup::OnNamedSessionsLoaded(
    uint64_t generation,
    sg::NamedSessionsLoadResult result) {
  if (close_pending_ || using_custom_model_ ||
      generation != named_sessions_generation_ || !browser_ ||
      browser_->IsDeleteScheduled()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!IsRegularNamedSessionProfile(profile)) {
    return;
  }

  named_sessions_by_id_.clear();
  if (result.has_usable_data()) {
    for (const sg::NamedSession& session : result.sessions) {
      named_sessions_by_id_[session.id] = session;
    }
    model_.ReplaceSavedSessions(result.sessions, /*is_off_the_record=*/false);
  } else {
    model_.ClearSavedSessions();
  }

  const std::string query =
      search_field_ ? base::UTF16ToUTF8(search_field_->GetText()) : "";
  ApplyModelSearchResults(query, /*preserve_selection=*/true);
}

void BoringCommandPalettePopup::CancelPendingNamedSessionLoads() {
  ++named_sessions_generation_;
}

void BoringCommandPalettePopup::RebuildResultsList() {
  if (!results_container_) {
    return;
  }

  // Clear row button raw_ptr references BEFORE destroying child views so no
  // MiraclePtr / raw_ptr ever dangles during RemoveAllChildViews().
  row_buttons_.clear();
  results_container_->RemoveAllChildViews();

  if (current_results_.empty()) {
    auto* empty_label = results_container_->AddChildView(
        std::make_unique<views::Label>(
            u"No matching commands, tabs, or bookmarks."));
    empty_label->SetEnabledColor(kColorBoringShelfHeading);
    empty_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    empty_label->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(14, 10)));
    SetLabelFont(empty_label, 13, gfx::Font::Weight::NORMAL);
  } else {
    row_buttons_.reserve(current_results_.size());
    for (size_t i = 0; i < current_results_.size(); ++i) {
      auto* row = results_container_->AddChildView(
          std::make_unique<PaletteRowButton>(
              base::BindRepeating(&BoringCommandPalettePopup::ActivateResultAt,
                                  weak_factory_.GetWeakPtr(), i),
              current_results_[i].item, i, current_results_.size(),
              i == selected_index_, owner_widget_));
      row_buttons_.push_back(row);
    }
  }

  if (contents_) {
    contents_->InvalidateLayout();
  }
  if (widget_ && !widget_->IsClosed()) {
    delegate_->SizeToContents();
  }
}

void BoringCommandPalettePopup::MoveSelectionBy(int delta, bool wrap) {
  if (current_results_.empty() || delta == 0) {
    return;
  }
  const int count = static_cast<int>(current_results_.size());
  int next = static_cast<int>(selected_index_) + delta;
  if (wrap) {
    next = ((next % count) + count) % count;
  } else {
    next = std::clamp(next, 0, count - 1);
  }
  selected_index_ = static_cast<size_t>(next);
  ApplyRowSelectionStates();
}

void BoringCommandPalettePopup::ApplyRowSelectionStates() {
  for (size_t i = 0; i < row_buttons_.size(); ++i) {
    if (!row_buttons_[i]) {
      continue;
    }
    auto* row = static_cast<PaletteRowButton*>(row_buttons_[i].get());
    const bool is_selected = (i == selected_index_);
    row->SetSelected(is_selected);
    if (is_selected) {
      row->ScrollViewToVisible();
    }
  }
}

void BoringCommandPalettePopup::ActivateSelectedResult() {
  if (selected_index_ >= current_results_.size()) {
    return;
  }
  ActivateResultAt(selected_index_);
}

void BoringCommandPalettePopup::ActivateResultAt(size_t index) {
  if (index >= current_results_.size()) {
    return;
  }

  // Copy item payload by value and guard `this` with WeakPtr before invoking
  // ActionDelegate or browser commands, because handlers may synchronously
  // close or destroy this popup.
  const cp::PaletteItem chosen = current_results_[index].item;
  model_.RecordActivation(chosen.id, NowEpochMs());

  base::WeakPtr<BoringCommandPalettePopup> self = weak_factory_.GetWeakPtr();
  if (ActionDelegate* delegate = action_delegate_.get()) {
    switch (chosen.kind) {
      case cp::ItemKind::kOpenTab:
        delegate->OnActivateOpenTab(chosen.tab_id);
        break;
      case cp::ItemKind::kEarlierTab:
        delegate->OnReopenEarlierTab(chosen.target_id);
        break;
      case cp::ItemKind::kBookmark:
        delegate->OnOpenBookmark(chosen.target_id);
        break;
      case cp::ItemKind::kHistory:
        delegate->OnOpenHistoryEntry(chosen.target_id);
        break;
      case cp::ItemKind::kWorkspaceSwitch:
        delegate->OnSwitchWorkspace(chosen.target_id);
        break;
      case cp::ItemKind::kWorkspaceMoveTab:
        delegate->OnMoveCurrentTabToWorkspace(chosen.target_id);
        break;
      case cp::ItemKind::kContainerOpen:
        delegate->OnOpenInContainer(chosen.target_id);
        break;
      case cp::ItemKind::kContainerClearCookies:
        delegate->OnClearContainerCookies(chosen.target_id);
        break;
      case cp::ItemKind::kQuickAction:
        delegate->OnExecuteBuiltinAction(chosen.action_id);
        break;
      case cp::ItemKind::kSessionSave:
        delegate->OnSaveNamedSession(chosen.target_id);
        break;
      case cp::ItemKind::kSessionRestore:
        delegate->OnRestoreNamedSession(chosen.target_id);
        break;
      case cp::ItemKind::kSessionDelete:
        delegate->OnDeleteNamedSession(chosen.target_id);
        break;
      case cp::ItemKind::kPanicLockdown:
        delegate->OnTriggerPanicLockdown();
        break;
      case cp::ItemKind::kFamilySafetyAudit:
        delegate->OnCopyFamilySafetyAudit();
        break;
    }
  } else {
    DispatchFallbackAction(chosen);
  }

  if (self) {
    self->Close();
  }
}

void BoringCommandPalettePopup::DispatchFallbackAction(
    const cp::PaletteItem& item) {
  if (!browser_ || browser_->IsDeleteScheduled()) {
    return;
  }
  base::WeakPtr<BoringCommandPalettePopup> self = weak_factory_.GetWeakPtr();

  switch (item.kind) {
    case cp::ItemKind::kOpenTab:
      if (ActivateTabInBrowser(browser_.get(), item.tab_id)) {
        return;
      }
      if (Profile* profile = browser_->GetProfile()) {
        if (GlobalBrowserCollection* collection =
                GlobalBrowserCollection::GetInstance()) {
          collection->ForEach([&](BrowserWindowInterface* candidate) {
            if (!candidate || candidate == browser_.get() ||
                !IsPaletteEligibleWindow(candidate)) {
              return true;
            }
            if (!ProfilesMatchForPalette(profile, candidate->GetProfile())) {
              return true;
            }
            return !ActivateTabInBrowser(candidate, item.tab_id);
          });
        }
      }
      return;
    case cp::ItemKind::kEarlierTab:
      if (Profile* profile = browser_->GetProfile()) {
        if (boring::earlier::EarlierTabsService* earlier =
                boring::earlier::EarlierTabsService::Get(profile)) {
          earlier->Reopen(item.target_id, browser_.get());
        }
      }
      return;
    case cp::ItemKind::kWorkspaceSwitch:
      if (Profile* profile = browser_->GetProfile()) {
        if (boring::workspaces::WorkspaceController* ws_ctrl =
                boring::workspaces::WorkspaceController::GetForProfile(
                    profile)) {
          ws_ctrl->SwitchToWorkspace(item.target_id);
        }
      }
      return;
    case cp::ItemKind::kQuickAction:
      switch (item.action_id) {
        case cp::BuiltinActionId::kOpenProtectionSettings:
          chrome::ExecuteCommand(browser_.get(), IDC_BORING_PROTECTION);
          return;
        case cp::BuiltinActionId::kForgetSession:
          chrome::ExecuteCommand(browser_.get(), IDC_BORING_FORGET_SESSION);
          return;
        case cp::BuiltinActionId::kMuteAllMediaTabs:
          if (Profile* profile = browser_->GetProfile()) {
            if (boring::media::MediaHubController* media =
                    boring::media::MediaHubController::GetForProfile(profile)) {
              media->MuteAll();
            }
          }
          if (self && self->browser_) {
            if (TabStripModel* strip = self->browser_->GetTabStripModel()) {
              for (int i = 0; i < strip->count(); ++i) {
                if (tabs::TabInterface* tab = strip->GetTabAtIndex(i)) {
                  if (content::WebContents* wc = tab->GetContents();
                      wc && wc->IsCurrentlyAudible()) {
                    wc->SetAudioMuted(true);
                  }
                }
              }
            }
          }
          return;
        case cp::BuiltinActionId::kCaptureScreenshotRegion:
        case cp::BuiltinActionId::kCaptureScreenshotFullPage:
          if (TabStripModel* strip = browser_->GetTabStripModel()) {
            if (content::WebContents* wc = strip->GetActiveWebContents()) {
              const bool interactive_region =
                  item.action_id ==
                  cp::BuiltinActionId::kCaptureScreenshotRegion;
              // Post to the next UI turn so the command palette closes cleanly
              // before the crosshair overlay or surface copy runs.
              base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
                  FROM_HERE,
                  base::BindOnce(&LaunchScreenshotForContents, wc->GetWeakPtr(),
                                 interactive_region));
            }
          }
          return;
        case cp::BuiltinActionId::kTranslatePage:
          if (TabStripModel* strip = browser_->GetTabStripModel()) {
            if (content::WebContents* wc = strip->GetActiveWebContents();
                wc && !wc->IsBeingDestroyed()) {
              boring::translate::TranslateTabHelper::CreateForWebContents(wc);
              if (boring::translate::TranslateTabHelper* helper =
                      boring::translate::TranslateTabHelper::FromWebContents(
                          wc)) {
                helper->RequestTranslate(
                    boring::translate::DownloadTrigger::kExplicitUserRequest,
                    /*user_gesture_confirmed=*/true);
              }
            }
          }
          return;
        case cp::BuiltinActionId::kToggleReaderMode:
          if (TabStripModel* strip = browser_->GetTabStripModel()) {
            LaunchReaderModeForContents(strip->GetActiveWebContents());
          }
          return;
        case cp::BuiltinActionId::kSyncEncryptedFolderNow:
          if (Profile* profile = browser_->GetProfile()) {
            if (!profile->IsOffTheRecord() && !profile->IsGuestSession()) {
              if (boring::folder_copy::FolderSyncService* sync =
                      boring::folder_copy::FolderSyncService::Get(profile);
                  sync && sync->IsUnlocked() && !sync->SyncDir().empty()) {
                sync->SyncNow(/*force_allow_wipe=*/false, base::DoNothing());
                return;
              }
            }
            NavigateParams params(browser_.get(),
                                  GURL("chrome://boring-protection#folder-sync"),
                                  ui::PAGE_TRANSITION_AUTO_BOOKMARK);
            params.disposition = WindowOpenDisposition::kNewForegroundTab;
            Navigate(&params);
          }
          return;
        case cp::BuiltinActionId::kToggleSideTabs:
          chrome::ExecuteCommand(browser_.get(), IDC_TOGGLE_VERTICAL_TABS);
          return;
        case cp::BuiltinActionId::kToggleSplitView:
          if (TabStripModel* strip = browser_->GetTabStripModel();
              strip && strip->GetActiveTab()) {
            chrome::ExecuteCommand(browser_.get(), IDC_NEW_SPLIT_TAB);
          }
          return;
        case cp::BuiltinActionId::kCloseDuplicateTabs:
          if (TabStripModel* strip = browser_->GetTabStripModel();
              strip && strip->count() > 1) {
            const std::vector<cp::TabCleanupEntry> snapshot =
                SnapshotTabStripEntries(strip);
            const std::vector<int> to_close =
                cp::PlanCloseDuplicateTabs(snapshot);
            for (int idx : to_close) {
              if (!self || !self->browser_ ||
                  self->browser_->IsDeleteScheduled()) {
                break;
              }
              TabStripModel* live_strip = self->browser_->GetTabStripModel();
              if (!live_strip || idx < 0 || idx >= live_strip->count() ||
                  live_strip->count() <= 1) {
                continue;
              }
              live_strip->CloseWebContentsAt(
                  idx, TabCloseTypes::CLOSE_USER_GESTURE |
                           TabCloseTypes::CLOSE_CREATE_HISTORICAL_TAB);
            }
          }
          return;
        case cp::BuiltinActionId::kSleepBackgroundTabs:
        case cp::BuiltinActionId::kSleepHeavyTabs:
          if (TabStripModel* strip = browser_->GetTabStripModel();
              strip && strip->count() > 1 &&
              performance_manager::PerformanceManager::IsAvailable()) {
            const std::vector<cp::TabCleanupEntry> snapshot =
                SnapshotTabStripEntries(strip);
            const std::vector<std::string> never_sleep =
                CollectNeverSleepSites(browser_->GetProfile());
            const std::vector<int> to_sleep =
                item.action_id == cp::BuiltinActionId::kSleepHeavyTabs
                    ? cp::PlanSleepHeavyTabs(snapshot, never_sleep)
                    : cp::PlanSleepBackgroundTabs(snapshot, never_sleep);
            std::vector<base::WeakPtr<content::WebContents>> targets;
            targets.reserve(to_sleep.size());
            for (int idx : to_sleep) {
              if (idx < 0 || idx >= strip->count()) {
                continue;
              }
              if (content::WebContents* wc = strip->GetWebContentsAt(idx);
                  wc && !wc->IsBeingDestroyed()) {
                targets.push_back(wc->GetWeakPtr());
              }
            }
            performance_manager::mechanism::PageDiscarder discarder;
            for (const base::WeakPtr<content::WebContents>& wc : targets) {
              if (!self || !self->browser_ ||
                  self->browser_->IsDeleteScheduled()) {
                break;
              }
              if (!wc || wc->IsBeingDestroyed()) {
                continue;
              }
              base::WeakPtr<performance_manager::PageNode> page_node =
                  performance_manager::PerformanceManager::
                      GetPrimaryPageNodeForWebContents(wc.get());
              if (!page_node) {
                continue;
              }
              if (const auto* live =
                      performance_manager::PageLiveStateDecorator::Data::
                          FromPageNode(page_node.get());
                  live && (!live->IsAutoDiscardable() || live->IsDiscarded())) {
                continue;
              }
              discarder.DiscardPageNode(
                  page_node.get(),
                  ::mojom::LifecycleUnitDiscardReason::EXTERNAL);
            }
          }
          return;
        case cp::BuiltinActionId::kMuteOtherTabs:
          if (TabStripModel* strip = browser_->GetTabStripModel();
              strip && strip->count() > 0) {
            const std::vector<cp::TabCleanupEntry> snapshot =
                SnapshotTabStripEntries(strip);
            const std::vector<int> to_mute = cp::PlanMuteOtherTabs(snapshot);
            for (int idx : to_mute) {
              if (!self || !self->browser_ ||
                  self->browser_->IsDeleteScheduled()) {
                break;
              }
              TabStripModel* live_strip = self->browser_->GetTabStripModel();
              if (!live_strip || idx < 0 || idx >= live_strip->count()) {
                continue;
              }
              if (content::WebContents* wc = live_strip->GetWebContentsAt(idx);
                  wc && !wc->IsBeingDestroyed()) {
                wc->SetAudioMuted(true);
              }
            }
          }
          return;
        case cp::BuiltinActionId::kReopenClosedTab:
          if (Profile* profile = browser_->GetProfile();
              profile && !profile->IsOffTheRecord() &&
              !profile->IsGuestSession()) {
            chrome::ExecuteCommand(browser_.get(), IDC_RESTORE_TAB);
          }
          return;
        case cp::BuiltinActionId::kOpenCrashDiagnostics: {
          NavigateParams params(browser_.get(), GURL("chrome://boring-crashes"),
                                ui::PAGE_TRANSITION_AUTO_BOOKMARK);
          params.disposition = WindowOpenDisposition::kNewForegroundTab;
          Navigate(&params);
          return;
        }
        case cp::BuiltinActionId::kOpenGraphicsDiagnostics: {
          NavigateParams params(browser_.get(),
                                GURL("chrome://boring-protection#graphics"),
                                ui::PAGE_TRANSITION_AUTO_BOOKMARK);
          params.disposition = WindowOpenDisposition::kNewForegroundTab;
          Navigate(&params);
          return;
        }
        case cp::BuiltinActionId::kAutoGroupTabsBySite:
          AutoGroupTabsForBrowser(browser_.get());
          return;
        case cp::BuiltinActionId::kSplitSwapPanes:
          SwapSplitPanesForBrowser(browser_.get());
          return;
        case cp::BuiltinActionId::kSplitToggleLayout:
          ToggleSplitLayoutForBrowser(browser_.get());
          return;
        case cp::BuiltinActionId::kSplitCycleRatio:
          CycleSplitRatioForBrowser(browser_.get());
          return;
        case cp::BuiltinActionId::kSplitUnsplit:
          UnsplitActiveTabForBrowser(browser_.get());
          return;
        case cp::BuiltinActionId::kNone:
          return;
      }
      return;
    case cp::ItemKind::kBookmark:
      if (Profile* profile = browser_->GetProfile()) {
        int64_t node_id = 0;
        if (base::StringToInt64(item.target_id, &node_id)) {
          if (bookmarks::BookmarkModel* bm =
                  BookmarkModelFactory::GetForBrowserContextIfExists(profile);
              bm && bm->loaded()) {
            if (const bookmarks::BookmarkNode* node =
                    bookmarks::GetBookmarkNodeByID(bm, node_id);
                node && node->is_url() && node->url().is_valid()) {
              NavigateParams params(browser_.get(), node->url(),
                                    ui::PAGE_TRANSITION_AUTO_BOOKMARK);
              params.disposition = WindowOpenDisposition::kNewForegroundTab;
              Navigate(&params);
            }
          }
        }
      }
      return;
    case cp::ItemKind::kHistory:
      if (Profile* profile = browser_->GetProfile();
          profile && !profile->IsOffTheRecord() && !profile->IsGuestSession()) {
        auto it = history_urls_by_id_.find(item.id);
        if (it != history_urls_by_id_.end() && it->second.is_valid() &&
            it->second.SchemeIsHTTPOrHTTPS()) {
          NavigateParams params(browser_.get(), it->second,
                                ui::PAGE_TRANSITION_AUTO_BOOKMARK);
          params.disposition = WindowOpenDisposition::kNewForegroundTab;
          Navigate(&params);
        }
      }
      return;
    case cp::ItemKind::kWorkspaceMoveTab:
      if (Profile* profile = browser_->GetProfile();
          profile && !profile->IsOffTheRecord() && !profile->IsGuestSession()) {
        if (boring::workspaces::WorkspaceController* ws_ctrl =
                boring::workspaces::WorkspaceController::GetForProfile(
                    profile)) {
          boring::workspaces::TabId active_tid =
              boring::workspaces::kInvalidTabId;
          if (TabStripModel* strip = browser_->GetTabStripModel()) {
            active_tid = TabIdFromInterface(strip->GetActiveTab());
          }
          ws_ctrl->MoveActiveTabToWorkspace(item.target_id, active_tid);
        }
      }
      return;
    case cp::ItemKind::kContainerOpen:
      if (Profile* profile = browser_->GetProfile();
          profile && !profile->IsOffTheRecord() && !profile->IsGuestSession()) {
        GURL target_url;
        if (TabStripModel* strip = browser_->GetTabStripModel()) {
          if (content::WebContents* active_wc = strip->GetActiveWebContents()) {
            const GURL& current = active_wc->GetLastCommittedURL();
            if (current.is_valid() && current.SchemeIsHTTPOrHTTPS()) {
              target_url = current;
            }
          }
        }
        // Restrict container launches strictly to HTTP(S) pages so internal
        // chrome:// WebUI never runs inside a non-default StoragePartition.
        if (!target_url.is_valid() || !target_url.SchemeIsHTTPOrHTTPS()) {
          return;
        }
        const content::StoragePartitionConfig config =
            boring::containers::CreateContainerPartitionConfig(profile,
                                                               item.target_id);
        if (config.is_default()) {
          // SiteInstance::CreateForFixedStoragePartition() CHECKs
          // !partition_config.is_default(), so open the default ("Personal")
          // container via normal navigation instead.
          NavigateParams nav_params(browser_.get(), target_url,
                                    ui::PAGE_TRANSITION_LINK);
          nav_params.disposition = WindowOpenDisposition::kNewForegroundTab;
          Navigate(&nav_params);
          return;
        }
        scoped_refptr<content::SiteInstance> site_instance =
            content::SiteInstance::CreateForFixedStoragePartition(
                profile, target_url, config);
        if (site_instance) {
          content::WebContents::CreateParams create_params(
              profile, std::move(site_instance));
          create_params.opener_suppressed = true;
          std::unique_ptr<content::WebContents> new_contents =
              content::WebContents::Create(create_params);
          if (new_contents) {
            NavigateParams nav_params(browser_.get(), std::move(new_contents));
            nav_params.disposition = WindowOpenDisposition::kNewForegroundTab;
            Navigate(&nav_params);
            if (content::WebContents* inserted =
                    nav_params.navigated_or_inserted_contents) {
              content::NavigationController::LoadURLParams load_params(
                  target_url);
              load_params.transition_type = ui::PAGE_TRANSITION_LINK;
              load_params.has_user_gesture = true;
              inserted->GetController().LoadURLWithParams(load_params);
            }
          }
        }
      }
      return;
    case cp::ItemKind::kContainerClearCookies:
      if (Profile* profile = browser_->GetProfile();
          profile && !profile->IsOffTheRecord() && !profile->IsGuestSession()) {
        boring::containers::ClearContainerStorageData(profile, item.target_id,
                                                      base::DoNothing());
      }
      return;
    case cp::ItemKind::kSessionSave:
      if (Profile* profile = browser_->GetProfile();
          IsRegularNamedSessionProfile(profile) &&
          !profile->GetPath().empty()) {
        const int64_t now_ms = NowEpochMs();
        sg::SessionSnapshot snapshot =
            CaptureAllNormalWindowsForProfile(profile, now_ms);
        if (!snapshot.IsEmpty()) {
          std::string session_name =
              sg::SanitizeNamedSessionName(item.target_id);
          if (session_name.empty()) {
            session_name = sg::GenerateDefaultSessionName(now_ms);
          }
          NamedSessionsIoTaskRunner()->PostTask(
              FROM_HERE,
              base::BindOnce(&SaveNamedSessionOnWorker,
                             profile->GetPath().AsUTF8Unsafe(),
                             std::move(session_name), std::move(snapshot),
                             now_ms));
        }
      }
      return;
    case cp::ItemKind::kSessionRestore:
      if (Profile* profile = browser_->GetProfile();
          IsRegularNamedSessionProfile(profile)) {
        auto it = named_sessions_by_id_.find(item.target_id);
        if (it != named_sessions_by_id_.end()) {
          RestoreNamedSessionIntoNewWindows(profile, it->second);
        }
      }
      return;
    case cp::ItemKind::kSessionDelete:
      if (Profile* profile = browser_->GetProfile();
          IsRegularNamedSessionProfile(profile) &&
          !profile->GetPath().empty() && !item.target_id.empty()) {
        named_sessions_by_id_.erase(item.target_id);
        NamedSessionsIoTaskRunner()->PostTask(
            FROM_HERE,
            base::BindOnce(&DeleteNamedSessionOnWorker,
                           profile->GetPath().AsUTF8Unsafe(), item.target_id));
      }
      return;
    case cp::ItemKind::kPanicLockdown:
      ExecutePanicLockdownForBrowser(browser_.get());
      return;
    case cp::ItemKind::kFamilySafetyAudit:
      CopyFamilySafetyAuditForBrowser(browser_.get());
      return;
  }
}

void BoringCommandPalettePopup::DetachChildReferences() {
  row_buttons_.clear();
  results_container_ = nullptr;
  scroll_view_ = nullptr;
  status_label_ = nullptr;
  scope_pill_label_ = nullptr;
  scope_pill_container_ = nullptr;
  contents_ = nullptr;
}

void BoringCommandPalettePopup::OnBrowserDidClose(
    BrowserWindowInterface* browser) {
  if (alive_guard_) {
    alive_guard_->store(false, std::memory_order_release);
  }
  CancelPendingHistoryQueries();
  CancelPendingNamedSessionLoads();
  history_urls_by_id_.clear();
  named_sessions_by_id_.clear();
  browser_did_close_subscription_ = {};
  browser_ = nullptr;
  close_pending_ = true;

  auto& palettes = LivePalettes();
  auto it = palettes.find(browser);
  if (it != palettes.end() && it->second.get() == this) {
    // Synchronously close and erase before Browser dies so neither
    // raw_ptr<BrowserWindowInterface> nor Widget can dangle or leak.
    closed_.Reset();
    std::unique_ptr<BoringCommandPalettePopup> doomed = std::move(it->second);
    palettes.erase(it);
    doomed->Close();
    return;
  }

  Close();
}

void BoringCommandPalettePopup::OnCloseRequested(
    views::Widget::ClosedReason /*reason*/) {
  CancelPendingHistoryQueries();
  CancelPendingNamedSessionLoads();
  close_pending_ = true;
  if (closed_) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, std::move(closed_));
  }
}
