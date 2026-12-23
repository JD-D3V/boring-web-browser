// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_UPDATE_BROWSER_UPDATER_H_
#define COMPONENTS_BORING_UPDATE_BROWSER_UPDATER_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/callback_list.h"
#include "base/files/file_path.h"
#include "base/functional/callback_forward.h"
#include "components/boring/update/delta_patch.h"
#include "components/boring/update/update_policy.h"

namespace content {
class BrowserContext;
}

namespace boring {

// Keeps an installed browser up to date, through WinSparkle
// (https://winsparkle.org), gated behind our update_policy appcast pre-flight.
// For installed copies, a bounded (64 KB) pre-flight fetches and parses the
// appcast XML, validates version monotonicity (blocking downgrades and
// same-Chromium replays), pinned enclosure host, Ed25519 signature syntax,
// optional/present SHA-256 syntax, feed freshness, and retry backoff before
// WinSparkle is ever allowed to run.
//
// For portable zip copies (kNotInstalled), the same read-only appcast
// pre-flight runs (off in OTR and when disabled) to notify users of newer
// security releases with a link to the official release page without ever
// downloading or overwriting portable files.
//
// Separate from the blocking lists on purpose: different feed, different
// key, different schedule. A browser update is code, a list is data.
//
// Everything here runs on the UI thread.
class BrowserUpdater {
 public:
  // Why a copy of the browser cannot update itself, if it cannot.
  enum class State {
    kStarting,      // Still loading, ask again shortly.
    kReady,         // Updates work.
    kNoKey,         // This build trusts no update key, so it asks nothing.
    kNotInstalled,  // A portable copy, not one the installer put there.
    kNoLibrary,     // WinSparkle.dll is missing or not the one we expect.
    kDisabled,      // Turned off on the command line.
  };

  // Parsed metadata from the first <item> in an appcast XML document.
  struct ParsedAppcastItem {
    std::string version;
    std::string enclosure_url;
    std::string ed_signature;
    std::string sha256;
    uint64_t length_bytes = 0;
    int64_t published_unix_seconds = 0;
    std::vector<update::DeltaOffer> deltas;
  };
  using AppcastItem = ParsedAppcastItem;

  // Read-only update availability and recovery messaging for portable zip
  // copies (State::kNotInstalled). Never auto-downloads or modifies files.
  struct PortableUpdateStatus {
    bool checked = false;
    bool checking = false;
    bool has_update = false;
    std::string latest_version;
    std::string release_url;
    std::string recovery_phase;
    std::string recovery_message;
    std::string recovery_guidance;
  };

  // Current update_policy validation and recovery state for UI reporting on
  // chrome://boring-protection.
  struct RecoveryStatus {
    bool checked = false;
    bool checking = false;
    bool held_by_policy = false;
    bool has_update = false;
    std::string phase;
    std::string last_failure;
    std::string decision;
    std::string latest_version;
    std::string message;
    std::string guidance;
    uint32_t consecutive_failures = 0;
  };

  // Status of the verified BDELTA1 binary delta staging pipeline for installed
  // copies (State::kReady). When ready_to_launch is true, installer_path points
  // to a full installer reconstructed and 3-stage verified via
  // ApplyVerifiedDelta().
  struct StagedDeltaUpdate {
    bool in_flight = false;
    bool ready_to_launch = false;
    bool fell_back_to_full = false;
    std::string from_version;
    std::string target_version;
    base::FilePath installer_path;
    update::DeltaApplyStatus last_status = update::DeltaApplyStatus::kOk;
  };

  // Starts the updater once per browser process; later calls do nothing.
  // |request_exit| closes the browser when WinSparkle has started an
  // installer and wants the old version out of the way.
  static void StartOnce(base::RepeatingClosure request_exit);

  // Provides a non-OTR BrowserContext so appcast pre-flight checks can use
  // Chromium's network service. Off-the-record contexts are ignored.
  static void AttachBrowserContext(content::BrowserContext* context);

  static State GetState();

  // Whether the daily check is on. Stored by WinSparkle, per Windows user.
  static bool IsAutomatic();
  static void SetAutomatic(bool automatic);

  // Look now, running update_policy pre-flight first. For installed copies
  // (kReady), opens WinSparkle's UI only when ValidateUpdateOffer passes. For
  // portable copies (kNotInstalled), refreshes read-only update status only.
  static void CheckNow();
  static void CheckNowForContext(content::BrowserContext* context);

  static PortableUpdateStatus GetPortableUpdateStatus();
  static RecoveryStatus GetRecoveryStatus();
  static StagedDeltaUpdate GetStagedDeltaUpdate();

  // True when enterprise GPO (BoringUpdatesEnabled = 0) disables updates.
  static bool IsDisabledByPolicy();

  // Resolves <user_data_dir>/Updates/base-<installed_version>.exe (or empty if
  // inputs fail strict Boring version validation).
  static base::FilePath ResolveCachedBaseInstallerPath(
      const base::FilePath& user_data_dir,
      std::string_view installed_version);

  // Resolves <user_data_dir>/Updates/staged-<target_version>.exe (or empty if
  // inputs fail strict Boring version validation).
  static base::FilePath ResolveStagedInstallerPath(
      const base::FilePath& user_data_dir,
      std::string_view target_version);

  // Subscribe to pre-flight status changes (notified on UI thread).
  static base::CallbackListSubscription Subscribe(
      base::RepeatingClosure callback);

  // Bounded (<= 64 KB) strict appcast XML parser for the first <item>.
  static std::optional<ParsedAppcastItem> ParseAppcastXml(
      std::string_view xml_body);

  // Selects a policy-validated delta offer matching |current_version| for
  // upgrading to |item.version|, or returns std::nullopt to fall back to the
  // full <enclosure> installer.
  static std::optional<update::DeltaOffer> SelectDeltaOfferForVersion(
      const ParsedAppcastItem& item,
      std::string_view current_version,
      bool allow_localhost_http = false);

  // The version WinSparkle compares against the feed: Chromium's version
  // plus our own release number, e.g. 153.0.8010.52.1.
  static std::string BuildVersion();
};

}  // namespace boring

#endif  // COMPONENTS_BORING_UPDATE_BROWSER_UPDATER_H_
