// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_LISTS_SCRIPTLET_UPDATER_H_
#define COMPONENTS_BORING_LISTS_SCRIPTLET_UPDATER_H_

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/no_destructor.h"
#include "base/sequence_checker.h"
#include "base/synchronization/lock.h"
#include "base/thread_annotations.h"
#include "base/time/time.h"
#include "url/gurl.h"

class PrefService;

namespace network {
class SharedURLLoaderFactory;
class SimpleURLLoader;
}  // namespace network

namespace boring {

// Downloads reviewed, ECDSA P-256 signed uBlock Origin scriptlet bundles from
// the dedicated "scriptlets" release tag, strictly separate from daily filter
// list updates.
//
// Security invariants:
//   - Requires a valid ECDSA P-256 signature (`scriptlets.json.sig`) verified
//     with `crypto::sign::Verify` against pinned build keys BEFORE parsing the
//     manifest.
//   - Enforces strict monotonic versioning: `version > shipped && version >
//     downloaded` and `IsRealListVersion(version, today)`.
//   - Enforces exact byte size (`<= 2 MB`), exact SHA-256, strict JSON schema,
//     and a live `boring_resources_new()` parse check BEFORE atomic
//     `base::ReplaceFile` into `<DownloadedListDir>/scriptlets/resources.json`
//     and its verified marker.
//   - Respects `prefs::kBoringScriptletHotUpdates`,
//     `--disable-boring-list-updates`, and OTR silence (never runs in private
//     windows).
//
// Lives on the UI thread; disk reads, JSON/FFI validation, and atomic installs
// run on the thread pool.
class ScriptletUpdater {
 public:
  struct Status {
    Status();
    Status(const Status&);
    Status& operator=(const Status&);
    ~Status();

    base::Time checked_at;
    int shipped_version = 0;
    std::string shipped_tag;
    int downloaded_version = 0;
    std::string downloaded_tag;
    std::string downloaded_commit;
    int active_version = 0;
    std::string active_tag;
    bool using_hot_update = false;
    // Outcome of last check: ok, network, signature, manifest, content, stale,
    // or empty if no check has run yet.
    std::string outcome;
  };

  static ScriptletUpdater* GetInstance();

  ScriptletUpdater(const ScriptletUpdater&) = delete;
  ScriptletUpdater& operator=(const ScriptletUpdater&) = delete;

  // Reads current shipped vs verified hot-update scriptlet state from disk.
  // Blocking I/O: call on a thread-pool sequence.
  static Status ReadStatus();

  // Checks for a newer signed scriptlet bundle when enabled and due.
  // Pass only a regular (non-OTR) profile's loader factory.
  void MaybeCheck(const PrefService* prefs,
                  scoped_refptr<network::SharedURLLoaderFactory> factory);

  // Updates the pref/GPO disabled state safely without holding a raw
  // PrefService* across async startup delays, cancelling any pending delayed
  // check immediately when disabled.
  void NotifyPrefChanged(const PrefService* prefs);

  // Registers a thread-safe callback invoked whenever a new verified scriptlet
  // bundle is atomically installed on disk (used by AdblockService to hot-swap
  // active engines immediately).
  void AddUpdateCallback(base::RepeatingClosure callback);

  // Where signed scriptlet manifests live, ending in a slash.
  static GURL GetFeedUrl();

  static bool CanUpdate();
  static bool IsEnabled(const PrefService* prefs);

  // Pure JSON structure validator exposed for defense-in-depth checks before
  // `boring_resources_new()` parsing.
  static bool ValidateResourcesJsonStructure(std::string_view json_text);

  // Semver comparison (`actual >= minimum`), e.g. "0.13.3" >= "0.13.3".
  static bool IsCrateVersionAtLeast(std::string_view actual,
                                    std::string_view minimum);

 private:
  friend class base::NoDestructor<ScriptletUpdater>;

  struct Local {
    bool worth_asking = false;
    bool has_verified_copy = false;
    int shipped_version = 0;
    int downloaded_version = 0;
    std::string downloaded_sha256;
    std::string downloaded_tag;
    std::string downloaded_commit;
    int64_t downloaded_size = 0;
  };

  struct Offer {
    int version = 0;
    int64_t size = 0;
    std::string sha256;
    std::string ubo_tag;
    std::string ubo_commit;
    std::string min_engine_crate_version;
  };

  ScriptletUpdater();
  ~ScriptletUpdater();

  static Local LookAtWhatWeHave();
  static bool ValidateAndSave(Offer offer, std::string body);
  static void RecordOutcome(const Local& local, std::string outcome);

  void RegisterAtExitCleanupOnce();
  void ResetForShutdown();
  void StartScheduledCheck(
      scoped_refptr<network::SharedURLLoaderFactory> factory);
  void StartCheck(scoped_refptr<network::SharedURLLoaderFactory> factory);
  void OnLookedAtDisk(Local local);
  void OnManifest(std::optional<std::string> body);
  void OnManifestSignature(std::optional<std::string> body);
  void ApplyManifest();
  void LimitRedirects();
  void OnResourcesDownloaded(std::optional<std::string> body);
  void OnResourcesSaved(bool saved);
  void NotifyUpdated();
  void FinishWith(std::string_view outcome);
  void Finish();

  scoped_refptr<network::SharedURLLoaderFactory> factory_;
  std::unique_ptr<network::SimpleURLLoader> loader_;
  Local local_;
  Offer offer_;
  std::string manifest_;
  bool running_ = false;
  bool check_scheduled_ = false;
  bool startup_deferred_ = false;
  bool at_exit_registered_ = false;
  bool asked_ = false;
  bool saved_ok_ = false;
  // Mirrors the latest observed `boring.lists.scriptlet_hot_updates` pref/GPO
  // value so StartScheduledCheck honors a disable toggled during the 20s
  // startup delay without storing a raw PrefService*.
  std::atomic<bool> disabled_by_pref_{false};
  base::TimeTicks last_disk_check_;
  std::string outcome_;

  base::Lock callbacks_lock_;
  std::vector<base::RepeatingClosure> update_callbacks_
      GUARDED_BY(callbacks_lock_);

  SEQUENCE_CHECKER(sequence_checker_);
  base::WeakPtrFactory<ScriptletUpdater> weak_factory_{this};
};

}  // namespace boring

#endif  // COMPONENTS_BORING_LISTS_SCRIPTLET_UPDATER_H_
