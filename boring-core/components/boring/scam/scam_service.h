// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_SCAM_SERVICE_H_
#define COMPONENTS_BORING_SCAM_SCAM_SERVICE_H_

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>

#include "base/memory/ref_counted.h"
#include "base/memory/scoped_refptr.h"
#include "base/no_destructor.h"
#include "base/synchronization/lock.h"
#include "base/task/sequenced_task_runner.h"
#include "base/thread_annotations.h"
#include "base/time/time.h"
#include "components/boring/adblock/startup_cache.h"

class GURL;

namespace content {
class BrowserContext;
}  // namespace content

namespace boring {

// One built blocklist, reference counted.
//
// The list is rebuilt when the file on disk changes. Reference counting
// is what makes that safe: a thread part way through a lookup keeps the
// old list alive until it is done, so a refresh never pulls the ground
// out from under a check in progress.
class ScamBlocklist : public base::RefCountedThreadSafe<ScamBlocklist> {
 public:
  explicit ScamBlocklist(ScamHostIndex index);

  ScamBlocklist(const ScamBlocklist&) = delete;
  ScamBlocklist& operator=(const ScamBlocklist&) = delete;

  size_t size() const { return index_.size(); }
  bool ContainsHostOrParent(std::string_view normalized_host,
                            std::string_view registrable_domain) const {
    return index_.ContainsHostOrParent(normalized_host, registrable_domain);
  }

 private:
  friend class base::RefCountedThreadSafe<ScamBlocklist>;
  ~ScamBlocklist();

  ScamHostIndex index_;
};

// Browser process owner of the scam and phishing blocklist. The list is
// plain hosts, one per line, shipped next to the browser and refreshed
// by tools/get_scamlist.py. Parsed into a flat sorted binary cache beside
// the downloaded lists so warm startups load without re-parsing text or
// waiting on the adblock DLL.
class ScamService {
 public:
  // Where the blocklist got to. A failure is worth telling someone
  // about: it means the browser is running with no scam protection.
  enum class Status {
    kLoading,  // not finished yet, or never started
    kReady,    // a list is loaded and being used
    kFailed,   // there is no list, so nothing is being blocked
  };

  static ScamService* GetInstance();

  ScamService(const ScamService&) = delete;
  ScamService& operator=(const ScamService&) = delete;

  // Starts loading the blocklist, and later re-reads it when the file on
  // disk has changed. Call from any thread; cheap to call often.
  void EnsureLoading();

  bool IsReady() const;

  // Where the blocklist got to, and a line explaining a failure.
  Status status() const;
  std::string status_message() const;

  // When the list in use was made, see GetListMadeAt(), so the
  // Protection page can say how old it is. A null Time when none is
  // loaded.
  base::Time list_time() const;

  // True when this page should be blocked with a warning. Main thread.
  //
  // The context decides whose "continue anyway" choices count. They are
  // kept per profile on purpose: waving a warning through in an
  // ordinary window must not also wave it through in an incognito one.
  bool ShouldBlock(content::BrowserContext* context, const GURL& url) const;

  // True when this page's host is on the scam list, whatever "continue
  // anyway" choices were made. For the Passport. Main thread.
  bool IsListed(const GURL& url) const;

  // Remembers that the user chose to continue to this host, for the
  // rest of this run, in this profile only. Main thread.
  void AllowHostForSession(content::BrowserContext* context,
                           const std::string& host);

  // Takes back every "continue anyway" this profile made for a site: the
  // site itself and the hosts under it. For "Forget this site". Main thread.
  void ForgetSiteForSession(content::BrowserContext* context,
                            const std::string& site);

 private:
  friend class base::NoDestructor<ScamService>;

  ScamService();
  ~ScamService() = default;

  void PostLoad();
  void LoadOnBackgroundThread();

  // The list in use right now, or null when there is none.
  scoped_refptr<ScamBlocklist> current() const;

  const scoped_refptr<base::SequencedTaskRunner> load_runner_;

  std::atomic<bool> load_started_{false};
  LoadCoalescer load_coalescer_;
  // When the file was last looked at, so we do not stat it per request.
  std::atomic<int64_t> last_checked_us_{0};

  mutable base::Lock lock_;
  scoped_refptr<ScamBlocklist> list_ GUARDED_BY(lock_);
  // Modification time of the file the current list was built from.
  int64_t loaded_mtime_us_ GUARDED_BY(lock_) = 0;
  // What list_time() answers.
  base::Time list_time_ GUARDED_BY(lock_);
  Status status_ GUARDED_BY(lock_) = Status::kLoading;
  std::string status_message_ GUARDED_BY(lock_);
};

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_SCAM_SERVICE_H_
