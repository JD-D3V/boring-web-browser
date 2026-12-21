// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/scam_service.h"

#include <memory>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/containers/span.h"
#include "base/files/file.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/files/memory_mapped_file.h"
#include "base/functional/bind.h"
#include "base/hash/sha1.h"
#include "base/logging.h"
#include "base/memory/ref_counted.h"
#include "base/strings/string_util.h"
#include "base/supports_user_data.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "url/gurl.h"

#include "components/boring/adblock/startup_cache.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/lists/list_paths.h"

namespace boring {

namespace {
// How often the file is looked at again. Long enough that it costs
// nothing per navigation, short enough that a refreshed list is picked
// up without restarting the browser.
constexpr base::TimeDelta kCheckInterval = base::Minutes(30);

// A list with fewer hosts than this is treated as broken (only comments, no
// host lines), not as "ready", so the Protection page never says scam
// protection works while it blocks nothing. Real lists hold tens of
// thousands. The development stand-in that tools/apply.py stages and the
// smoke test lists hold a few more than this (tools/tests/test_scamlist.py
// checks that).
constexpr size_t kMinHosts = 10;

// Hosts this profile chose to continue to, kept on the browser context
// so they die with the profile and never reach another one.
constexpr char kAllowedHostsKey[] = "boring_scam_allowed_hosts";

// Binary cache of the pre-parsed sorted scam host index, beside the adblock
// engine caches so --boring-list-dir isolates tests automatically.
constexpr base::FilePath::CharType kEngineCacheDir[] =
    FILE_PATH_LITERAL("engine-cache");
constexpr base::FilePath::CharType kScamCacheFile[] =
    FILE_PATH_LITERAL("scamlist.dat");
constexpr size_t kMaxScamCacheBytes = 160 * 1024 * 1024;

base::FilePath ScamCachePath() {
  const base::FilePath dir = GetDownloadedListDir();
  if (dir.empty()) {
    return base::FilePath();
  }
  return dir.Append(kEngineCacheDir).Append(kScamCacheFile);
}

void SaveScamCache(const base::FilePath& path,
                   const ScamHostIndex& index,
                   uint64_t stat_fingerprint,
                   const base::SHA1Digest& content_sha1) {
  if (path.empty() || !base::CreateDirectory(path.DirName())) {
    return;
  }
  const std::vector<uint8_t> bytes =
      SerializeScamHostIndex(index, stat_fingerprint, content_sha1);
  if (bytes.empty()) {
    return;
  }
  const base::FilePath part = path.AddExtensionASCII(".part");
  if (!base::WriteFile(part, bytes) || !base::ReplaceFile(part, path, nullptr)) {
    base::DeleteFile(part);
  }
}

bool HostIsListed(const ScamBlocklist& list, std::string_view raw_host) {
  std::string normalized = base::ToLowerASCII(raw_host);
  while (!normalized.empty() && normalized.back() == '.') {
    normalized.pop_back();
  }
  if (normalized.empty()) {
    return false;
  }
  const std::string registrable =
      net::registry_controlled_domains::GetDomainAndRegistry(
          normalized,
          net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  if (registrable.empty()) {
    return false;
  }
  return list.ContainsHostOrParent(normalized, registrable);
}

class AllowedHosts : public base::SupportsUserData::Data {
 public:
  std::set<std::string> hosts;
};

// Returns this profile's allow list, making it on first use. Pass
// create=false to look without creating one.
AllowedHosts* GetAllowedHosts(content::BrowserContext* context, bool create) {
  if (!context) {
    return nullptr;
  }
  auto* allowed =
      static_cast<AllowedHosts*>(context->GetUserData(kAllowedHostsKey));
  if (!allowed && create) {
    auto owned = std::make_unique<AllowedHosts>();
    allowed = owned.get();
    context->SetUserData(kAllowedHostsKey, std::move(owned));
  }
  return allowed;
}
}  // namespace

ScamBlocklist::ScamBlocklist(ScamHostIndex index) : index_(std::move(index)) {}

ScamBlocklist::~ScamBlocklist() = default;

// static
ScamService* ScamService::GetInstance() {
  static base::NoDestructor<ScamService> instance;
  return instance.get();
}

ScamService::ScamService()
    : load_runner_(base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE})) {}

void ScamService::PostLoad() {
  if (!load_coalescer_.RequestLoad()) {
    return;
  }
  load_runner_->PostTask(
      FROM_HERE, base::BindOnce(&ScamService::LoadOnBackgroundThread,
                                base::Unretained(this)));
}

void ScamService::EnsureLoading() {
  const int64_t now_us =
      base::Time::Now().ToDeltaSinceWindowsEpoch().InMicroseconds();

  if (!load_started_.exchange(true)) {
    last_checked_us_.store(now_us, std::memory_order_relaxed);
    PostLoad();
    return;
  }

  // Already loaded once. Look for a newer list now and then. Reading the
  // file's timestamp touches the disk, so it is rate limited here rather
  // than done on every navigation.
  int64_t last = last_checked_us_.load(std::memory_order_relaxed);
  if (now_us - last < kCheckInterval.InMicroseconds()) {
    return;
  }
  if (!last_checked_us_.compare_exchange_strong(last, now_us,
                                                std::memory_order_relaxed)) {
    // Another thread got there first, and is doing the check.
    return;
  }
  PostLoad();
}

void ScamService::LoadOnBackgroundThread() {
  load_coalescer_.BeginRun();

  auto fail = [this](const std::string& why) {
    base::AutoLock lock(lock_);
    // A refresh that fails leaves the list already in use alone. Only
    // say protection is off when there is genuinely nothing loaded.
    if (!list_) {
      status_ = Status::kFailed;
      status_message_ = why;
    }
  };

  // Whichever copy is newer: the one that shipped with the browser, or
  // one the updater has downloaded since.
  const base::FilePath path = GetListPath(ListKind::kScam);
  base::File::Info info;
  if (path.empty() || !base::GetFileInfo(path, &info)) {
    LOG(ERROR) << "boring scam: no blocklist to load, scam protection is OFF";
    fail("the blocklist file is missing");
    return;
  }
  if (info.size <= 0) {
    LOG(ERROR) << "boring scam: blocklist at " << path
               << " is empty or unreadable, scam protection is OFF";
    fail("the blocklist file is empty or unreadable");
    return;
  }
  const int64_t mtime_us =
      info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
  {
    base::AutoLock lock(lock_);
    if (list_ && mtime_us == loaded_mtime_us_) {
      return;  // Nothing has changed since we read it.
    }
  }

  const base::FilePath cache_path = ScamCachePath();
  const uint64_t stat_fingerprint = ComputeScamStatFingerprint(
      {path.AsUTF8Unsafe(), info.size, mtime_us});

  ScamHostIndex index;
  bool loaded = false;
  bool from_cache = false;
  base::SHA1Digest content_sha1 = {};
  bool have_text = false;
  std::string text;

  // Scope the memory mapping so the cache file handle is always closed before
  // SaveScamCache replaces it on Windows.
  {
    base::MemoryMappedFile mapped;
    ScamCacheHeader cache_header;
    bool header_ok = false;
    if (!cache_path.empty() && mapped.Initialize(cache_path) &&
        mapped.IsValid() && mapped.length() <= kMaxScamCacheBytes) {
      header_ok = ParseScamCacheHeader(mapped.bytes(), &cache_header);
    }

    bool tried_deserialize = false;
    if (header_ok && cache_header.stat_fingerprint == stat_fingerprint) {
      tried_deserialize = true;
      if (DeserializeScamHostIndex(mapped.bytes(), &index)) {
        loaded = true;
        from_cache = true;
      }
    }

    if (!loaded) {
      if (!base::ReadFileToString(path, &text) || text.empty()) {
        LOG(ERROR) << "boring scam: blocklist at " << path
                   << " is empty or unreadable, scam protection is OFF";
        fail("the blocklist file is empty or unreadable");
        return;
      }
      have_text = true;
      content_sha1 = base::SHA1Hash(base::as_byte_span(text));
      if (header_ok && !tried_deserialize &&
          cache_header.content_sha1 == content_sha1 &&
          DeserializeScamHostIndex(mapped.bytes(), &index)) {
        loaded = true;
        from_cache = true;
      }
    }
  }

  if (!loaded) {
    if (!have_text) {
      fail("the blocklist file is empty or unreadable");
      return;
    }
    index = BuildScamHostIndex(text);
  }

  const size_t hosts = index.size();
  if (hosts < kMinHosts) {
    LOG(ERROR) << "boring scam: blocklist has only " << hosts
               << " hosts, scam protection is OFF";
    fail("the blocklist has too few hosts");
    return;
  }
  if (!from_cache) {
    SaveScamCache(cache_path, index, stat_fingerprint, content_sha1);
  }

  auto built = base::MakeRefCounted<ScamBlocklist>(std::move(index));
  const base::Time made_at = GetListMadeAt(path, info.last_modified);
  {
    base::AutoLock lock(lock_);
    // Dropping the old reference here does not free anything that is
    // still being read; the last holder frees it.
    list_ = std::move(built);
    loaded_mtime_us_ = mtime_us;
    list_time_ = made_at;
    status_ = Status::kReady;
    status_message_.clear();
  }
  VLOG(1) << "boring scam: ready, " << hosts << " hosts"
          << (from_cache ? " (cache)" : " (parsed)");
}

scoped_refptr<ScamBlocklist> ScamService::current() const {
  base::AutoLock lock(lock_);
  return list_;
}

bool ScamService::IsReady() const {
  return status() == Status::kReady;
}

ScamService::Status ScamService::status() const {
  base::AutoLock lock(lock_);
  return status_;
}

std::string ScamService::status_message() const {
  base::AutoLock lock(lock_);
  return status_message_;
}

base::Time ScamService::list_time() const {
  base::AutoLock lock(lock_);
  return list_time_;
}

bool ScamService::ShouldBlock(content::BrowserContext* context,
                              const GURL& url) const {
  scoped_refptr<ScamBlocklist> list = current();
  if (!list || !url.SchemeIsHTTPOrHTTPS() || !url.has_host()) {
    return false;
  }
  const std::string host(url.host());
  AllowedHosts* allowed = GetAllowedHosts(context, /*create=*/false);
  PrefService* prefs = context ? user_prefs::UserPrefs::Get(context) : nullptr;
  if (allowed && prefs && prefs->GetBoolean(prefs::kNoScamBypass)) {
    // "No way past scam warnings" wins over any click-through made before it
    // was turned on, and it stays gone if the switch is turned off again.
    allowed->hosts.clear();
  } else if (allowed && allowed->hosts.count(host)) {
    return false;
  }
  return HostIsListed(*list, host);
}

bool ScamService::IsListed(const GURL& url) const {
  scoped_refptr<ScamBlocklist> list = current();
  if (!list || !url.SchemeIsHTTPOrHTTPS() || !url.has_host()) {
    return false;
  }
  return HostIsListed(*list, url.host());
}

void ScamService::AllowHostForSession(content::BrowserContext* context,
                                      const std::string& host) {
  if (AllowedHosts* allowed = GetAllowedHosts(context, /*create=*/true)) {
    allowed->hosts.insert(host);
  }
}

void ScamService::ForgetSiteForSession(content::BrowserContext* context,
                                       const std::string& site) {
  AllowedHosts* allowed = GetAllowedHosts(context, /*create=*/false);
  if (!allowed || site.empty()) {
    return;
  }
  const std::string under = "." + site;
  std::erase_if(allowed->hosts, [&](const std::string& host) {
    return host == site || (host.size() > under.size() &&
                            host.compare(host.size() - under.size(),
                                         under.size(), under) == 0);
  });
}

}  // namespace boring
