// Copyright 2026 boring. BSD style license.

// The chrome/browser half of components/boring/storage/storage_bridge.h, built
// as part of chrome/browser:core. Bridges BrowsingDataModel, CookieManager,
// off-UI ThreadPool profile-store scanning, and BrowsingDataRemover into
// boring::storage::storage_footprint while enforcing strict OTR guards,
// zero-cookie-secret metadata-only inspection, and login-safe bloat removal.

#include "components/boring/storage/storage_bridge.h"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/check_op.h"
#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/ref_counted.h"
#include "base/memory/weak_ptr.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "chrome/browser/browsing_data/chrome_browsing_data_model_delegate.h"
#include "chrome/browser/profiles/profile.h"
#include "components/browsing_data/content/browsing_data_model.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browsing_data_filter_builder.h"
#include "content/public/browser/browsing_data_remover.h"
#include "content/public/browser/storage_partition.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "net/cookies/canonical_cookie.h"
#include "services/network/public/mojom/cookie_manager.mojom.h"

namespace boring::storage {

namespace {

// Login-safe bloat removal mask: clears HTTP cache and DOM/quota storage
// (LocalStorage, IndexedDB, ServiceWorkers, CacheStorage, FileSystems) while
// strictly excluding DATA_TYPE_COOKIES.
constexpr content::BrowsingDataRemover::DataType kCleanBloatRemoveMask =
    content::BrowsingDataRemover::DATA_TYPE_CACHE |
    content::BrowsingDataRemover::DATA_TYPE_DOM_STORAGE;

static_assert((kCleanBloatRemoveMask &
               content::BrowsingDataRemover::DATA_TYPE_COOKIES) == 0,
              "Clean bloat (keep logins) must never include DATA_TYPE_COOKIES");

constexpr content::BrowsingDataRemover::OriginType kCleanBloatOriginMask =
    content::BrowsingDataRemover::ORIGIN_TYPE_UNPROTECTED_WEB |
    content::BrowsingDataRemover::ORIGIN_TYPE_PROTECTED_WEB;

int64_t NowEpochMs() {
  const int64_t ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  return ms > 0 ? ms : 0;
}

int64_t TimeToEpochMs(base::Time timestamp) {
  if (timestamp.is_null()) {
    return 0;
  }
  const int64_t ms = timestamp.InMillisecondsSinceUnixEpoch();
  return ms > 0 ? ms : 0;
}

bool IsContextOffTheRecordOrGuest(content::BrowserContext* context) {
  if (!context || context->IsOffTheRecord()) {
    return true;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  return !profile || profile->IsOffTheRecord() || profile->IsGuestSession();
}

// Strips scheme/userinfo/path/port/leading-dot from a raw host or origin and
// resolves the canonical registrable domain via Chromium's Public Suffix List
// so BrowsingDataFilterBuilder::AddRegisterableDomain preconditions always
// hold without collapsing private or multi-label PSL domains.
std::string ResolveChromiumRegistrableHost(std::string_view raw) {
  const std::string sanitized = SanitizePreResolvedHost(raw);
  if (sanitized.empty()) {
    return {};
  }

  // Bracketed IPv6 literals are passed through directly.
  if (sanitized.front() == '[') {
    return sanitized;
  }

  const std::string psl_domain =
      net::registry_controlled_domains::GetDomainAndRegistry(
          sanitized,
          net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  if (!psl_domain.empty()) {
    return SanitizePreResolvedHost(psl_domain);
  }
  return ExtractRegistrableHost(sanitized);
}

bool IsAllSitesSelector(std::string_view raw) {
  size_t start = 0;
  size_t end = raw.size();
  while (start < end &&
         (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' ||
          raw[start] == '\n')) {
    ++start;
  }
  while (end > start &&
         (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' ||
          raw[end - 1] == '\n')) {
    --end;
  }
  const std::string_view trimmed = raw.substr(start, end - start);
  if (trimmed.empty() || trimmed == "*") {
    return true;
  }
  if (trimmed.size() == 3) {
    const char c0 = (trimmed[0] >= 'A' && trimmed[0] <= 'Z')
                        ? static_cast<char>(trimmed[0] - 'A' + 'a')
                        : trimmed[0];
    const char c1 = (trimmed[1] >= 'A' && trimmed[1] <= 'Z')
                        ? static_cast<char>(trimmed[1] - 'A' + 'a')
                        : trimmed[1];
    const char c2 = (trimmed[2] >= 'A' && trimmed[2] <= 'Z')
                        ? static_cast<char>(trimmed[2] - 'A' + 'a')
                        : trimmed[2];
    return c0 == 'a' && c1 == 'l' && c2 == 'l';
  }
  return false;
}

StorageItemKind ClassifyBrowsingDataStorageTypes(
    BrowsingDataModel::StorageTypeSet types) {
  if (types.Has(BrowsingDataModel::StorageType::kLocalStorage) ||
      types.Has(BrowsingDataModel::StorageType::kSessionStorage)) {
    return StorageItemKind::kDomStorage;
  }
  if (types.Has(BrowsingDataModel::StorageType::kSharedWorker)) {
    return StorageItemKind::kServiceWorkers;
  }
  if (types.Has(BrowsingDataModel::StorageType::kSharedDictionary)) {
    return StorageItemKind::kCache;
  }
  if (types.Has(BrowsingDataModel::StorageType::kQuotaStorage)) {
    return StorageItemKind::kIndexedDb;
  }
  return StorageItemKind::kOtherBloat;
}

StorageFootprintReport BuildOtrReadOnlyReport() {
  return BuildStorageFootprintReport(
      {}, {}, ScanBoringProfileStoreHealth("", /*is_off_the_record=*/true),
      NowEpochMs(), /*is_off_the_record=*/true);
}

void PostFootprintCallback(StorageFootprintCallback callback,
                           StorageFootprintReport report) {
  if (!callback) {
    return;
  }
  base::SequencedTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](StorageFootprintCallback cb, StorageFootprintReport rep) {
            cb(std::move(rep));
          },
          std::move(callback), std::move(report)));
}

void PostCleanCallback(StorageCleanCallback callback,
                       StorageCleanResult result) {
  if (!callback) {
    return;
  }
  base::SequencedTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](StorageCleanCallback cb, StorageCleanResult res) {
            cb(std::move(res));
          },
          std::move(callback), std::move(result)));
}

class FootprintScanCollector
    : public base::RefCounted<FootprintScanCollector> {
 public:
  explicit FootprintScanCollector(StorageFootprintCallback callback)
      : callback_(std::move(callback)) {}

  void OnModelBuilt(std::unique_ptr<BrowsingDataModel> model) {
    if (model) {
      for (const BrowsingDataModel::BrowsingDataEntryView& entry : *model) {
        const BrowsingDataModel::StorageTypeSet types =
            entry.data_details->storage_types;
        // Cookies are audited separately from CookieManager metadata and are
        // never classified as reclaimable storage bloat.
        if (types.Has(BrowsingDataModel::StorageType::kCookie) &&
            types.size() == 1) {
          continue;
        }
        const std::string raw_host =
            BrowsingDataModel::GetHost(*entry.data_owner);
        const std::string site = ResolveChromiumRegistrableHost(raw_host);
        if (site.empty()) {
          continue;
        }
        RawSiteStorageEntry item;
        item.host = site;
        item.kind = ClassifyBrowsingDataStorageTypes(types);
        item.bytes = entry.data_details->storage_size;
        raw_storage_.push_back(std::move(item));
      }
    }
    MarkOneDone();
  }

  void OnCookiesLoaded(const net::CookieList& cookies) {
    raw_cookies_.reserve(cookies.size());
    for (const net::CanonicalCookie& cookie : cookies) {
      // Strict privacy invariant: NEVER read cookie.Value() or cookie.Name().
      const std::string site =
          ResolveChromiumRegistrableHost(cookie.DomainWithoutDot());
      if (site.empty()) {
        continue;
      }
      RawCookieMeta meta;
      meta.domain = site;
      meta.is_persistent = cookie.IsPersistent();
      meta.is_third_party = cookie.IsThirdPartyPartitioned();
      meta.expiry_ms = TimeToEpochMs(cookie.ExpiryDate());
      meta.last_access_ms = TimeToEpochMs(cookie.LastAccessDate());
      raw_cookies_.push_back(std::move(meta));
    }
    MarkOneDone();
  }

  void OnProfileHealthScanned(ProfileStoreHealthReport profile_health) {
    profile_health_ = std::move(profile_health);
    MarkOneDone();
  }

  void MarkOneDone() {
    --pending_tasks_;
    if (pending_tasks_ != 0) {
      return;
    }
    StorageFootprintReport report = BuildStorageFootprintReport(
        raw_storage_, raw_cookies_, std::move(profile_health_), NowEpochMs(),
        /*is_off_the_record=*/false, /*hosts_pre_resolved=*/true);
    if (callback_) {
      std::move(callback_)(std::move(report));
    }
  }

 private:
  friend class base::RefCounted<FootprintScanCollector>;
  ~FootprintScanCollector() = default;

  int pending_tasks_ = 3;
  std::vector<RawSiteStorageEntry> raw_storage_;
  std::vector<RawCookieMeta> raw_cookies_;
  ProfileStoreHealthReport profile_health_;
  StorageFootprintCallback callback_;
};

// Self-owned observer for a single login-safe bloat removal operation.
// Unregisters itself on completion or shutdown so no observer leaks occur.
class OneShotBloatRemoverObserver final
    : public content::BrowsingDataRemover::Observer {
 public:
  OneShotBloatRemoverObserver(base::WeakPtr<Profile> profile,
                              content::BrowsingDataRemover* remover,
                              std::string scope,
                              StorageCleanCallback callback)
      : profile_(std::move(profile)),
        remover_(remover),
        scope_(std::move(scope)),
        callback_(std::move(callback)) {
    remover_->AddObserver(this);
  }

  ~OneShotBloatRemoverObserver() override {
    if (remover_) {
      remover_->RemoveObserver(this);
    }
  }

  void OnBrowsingDataRemoverDone(uint64_t failed_data_types) override {
    if (remover_) {
      remover_->RemoveObserver(this);
      remover_ = nullptr;
    }
    std::unique_ptr<OneShotBloatRemoverObserver> self(this);

    StorageCleanResult result;
    result.ok = (failed_data_types == 0);
    result.refused_off_the_record = false;
    result.preserved_logins = true;
    result.scope = std::move(scope_);
    result.action = "clean_bloat";
    if (!result.ok) {
      result.error = "Some site cache or storage items could not be cleared.";
    }

    if (!profile_) {
      if (callback_) {
        std::move(callback_)(std::move(result));
      }
      return;
    }

    StorageCleanCallback cb = std::move(callback_);
    GetStorageFootprintAsync(
        profile_.get(),
        [cb = std::move(cb), res = std::move(result)](
            StorageFootprintReport updated) mutable {
          res.has_updated_report = true;
          res.updated_report = std::move(updated);
          if (cb) {
            cb(std::move(res));
          }
        });
  }

 private:
  base::WeakPtr<Profile> profile_;
  raw_ptr<content::BrowsingDataRemover> remover_;
  std::string scope_;
  StorageCleanCallback callback_;
};

class StaleCookieDeleteCollector
    : public base::RefCounted<StaleCookieDeleteCollector> {
 public:
  StaleCookieDeleteCollector(base::WeakPtr<Profile> profile,
                             std::string target_site,
                             size_t pending_deletes,
                             StorageCleanCallback callback)
      : profile_(std::move(profile)),
        target_site_(std::move(target_site)),
        pending_deletes_(pending_deletes),
        callback_(std::move(callback)) {}

  void OnOneDeleted(bool deleted) {
    if (deleted) {
      ++deleted_count_;
    }
    if (pending_deletes_ > 0) {
      --pending_deletes_;
    }
    if (pending_deletes_ == 0) {
      Finish();
    }
  }

  void Finish() {
    StorageCleanResult result;
    result.ok = true;
    result.refused_off_the_record = false;
    result.preserved_logins = false;
    result.scope = std::move(target_site_);
    result.action = "clear_cookies";
    result.cookies_deleted = deleted_count_;
    if (!profile_) {
      if (callback_) {
        std::move(callback_)(std::move(result));
      }
      return;
    }
    StorageCleanCallback cb = std::move(callback_);
    GetStorageFootprintAsync(
        profile_.get(),
        [cb = std::move(cb), res = std::move(result)](
            StorageFootprintReport updated) mutable {
          res.has_updated_report = true;
          res.updated_report = std::move(updated);
          if (cb) {
            cb(std::move(res));
          }
        });
  }

 private:
  friend class base::RefCounted<StaleCookieDeleteCollector>;
  ~StaleCookieDeleteCollector() = default;

  base::WeakPtr<Profile> profile_;
  std::string target_site_;
  size_t pending_deletes_ = 0;
  uint32_t deleted_count_ = 0;
  StorageCleanCallback callback_;
};

void FinishCookieClearWithRefresh(base::WeakPtr<Profile> profile,
                                  std::string target_site,
                                  StorageCleanCallback callback,
                                  uint32_t num_deleted) {
  StorageCleanResult result;
  result.ok = true;
  result.refused_off_the_record = false;
  result.preserved_logins = false;
  result.scope = std::move(target_site);
  result.action = "clear_cookies";
  result.cookies_deleted = num_deleted;
  if (!profile) {
    if (callback) {
      std::move(callback)(std::move(result));
    }
    return;
  }
  GetStorageFootprintAsync(
      profile.get(),
      [cb = std::move(callback), res = std::move(result)](
          StorageFootprintReport updated) mutable {
        res.has_updated_report = true;
        res.updated_report = std::move(updated);
        if (cb) {
          cb(std::move(res));
        }
      });
}

void DeleteStaleCookiesForSite(base::WeakPtr<Profile> profile,
                               std::string target_site,
                               StorageCleanCallback callback,
                               const net::CookieList& cookies) {
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession()) {
    StorageCleanResult refused;
    refused.ok = false;
    refused.refused_off_the_record = true;
    refused.preserved_logins = true;
    refused.scope = std::move(target_site);
    refused.action = "clear_cookies";
    refused.error = "Site cookies cannot be cleared here in private windows.";
    refused.has_updated_report = true;
    refused.updated_report = BuildOtrReadOnlyReport();
    PostCleanCallback(std::move(callback), std::move(refused));
    return;
  }

  content::StoragePartition* partition = profile->GetDefaultStoragePartition();
  network::mojom::CookieManager* cookie_manager =
      partition ? partition->GetCookieManagerForBrowserProcess() : nullptr;
  if (!cookie_manager) {
    FinishCookieClearWithRefresh(std::move(profile), std::move(target_site),
                                 std::move(callback), 0);
    return;
  }

  const base::Time now = base::Time::Now();
  const base::TimeDelta stale_threshold = base::Days(kStaleCookieDays);
  std::vector<net::CanonicalCookie> stale_matches;
  for (const net::CanonicalCookie& cookie : cookies) {
    // Privacy invariant: NEVER read cookie.Value() or cookie.Name().
    const std::string site =
        ResolveChromiumRegistrableHost(cookie.DomainWithoutDot());
    if (site != target_site) {
      continue;
    }
    const base::Time last_access = cookie.LastAccessDate();
    if (!last_access.is_null() && now > last_access &&
        (now - last_access) > stale_threshold) {
      stale_matches.push_back(cookie);
    }
  }

  if (stale_matches.empty()) {
    FinishCookieClearWithRefresh(std::move(profile), std::move(target_site),
                                 std::move(callback), 0);
    return;
  }

  auto collector = base::MakeRefCounted<StaleCookieDeleteCollector>(
      std::move(profile), std::move(target_site), stale_matches.size(),
      std::move(callback));
  for (const net::CanonicalCookie& stale_cookie : stale_matches) {
    cookie_manager->DeleteCanonicalCookie(
        stale_cookie,
        base::BindOnce(&StaleCookieDeleteCollector::OnOneDeleted, collector));
  }
}

}  // namespace

void GetStorageFootprintAsync(content::BrowserContext* context,
                              StorageFootprintCallback callback) {
  if (IsContextOffTheRecordOrGuest(context)) {
    PostFootprintCallback(std::move(callback), BuildOtrReadOnlyReport());
    return;
  }

  Profile* profile = Profile::FromBrowserContext(context);
  auto collector =
      base::MakeRefCounted<FootprintScanCollector>(std::move(callback));

  // 1. Live non-cookie site storage footprint via BrowsingDataModel.
  BrowsingDataModel::BuildFromDisk(
      context, ChromeBrowsingDataModelDelegate::CreateForProfile(profile),
      base::BindOnce(&FootprintScanCollector::OnModelBuilt, collector));

  // 2. Metadata-only cookie-jar inspection (never touches cookie values).
  content::StoragePartition* partition = context->GetDefaultStoragePartition();
  network::mojom::CookieManager* cookie_manager =
      partition ? partition->GetCookieManagerForBrowserProcess() : nullptr;
  if (cookie_manager) {
    cookie_manager->GetAllCookies(
        base::BindOnce(&FootprintScanCollector::OnCookiesLoaded, collector));
  } else {
    collector->MarkOneDone();
  }

  // 3. Off-UI MayBlock ThreadPool scan of Boring's own profile store files
  //    (zero UI-thread disk I/O).
  const std::string profile_dir_utf8 = context->GetPath().AsUTF8Unsafe();
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
      base::BindOnce(&ScanBoringProfileStoreHealth, profile_dir_utf8,
                     /*is_off_the_record=*/false),
      base::BindOnce(&FootprintScanCollector::OnProfileHealthScanned,
                     collector));
}

void CleanStorageBloatKeepLoginsAsync(content::BrowserContext* context,
                                      std::string_view site_or_all,
                                      StorageCleanCallback callback) {
  // Runtime verification alongside static_assert: bloat cleanup never clears
  // cookies.
  CHECK_EQ(kCleanBloatRemoveMask &
               content::BrowsingDataRemover::DATA_TYPE_COOKIES,
           0u);

  if (IsContextOffTheRecordOrGuest(context)) {
    StorageCleanResult refused;
    refused.ok = false;
    refused.refused_off_the_record = true;
    refused.preserved_logins = true;
    refused.scope = site_or_all.empty() ? "all" : std::string(site_or_all);
    refused.action = "clean_bloat";
    refused.error = "Storage cleanup is not available in private windows.";
    refused.has_updated_report = true;
    refused.updated_report = BuildOtrReadOnlyReport();
    PostCleanCallback(std::move(callback), std::move(refused));
    return;
  }

  StorageFootprintReport plan_basis;
  plan_basis.is_off_the_record = false;
  CleanBloatPlan plan;
  if (IsAllSitesSelector(site_or_all)) {
    plan = PlanCleanBloatKeepLogins(plan_basis, "", /*site_pre_resolved=*/false);
  } else {
    const std::string resolved_site =
        ResolveChromiumRegistrableHost(site_or_all);
    if (resolved_site.empty()) {
      plan.ok = false;
      plan.preserves_cookies = true;
      plan.remove_category_mask = kNone;
      plan.error = "Invalid site hostname for storage cleanup.";
    } else {
      plan = PlanCleanBloatKeepLogins(plan_basis, resolved_site,
                                      /*site_pre_resolved=*/true);
    }
  }
  CHECK_EQ(plan.remove_category_mask & kCookies, 0u);
  if (!plan.ok) {
    StorageCleanResult failed;
    failed.ok = false;
    failed.preserved_logins = true;
    failed.action = "clean_bloat";
    failed.error = plan.error;
    PostCleanCallback(std::move(callback), std::move(failed));
    return;
  }

  content::BrowsingDataRemover* remover = context->GetBrowsingDataRemover();
  Profile* profile = Profile::FromBrowserContext(context);
  if (!remover || !profile) {
    StorageCleanResult failed;
    failed.ok = false;
    failed.preserved_logins = true;
    failed.action = "clean_bloat";
    failed.error = "Storage cleaner is unavailable right now.";
    PostCleanCallback(std::move(callback), std::move(failed));
    return;
  }

  std::unique_ptr<content::BrowsingDataFilterBuilder> filter;
  std::string scope_label;
  if (plan.scope == CleanBloatScope::kAllSites) {
    // Empty kPreserve filter matches all sites cleanly.
    filter = content::BrowsingDataFilterBuilder::Create(
        content::BrowsingDataFilterBuilder::Mode::kPreserve);
    scope_label = "all";
  } else {
    filter = content::BrowsingDataFilterBuilder::Create(
        content::BrowsingDataFilterBuilder::Mode::kDelete);
    filter->AddRegisterableDomain(plan.target_site);
    scope_label = plan.target_site;
  }

  auto* observer = new OneShotBloatRemoverObserver(
      profile->GetWeakPtr(), remover, std::move(scope_label),
      std::move(callback));
  remover->RemoveWithFilterAndReply(base::Time(), base::Time::Max(),
                                    kCleanBloatRemoveMask,
                                    kCleanBloatOriginMask, std::move(filter),
                                    observer);
}

void ClearSiteCookiesAsync(content::BrowserContext* context,
                           std::string_view site,
                           ClearCookiesMode mode,
                           StorageCleanCallback callback) {
  if (IsContextOffTheRecordOrGuest(context)) {
    StorageCleanResult refused;
    refused.ok = false;
    refused.refused_off_the_record = true;
    refused.preserved_logins = true;
    refused.scope = std::string(site);
    refused.action = "clear_cookies";
    refused.error = "Site cookies cannot be cleared here in private windows.";
    refused.has_updated_report = true;
    refused.updated_report = BuildOtrReadOnlyReport();
    PostCleanCallback(std::move(callback), std::move(refused));
    return;
  }

  StorageFootprintReport plan_basis;
  plan_basis.is_off_the_record = false;
  ClearSiteCookiesPlan plan;
  if (IsAllSitesSelector(site)) {
    plan = PlanClearSiteCookies(plan_basis, site, mode,
                                /*site_pre_resolved=*/false);
  } else {
    const std::string resolved_site = ResolveChromiumRegistrableHost(site);
    if (resolved_site.empty()) {
      plan.ok = false;
      plan.mode = mode;
      plan.remove_category_mask = kNone;
      plan.error = "Invalid site hostname for cookie removal.";
    } else {
      plan = PlanClearSiteCookies(plan_basis, resolved_site, mode,
                                  /*site_pre_resolved=*/true);
    }
  }
  if (!plan.ok) {
    StorageCleanResult failed;
    failed.ok = false;
    failed.preserved_logins = true;
    failed.scope = std::string(site);
    failed.action = "clear_cookies";
    failed.error = plan.error;
    PostCleanCallback(std::move(callback), std::move(failed));
    return;
  }

  const std::string target_site = plan.target_site;
  Profile* profile = Profile::FromBrowserContext(context);
  content::StoragePartition* partition = context->GetDefaultStoragePartition();
  network::mojom::CookieManager* cookie_manager =
      partition ? partition->GetCookieManagerForBrowserProcess() : nullptr;
  if (target_site.empty() || !profile || !cookie_manager) {
    StorageCleanResult failed;
    failed.ok = false;
    failed.preserved_logins = true;
    failed.scope = target_site;
    failed.action = "clear_cookies";
    failed.error = "Cookie manager is unavailable right now.";
    PostCleanCallback(std::move(callback), std::move(failed));
    return;
  }

  if (mode == ClearCookiesMode::kStaleOnly) {
    cookie_manager->GetAllCookies(
        base::BindOnce(&DeleteStaleCookiesForSite, profile->GetWeakPtr(),
                       target_site, std::move(callback)));
    return;
  }

  auto filter = network::mojom::CookieDeletionFilter::New();
  filter->including_domains = std::vector<std::string>{target_site};
  cookie_manager->DeleteCookies(
      std::move(filter),
      base::BindOnce(&FinishCookieClearWithRefresh, profile->GetWeakPtr(),
                     target_site, std::move(callback)));
}

}  // namespace boring::storage
