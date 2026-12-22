// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/bounce_purge_scheduler.h"

#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(BORING_BOUNCE_PURGE_STANDALONE)
#include "base/functional/bind.h"
#include "base/time/time.h"
#include "components/boring/privacy/privacy_shields_throttle.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/browsing_data_filter_builder.h"
#include "content/public/browser/browsing_data_remover.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#endif  // !defined(BORING_BOUNCE_PURGE_STANDALONE)

namespace boring {

namespace {

#if !defined(BORING_BOUNCE_PURGE_STANDALONE)

constexpr char kBouncePurgeSchedulerUserDataKey[] =
    "boring_privacy_bounce_purge_scheduler";

std::string NormalizeDomainForChromiumFilter(const std::string& domain) {
  if (domain.empty()) {
    return {};
  }
  // BrowsingDataFilterBuilder::AddRegisterableDomain expects the domain itself
  // to equal GetDomainAndRegistry(domain, INCLUDE_PRIVATE_REGISTRIES) or have
  // an empty GetDomainAndRegistry (for IP literals / localhost / intranet).
  const std::string chromium_reg =
      net::registry_controlled_domains::GetDomainAndRegistry(
          domain,
          net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  if (!chromium_reg.empty()) {
    return chromium_reg;
  }
  return domain;
}

#endif  // !defined(BORING_BOUNCE_PURGE_STANDALONE)

}  // namespace

bool IsValidBouncePurgeDomain(std::string_view domain) {
  if (domain.empty() || domain.size() > privacy::kMaxHostLength) {
    return false;
  }
  for (unsigned char c : domain) {
    if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '\\' || c == '?' ||
        c == '#' || c == '@' || c == '*') {
      return false;
    }
  }
  const privacy::HostClassificationResult info = privacy::ClassifyHost(domain);
  if (!info.valid || info.canonical_host.empty()) {
    return false;
  }
  const std::string registrable = privacy::ExtractRegistrableDomain(domain);
  return !registrable.empty() && registrable == info.canonical_host;
}

std::vector<std::string> ExtractValidatedBouncePurgeDomains(
    const std::vector<privacy::BouncePurgeCandidate>& candidates) {
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const privacy::BouncePurgeCandidate& candidate : candidates) {
    if (out.size() >= kMaxBouncePurgeDomainsPerBatch) {
      break;
    }
    if (!IsValidBouncePurgeDomain(candidate.site)) {
      continue;
    }
    if (seen.insert(candidate.site).second) {
      out.push_back(candidate.site);
    }
  }
  return out;
}

#if !defined(BORING_BOUNCE_PURGE_STANDALONE)

// static
void BouncePurgeScheduler::StartForBrowserContext(
    content::BrowserContext* context) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  if (GetForBrowserContext(context)) {
    return;
  }
  auto owned = std::make_unique<BouncePurgeScheduler>(context);
  context->SetUserData(kBouncePurgeSchedulerUserDataKey, std::move(owned));
}

// static
BouncePurgeScheduler* BouncePurgeScheduler::GetForBrowserContext(
    content::BrowserContext* context) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!context || context->IsOffTheRecord()) {
    return nullptr;
  }
  return static_cast<BouncePurgeScheduler*>(
      context->GetUserData(kBouncePurgeSchedulerUserDataKey));
}

BouncePurgeScheduler::BouncePurgeScheduler(content::BrowserContext* context)
    : browser_context_(context) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (browser_context_ && !browser_context_->IsOffTheRecord()) {
    poll_timer_.Start(FROM_HERE,
                      base::Seconds(kDefaultBouncePurgePollIntervalSeconds),
                      base::BindRepeating(&BouncePurgeScheduler::OnPollTimer,
                                          base::Unretained(this)));
  }
}

BouncePurgeScheduler::~BouncePurgeScheduler() {
  poll_timer_.Stop();
}

size_t BouncePurgeScheduler::RunPurgeCycleAt(int64_t now_ms) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!browser_context_ || browser_context_->IsOffTheRecord()) {
    return 0;
  }
  PrivacyShieldsContextState* state =
      PrivacyShieldsContextState::ForContext(browser_context_);
  if (!state) {
    return 0;
  }

  const std::vector<privacy::BouncePurgeCandidate> due =
      state->CollectSitesDueForStoragePurge(now_ms, /*consume_collected=*/true);
  const std::vector<std::string> domains =
      ExtractValidatedBouncePurgeDomains(due);
  if (domains.empty()) {
    return 0;
  }

  content::BrowsingDataRemover* remover =
      browser_context_->GetBrowsingDataRemover();
  if (!remover) {
    return 0;
  }

  std::unique_ptr<content::BrowsingDataFilterBuilder> filter =
      content::BrowsingDataFilterBuilder::Create(
          content::BrowsingDataFilterBuilder::Mode::kDelete);
  std::set<std::string> added;
  for (const std::string& domain : domains) {
    const std::string normalized = NormalizeDomainForChromiumFilter(domain);
    if (!normalized.empty() && added.insert(normalized).second) {
      filter->AddRegisterableDomain(normalized);
    }
  }
  if (added.empty() || filter->MatchesNothing()) {
    return 0;
  }

  constexpr uint64_t kBouncePurgeDataMask =
      content::BrowsingDataRemover::DATA_TYPE_COOKIES |
      content::BrowsingDataRemover::DATA_TYPE_DOM_STORAGE;
  constexpr uint64_t kBouncePurgeOriginMask =
      content::BrowsingDataRemover::ORIGIN_TYPE_UNPROTECTED_WEB |
      content::BrowsingDataRemover::ORIGIN_TYPE_PROTECTED_WEB;

  // Fire-and-forget RemoveWithFilter() avoids attaching a raw Observer pointer
  // whose lifetime could diverge from BrowsingDataRemover during shutdown.
  remover->RemoveWithFilter(base::Time(), base::Time::Max(),
                            kBouncePurgeDataMask, kBouncePurgeOriginMask,
                            std::move(filter));
  return added.size();
}

void BouncePurgeScheduler::OnPollTimer() {
  RunPurgeCycleAt(base::Time::Now().InMillisecondsSinceUnixEpoch());
}

#endif  // !defined(BORING_BOUNCE_PURGE_STANDALONE)

}  // namespace boring
