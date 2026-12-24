// Copyright 2026 boring. BSD style license.

#include "components/boring/adblock/adblock_checker_impl.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "components/boring/adblock/adblock_redirect_proxy.h"
#include "components/boring/adblock/adblock_service.h"
#include "components/boring/adblock/blocked_counts.h"
#include "components/boring/adblock/cname_uncloaker.h"
#include "components/boring/adblock/privacy_activity_log.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_task_traits.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/render_process_host.h"
#include "mojo/public/cpp/bindings/self_owned_receiver.h"

namespace boring {

namespace {

// Each renderer (and cloned worker pipe) receives its own SequencedTaskRunner
// on Chromium's ThreadPool so 50 concurrent tabs never serialize behind one
// global background sequence.
scoped_refptr<base::SequencedTaskRunner> CreateCheckTaskRunner() {
  return base::ThreadPool::CreateSequencedTaskRunner(
      {base::TaskPriority::USER_BLOCKING});
}

void BindOnTaskRunner(int render_process_id,
                      scoped_refptr<BlockingOffSites> off_sites,
                      scoped_refptr<ProfileLists> lists,
                      bool is_off_the_record,
                      mojo::PendingReceiver<mojom::AdblockChecker> receiver) {
  mojo::MakeSelfOwnedReceiver(
      std::make_unique<AdblockCheckerImpl>(
          render_process_id, std::move(off_sites), std::move(lists),
          is_off_the_record),
      std::move(receiver));
}

// Records the actual uncloaked CNAME alias on the UI thread after verifying
// that the renderer belongs to a regular (non-OTR) BrowserContext. Fail-closed:
// if the renderer exited or context is OTR, nothing is recorded.
void RecordCnameUncloakedOnUI(int render_process_id,
                              std::string page_host,
                              std::string uncloaked_alias) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  content::RenderProcessHost* host =
      content::RenderProcessHost::FromID(render_process_id);
  if (!host) {
    return;
  }
  content::BrowserContext* context = host->GetBrowserContext();
  const bool is_otr = !context || context->IsOffTheRecord();
  PrivacyActivityLog::GetInstance().RecordEvent(
      PrivacyActivityKind::kCnameUncloaked, page_host, uncloaked_alias, is_otr);
}

// Checks the request again under each name its host is an alias of, the
// way uBO does by default: the alias's origin only, not the full URL
// (cnameReplayFullURL off). A tracker behind a first party subdomain is
// listed under its own domain, so that is where it gets caught.
void CheckAliases(int render_process_id,
                  bool is_off_the_record,
                  GURL url,
                  GURL initiator,
                  GURL top_frame_url,
                  std::string request_type,
                  EnabledLists lists,
                  AdblockCheckerImpl::CheckCallback callback,
                  std::vector<std::string> aliases) {
  for (const std::string& alias : aliases) {
    GURL::Replacements origin_only;
    origin_only.SetHostStr(alias);
    origin_only.SetPathStr("/");
    origin_only.ClearQuery();
    origin_only.ClearRef();
    origin_only.ClearUsername();
    origin_only.ClearPassword();
    const GURL uncloaked = url.ReplaceComponents(origin_only);
    if (!uncloaked.is_valid()) {
      continue;
    }
    AdblockService::Decision decision = AdblockService::GetInstance()->Check(
        uncloaked, initiator, request_type, lists);
    if (decision.block) {
      // Blocked, never stubbed: a stub is chosen for a URL, and this is
      // not the URL the page asked for.
      if (!is_off_the_record) {
        BlockedCounts::Note(top_frame_url, url, request_type,
                            /*is_off_the_record=*/false);
        const GURL& page_url =
            top_frame_url.is_valid() ? top_frame_url : initiator;
        if (page_url.is_valid() && page_url.SchemeIsHTTPOrHTTPS() &&
            !alias.empty()) {
          content::GetUIThreadTaskRunner({})->PostTask(
              FROM_HERE,
              base::BindOnce(&RecordCnameUncloakedOnUI, render_process_id,
                             std::string(page_url.host()), alias));
        }
      }
      std::move(callback).Run(true, std::nullopt);
      return;
    }
  }
  std::move(callback).Run(false, std::nullopt);
}

}  // namespace

// static
void AdblockCheckerImpl::Bind(
    int render_process_id,
    scoped_refptr<BlockingOffSites> off_sites,
    scoped_refptr<ProfileLists> lists,
    mojo::PendingReceiver<mojom::AdblockChecker> receiver) {
  bool is_off_the_record = lists && lists->is_off_the_record();
  if (!is_off_the_record &&
      content::BrowserThread::IsThreadInitialized(content::BrowserThread::UI) &&
      content::BrowserThread::CurrentlyOn(content::BrowserThread::UI)) {
    content::RenderProcessHost* host =
        content::RenderProcessHost::FromID(render_process_id);
    if (host) {
      content::BrowserContext* context = host->GetBrowserContext();
      if (!context || context->IsOffTheRecord()) {
        is_off_the_record = true;
      }
    }
  }
  AdblockService::GetInstance()->EnsureLoading();
  CreateCheckTaskRunner()->PostTask(
      FROM_HERE,
      base::BindOnce(&BindOnTaskRunner, render_process_id, std::move(off_sites),
                     std::move(lists), is_off_the_record, std::move(receiver)));
}

AdblockCheckerImpl::AdblockCheckerImpl(
    int render_process_id,
    scoped_refptr<BlockingOffSites> off_sites,
    scoped_refptr<ProfileLists> lists,
    bool is_off_the_record)
    : render_process_id_(render_process_id),
      off_sites_(std::move(off_sites)),
      lists_(std::move(lists)),
      is_off_the_record_(is_off_the_record ||
                         (lists_ && lists_->is_off_the_record())) {}
AdblockCheckerImpl::~AdblockCheckerImpl() = default;

void AdblockCheckerImpl::Check(const GURL& url,
                               const GURL& initiator,
                               const std::string& request_type,
                               const GURL& top_frame_url,
                               CheckCallback callback) {
  // The switch that turns ad blocking off for this run has to reach
  // page requests too, not only the browser side throttle.
  if (AdblockService::IsDisabled() ||
      (off_sites_ && off_sites_->IsOff(top_frame_url))) {
    std::move(callback).Run(false, std::nullopt);
    return;
  }
  const EnabledLists lists = lists_ ? lists_->Get() : EnabledLists();
  const bool is_otr = is_off_the_record_ || lists.is_off_the_record;
  AdblockService::Decision decision =
      AdblockService::GetInstance()->Check(url, initiator, request_type, lists);
  if (!decision.block && AdblockService::GetInstance()->IsReady()) {
    CnameUncloaker::GetAliases(
        render_process_id_, url, initiator, top_frame_url,
        base::BindOnce(&CheckAliases, render_process_id_, is_otr, url,
                       initiator, top_frame_url, request_type, lists,
                       std::move(callback)));
    return;
  }
  // Offering the stub tells the renderer to let the request go on, for
  // the proxy to answer. Without a proxy in front of this renderer it
  // would reach the real server, so it is plainly blocked instead.
  if (decision.block && !is_otr) {
    BlockedCounts::Note(top_frame_url, url, request_type,
                        /*is_off_the_record=*/false);
  }
  std::optional<std::string> redirect;
  if (decision.block && !decision.redirect.empty() &&
      AdblockRedirectProxy::CoversProcess(render_process_id_)) {
    redirect = std::move(decision.redirect);
  }
  std::move(callback).Run(decision.block, std::move(redirect));
}

void AdblockCheckerImpl::Clone(
    mojo::PendingReceiver<mojom::AdblockChecker> receiver) {
  CreateCheckTaskRunner()->PostTask(
      FROM_HERE,
      base::BindOnce(&BindOnTaskRunner, render_process_id_, off_sites_, lists_,
                     is_off_the_record_, std::move(receiver)));
}

}  // namespace boring
