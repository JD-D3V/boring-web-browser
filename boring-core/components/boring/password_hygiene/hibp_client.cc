// Copyright 2026 boring. BSD style license.

#include "components/boring/password_hygiene/hibp_client.h"

#include <algorithm>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/time/time.h"
#include "components/boring/password_hygiene/password_strength.h"
#include "net/base/load_flags.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/referrer_policy.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/mojom/fetch_api.mojom.h"
#include "url/gurl.h"

namespace boring::password_hygiene {

namespace {

constexpr base::TimeDelta kHibpRequestTimeout = base::Seconds(15);
constexpr size_t kMaxBatchPrefixes = 512;

std::unique_ptr<network::SimpleURLLoader> MakeRangeLoader(
    const RangeRequest& range_request) {
  const net::NetworkTrafficAnnotationTag annotation =
      net::DefineNetworkTrafficAnnotation("boring_hibp_breach_check", R"(
        semantics {
          sender: "Boring Browser password breach check"
          description:
            "On explicit user click only, queries Have I Been Pwned's "
            "k-Anonymity range API with the first 5 uppercase hex characters "
            "of a password's SHA-1 hash and Add-Padding: true so matching "
            "happens locally on the device."
          trigger:
            "User explicitly clicks Check saved passwords against known "
            "breaches on chrome://boring-protection."
          data:
            "Only a 5-character SHA-1 hash prefix in the URL path. No "
            "plaintext password, full hash, username, cookie, or referrer."
          destination: OTHER
          destination_other:
            "Have I Been Pwned k-Anonymity range endpoint "
            "(api.pwnedpasswords.com)."
        }
        policy {
          cookies_allowed: NO
          setting:
            "Disabled by default. Runs only when the user explicitly clicks "
            "the breach check button on chrome://boring-protection."
          policy_exception_justification:
            "Strictly opt-in on explicit user click; never runs automatically."
        })");

  auto request = std::make_unique<network::ResourceRequest>();
  request->url = GURL(range_request.url);
  request->method = "GET";
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  request->referrer_policy = net::ReferrerPolicy::NO_REFERRER;
  request->load_flags = net::LOAD_DISABLE_CACHE;
  request->redirect_mode = network::mojom::RedirectMode::kError;
  request->headers.SetHeader(std::string(kHibpPaddingHeaderName),
                             std::string(kHibpPaddingHeaderValue));
  for (const RangeHttpHeader& header : range_request.headers) {
    if (!header.name.empty()) {
      request->headers.SetHeader(header.name, header.value);
    }
  }

  auto loader =
      network::SimpleURLLoader::Create(std::move(request), annotation);
  loader->SetTimeoutDuration(kHibpRequestTimeout);
  return loader;
}

bool ValidateRangeRequest(const RangeRequest& req) {
  if (!IsValidHibpRangeUrl(req.url) || req.send_cookies || req.send_referrer) {
    return false;
  }
  for (const RangeHttpHeader& header : req.headers) {
    if (header.name == kHibpPaddingHeaderName &&
        header.value == kHibpPaddingHeaderValue) {
      return true;
    }
  }
  return false;
}

}  // namespace

HibpClient::BatchItem::BatchItem() = default;
HibpClient::BatchItem::BatchItem(std::string label,
                                 ScopedBreachCheckSession sess)
    : site_label(std::move(label)), session(std::move(sess)) {}
HibpClient::BatchItem::BatchItem(BatchItem&& other) noexcept = default;
HibpClient::BatchItem& HibpClient::BatchItem::operator=(
    BatchItem&& other) noexcept = default;
HibpClient::BatchItem::~BatchItem() {
  session.Scrub();
}

HibpClient::BatchPrefixGroup::BatchPrefixGroup() = default;
HibpClient::BatchPrefixGroup::BatchPrefixGroup(
    BatchPrefixGroup&& other) noexcept = default;
HibpClient::BatchPrefixGroup& HibpClient::BatchPrefixGroup::operator=(
    BatchPrefixGroup&& other) noexcept = default;
HibpClient::BatchPrefixGroup::~BatchPrefixGroup() {
  for (BatchItem& item : items) {
    item.session.Scrub();
  }
}

HibpClient::BatchResult::BatchResult() = default;
HibpClient::BatchResult::BatchResult(BatchResult&& other) noexcept = default;
HibpClient::BatchResult& HibpClient::BatchResult::operator=(
    BatchResult&& other) noexcept = default;
HibpClient::BatchResult::~BatchResult() = default;

HibpClient::HibpClient() = default;

HibpClient::~HibpClient() {
  CancelAndScrub();
}

bool HibpClient::CheckPassword(
    std::string_view password,
    const BreachCheckConsent& consent,
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory,
    SingleCallback callback) {
  if (!callback) {
    return false;
  }
  if (!IsExplicitBreachCheckAllowed(consent)) {
    BreachCheckResult result;
    result.error = consent.allow_automatic
                       ? HibpError::kAutomaticChecksForbidden
                       : HibpError::kExplicitUserClickRequired;
    result.summary =
        "Breach checks run only when you explicitly click Check for breaches.";
    std::move(callback).Run(std::move(result));
    return false;
  }
  if (in_flight_ || !url_loader_factory) {
    BreachCheckResult result;
    result.error = HibpError::kSessionInactive;
    result.summary =
        in_flight_ ? "A breach check is already in progress."
                   : "Network service is unavailable for breach checking.";
    std::move(callback).Run(std::move(result));
    return false;
  }

  RangeRequest range_request;
  const HibpError start_err =
      single_session_.Start(password, consent, &range_request);
  if (start_err != HibpError::kOk || !ValidateRangeRequest(range_request)) {
    single_session_.Scrub();
    BreachCheckResult result;
    result.error = start_err != HibpError::kOk ? start_err
                                               : HibpError::kMalformedResponse;
    result.summary = "Could not prepare k-Anonymity breach check request.";
    std::move(callback).Run(std::move(result));
    return false;
  }

  in_flight_ = true;
  url_loader_factory_ = std::move(url_loader_factory);
  single_callback_ = std::move(callback);
  active_loader_ = MakeRangeLoader(range_request);
  active_loader_->DownloadToString(
      url_loader_factory_.get(),
      base::BindOnce(&HibpClient::OnSingleResponse, weak_factory_.GetWeakPtr()),
      kMaxRangeResponseBytes);
  return true;
}

bool HibpClient::CheckPreparedBatch(
    std::vector<BatchPrefixGroup> groups,
    const BreachCheckConsent& consent,
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory,
    BatchCallback callback) {
  auto scrub_input = [&groups]() {
    for (BatchPrefixGroup& g : groups) {
      for (BatchItem& item : g.items) {
        item.session.Scrub();
      }
    }
  };

  if (!callback) {
    scrub_input();
    return false;
  }
  if (!IsExplicitBreachCheckAllowed(consent)) {
    scrub_input();
    BatchResult result;
    result.ok = false;
    result.error = consent.allow_automatic
                       ? HibpError::kAutomaticChecksForbidden
                       : HibpError::kExplicitUserClickRequired;
    result.status_message =
        "Breach checks run only when you explicitly click Check for breaches.";
    std::move(callback).Run(std::move(result));
    return false;
  }
  if (in_flight_ || !url_loader_factory) {
    scrub_input();
    BatchResult result;
    result.ok = false;
    result.error = HibpError::kSessionInactive;
    result.status_message =
        in_flight_ ? "A breach check is already in progress."
                   : "Network service is unavailable for breach checking.";
    std::move(callback).Run(std::move(result));
    return false;
  }

  // Filter and cap deduplicated prefix groups; validate every range URL.
  std::set<std::string> seen_prefixes;
  pending_groups_.clear();
  for (BatchPrefixGroup& group : groups) {
    if (pending_groups_.size() >= kMaxBatchPrefixes || group.items.empty() ||
        !ValidateRangeRequest(group.request) ||
        !seen_prefixes.insert(group.request.prefix_hex).second) {
      for (BatchItem& item : group.items) {
        item.session.Scrub();
      }
      continue;
    }
    pending_groups_.push_back(std::move(group));
  }

  batch_result_ = BatchResult();
  if (pending_groups_.empty()) {
    batch_result_.ok = true;
    batch_result_.status_message =
        "No saved passwords are available to check for breaches.";
    std::move(callback).Run(std::move(batch_result_));
    return true;
  }

  in_flight_ = true;
  url_loader_factory_ = std::move(url_loader_factory);
  batch_callback_ = std::move(callback);
  StartNextBatchPrefix();
  return true;
}

void HibpClient::CancelAndScrub() {
  weak_factory_.InvalidateWeakPtrs();
  active_loader_.reset();
  single_session_.Scrub();
  ScrubPendingBatch();
  in_flight_ = false;
  url_loader_factory_.reset();
  single_callback_.Reset();
  batch_callback_.Reset();
}

void HibpClient::OnSingleResponse(std::optional<std::string> response_body) {
  active_loader_.reset();
  in_flight_ = false;
  url_loader_factory_.reset();

  BreachCheckResult result;
  if (!response_body || response_body->empty()) {
    single_session_.Scrub();
    result.error = HibpError::kResponseEmpty;
    result.summary =
        "Could not reach Have I Been Pwned. Your password stayed on this "
        "device.";
  } else {
    result = single_session_.Complete(*response_body);
    single_session_.Scrub();
    CleanseString(&*response_body);
  }

  if (single_callback_) {
    std::move(single_callback_).Run(std::move(result));
  }
}

void HibpClient::StartNextBatchPrefix() {
  if (pending_groups_.empty()) {
    FinishBatch();
    return;
  }
  active_group_ = std::move(pending_groups_.front());
  pending_groups_.pop_front();
  ++batch_result_.unique_prefixes_queried;

  active_loader_ = MakeRangeLoader(active_group_->request);
  active_loader_->DownloadToString(
      url_loader_factory_.get(),
      base::BindOnce(&HibpClient::OnBatchPrefixResponse,
                     weak_factory_.GetWeakPtr()),
      kMaxRangeResponseBytes);
}

void HibpClient::OnBatchPrefixResponse(
    std::optional<std::string> response_body) {
  active_loader_.reset();
  std::optional<BatchPrefixGroup> group = std::move(active_group_);
  active_group_.reset();

  if (group) {
    if (!response_body || response_body->empty()) {
      ++batch_result_.failed_prefix_count;
      for (BatchItem& item : group->items) {
        item.session.Scrub();
      }
    } else {
      for (BatchItem& item : group->items) {
        const BreachCheckResult res = item.session.Complete(*response_body);
        item.session.Scrub();
        if (res.ok()) {
          ++batch_result_.checked_count;
          if (res.breached) {
            ++batch_result_.breached_count;
            if (!item.site_label.empty()) {
              batch_result_.breached_sites.push_back(item.site_label);
            }
          }
        } else {
          ++batch_result_.failed_prefix_count;
        }
      }
      CleanseString(&*response_body);
    }
  }

  StartNextBatchPrefix();
}

void HibpClient::FinishBatch() {
  active_loader_.reset();
  ScrubPendingBatch();
  in_flight_ = false;
  url_loader_factory_.reset();

  // Sort and deduplicate affected site host labels.
  std::sort(batch_result_.breached_sites.begin(),
            batch_result_.breached_sites.end());
  batch_result_.breached_sites.erase(
      std::unique(batch_result_.breached_sites.begin(),
                  batch_result_.breached_sites.end()),
      batch_result_.breached_sites.end());

  batch_result_.ok =
      batch_result_.checked_count > 0 || batch_result_.failed_prefix_count == 0;
  if (!batch_result_.ok) {
    batch_result_.error = HibpError::kResponseEmpty;
    batch_result_.status_message =
        "Could not reach Have I Been Pwned. Your saved passwords stayed on "
        "this device.";
  } else if (batch_result_.breached_count == 0) {
    batch_result_.status_message =
        "Checked " + std::to_string(batch_result_.checked_count) +
        (batch_result_.checked_count == 1 ? " saved password"
                                          : " saved passwords") +
        " using " + std::to_string(batch_result_.unique_prefixes_queried) +
        " k-Anonymity " +
        (batch_result_.unique_prefixes_queried == 1 ? "prefix" : "prefixes") +
        ". None appeared in known data breaches.";
  } else {
    batch_result_.status_message =
        "Found " + std::to_string(batch_result_.breached_count) +
        (batch_result_.breached_count == 1 ? " saved password"
                                           : " saved passwords") +
        " in known data breaches across " +
        std::to_string(batch_result_.breached_sites.size()) +
        (batch_result_.breached_sites.size() == 1 ? " site." : " sites.");
  }
  if (batch_result_.failed_prefix_count > 0 && batch_result_.ok) {
    batch_result_.status_message +=
        " Some range requests could not be completed.";
  }

  if (batch_callback_) {
    std::move(batch_callback_).Run(std::move(batch_result_));
  }
}

void HibpClient::ScrubPendingBatch() {
  if (active_group_) {
    for (BatchItem& item : active_group_->items) {
      item.session.Scrub();
    }
    active_group_.reset();
  }
  while (!pending_groups_.empty()) {
    BatchPrefixGroup group = std::move(pending_groups_.front());
    pending_groups_.pop_front();
    for (BatchItem& item : group.items) {
      item.session.Scrub();
    }
  }
}

}  // namespace boring::password_hygiene
