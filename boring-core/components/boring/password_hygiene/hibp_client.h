// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSWORD_HYGIENE_HIBP_CLIENT_H_
#define COMPONENTS_BORING_PASSWORD_HYGIENE_HIBP_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "components/boring/password_hygiene/hibp_k_anon.h"

namespace network {
class SharedURLLoaderFactory;
class SimpleURLLoader;
}  // namespace network

namespace boring::password_hygiene {

// Strictly opt-in Have I Been Pwned k-Anonymity SHA-1 range HTTP client.
//
// Security and privacy invariants:
//   - Requires BreachCheckTrigger::kExplicitUserClick and confirmed user
//     gesture (enforced through IsExplicitBreachCheckAllowed and
//     ScopedBreachCheckSession::Start).
//   - Sends ONLY GET https://api.pwnedpasswords.com/range/<5HEX> with
//     Add-Padding: true, CredentialsMode::kOmit, LOAD_DISABLE_CACHE,
//     ReferrerPolicy::NO_REFERRER, and RedirectMode::kError.
//   - Deduplicates 5-char SHA-1 prefixes across batch checks so each unique
//     prefix is queried at most once per user-initiated check.
//   - Enforces at most 1 concurrent network request per client instance.
//   - Never retains plaintext passwords during network I/O and calls
//     ScopedBreachCheckSession::Scrub() immediately on completion, error,
//     cancellation, or destruction.
class HibpClient {
 public:
  // One already-hashed credential bound to a 35-char suffix session (never
  // holds plaintext password material).
  struct BatchItem {
    BatchItem();
    BatchItem(std::string site_label, ScopedBreachCheckSession session);
    BatchItem(BatchItem&& other) noexcept;
    BatchItem& operator=(BatchItem&& other) noexcept;
    ~BatchItem();

    std::string site_label;
    ScopedBreachCheckSession session;
  };

  // Deduplicated group of items sharing one 5-hex-char SHA-1 prefix request.
  struct BatchPrefixGroup {
    BatchPrefixGroup();
    BatchPrefixGroup(BatchPrefixGroup&& other) noexcept;
    BatchPrefixGroup& operator=(BatchPrefixGroup&& other) noexcept;
    ~BatchPrefixGroup();

    RangeRequest request;
    std::vector<BatchItem> items;
  };

  // Aggregate batch result containing only counts and affected site host
  // labels (never plaintext passwords, usernames, or SHA-1 hashes).
  struct BatchResult {
    BatchResult();
    BatchResult(BatchResult&& other) noexcept;
    BatchResult& operator=(BatchResult&& other) noexcept;
    ~BatchResult();

    bool ok = false;
    HibpError error = HibpError::kOk;
    size_t checked_count = 0;
    size_t breached_count = 0;
    size_t unique_prefixes_queried = 0;
    size_t failed_prefix_count = 0;
    std::vector<std::string> breached_sites;
    std::string status_message;
  };

  using SingleCallback = base::OnceCallback<void(BreachCheckResult)>;
  using BatchCallback = base::OnceCallback<void(BatchResult)>;

  HibpClient();
  HibpClient(const HibpClient&) = delete;
  HibpClient& operator=(const HibpClient&) = delete;
  ~HibpClient();

  bool in_flight() const { return in_flight_; }

  // Checks a single password strictly on explicit user click. Computes SHA-1
  // synchronously via ScopedBreachCheckSession::Start() so plaintext is never
  // retained across the async network fetch.
  bool CheckPassword(
      std::string_view password,
      const BreachCheckConsent& consent,
      scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory,
      SingleCallback callback);

  // Checks a pre-hashed, prefix-deduplicated batch strictly on explicit user
  // click, executing at most 1 concurrent range request at a time.
  bool CheckPreparedBatch(
      std::vector<BatchPrefixGroup> groups,
      const BreachCheckConsent& consent,
      scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory,
      BatchCallback callback);

  // Cancels any in-flight request and immediately scrubs all queued sessions.
  void CancelAndScrub();

 private:
  void OnSingleResponse(std::optional<std::string> response_body);
  void StartNextBatchPrefix();
  void OnBatchPrefixResponse(std::optional<std::string> response_body);
  void FinishBatch();
  void ScrubPendingBatch();

  bool in_flight_ = false;
  scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory_;
  std::unique_ptr<network::SimpleURLLoader> active_loader_;

  // Single-request state.
  ScopedBreachCheckSession single_session_;
  SingleCallback single_callback_;

  // Sequential batch state (max 1 concurrent prefix fetch).
  std::deque<BatchPrefixGroup> pending_groups_;
  std::optional<BatchPrefixGroup> active_group_;
  BatchResult batch_result_;
  BatchCallback batch_callback_;

  base::WeakPtrFactory<HibpClient> weak_factory_{this};
};

}  // namespace boring::password_hygiene

#endif  // COMPONENTS_BORING_PASSWORD_HYGIENE_HIBP_CLIENT_H_
