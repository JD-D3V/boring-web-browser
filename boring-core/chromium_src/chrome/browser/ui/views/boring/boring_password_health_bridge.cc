// Copyright 2026 boring. BSD style license.

// The chrome/browser half of components/boring/protection/password_health_bridge.h.
// Built into chrome/browser/ui/views/toolbar:impl (see forget-session.patch),
// keeping components/boring/protection free of any GN cycle into
// chrome/browser/password_manager/factories.

#include "components/boring/protection/password_health_bridge.h"

#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/utf_string_conversions.h"
#include "base/supports_user_data.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "chrome/browser/password_manager/factories/profile_password_store_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/password_hygiene/hibp_client.h"
#include "components/boring/password_hygiene/hibp_k_anon.h"
#include "components/boring/password_hygiene/passkey_diagnostics.h"
#include "components/boring/password_hygiene/password_strength.h"
#include "components/boring/protection/native_hosts.h"
#include "components/keyed_service/core/service_access_type.h"
#include "components/password_manager/core/browser/password_store/password_store_consumer.h"
#include "components/password_manager/core/browser/password_store/password_store_interface.h"
#include "components/password_manager/core/browser/password_store/stored_credential.h"
#include "components/password_manager/core/common/password_manager_pref_names.h"
#include "components/prefs/pref_service.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "crypto/process_bound_string.h"
#include "extensions/browser/extension_registry.h"
#include "extensions/browser/pref_names.h"
#include "extensions/common/extension.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "url/gurl.h"

namespace boring {

namespace {

const int kPasswordHealthControllerKey = 0;

constexpr size_t kMaxReportedWeakSites = 50;
constexpr size_t kMaxReportedReuseGroups = 50;

// RAII buffer that unconditionally scrubs its UTF-8 secret via
// password_hygiene::CleanseString() when leaving scope.
struct ScopedCleansedString {
  std::string value;

  ScopedCleansedString() = default;
  ScopedCleansedString(const ScopedCleansedString&) = delete;
  ScopedCleansedString& operator=(const ScopedCleansedString&) = delete;
  ~ScopedCleansedString() { password_hygiene::CleanseString(&value); }
};

// Extracts ONLY a sanitized host label (never credentials, paths, or query
// strings) for displaying which site needs attention.
std::string ExtractSiteHost(const password_manager::StoredCredential& cred) {
  if (cred.url.is_valid() && !cred.url.host().empty()) {
    return std::string(cred.url.host());
  }
  const GURL realm(cred.signon_realm);
  if (realm.is_valid() && !realm.host().empty()) {
    return std::string(realm.host());
  }
  return std::string();
}

bool ShouldSkipCredential(const password_manager::StoredCredential& cred) {
  return cred.blocked_by_user || cred.federation_origin.IsValid() ||
         cred.password_value.empty();
}

// Per-profile coordinator holding PasswordStoreConsumer instances and the
// single-concurrency opt-in HibpClient. Attached as Profile UserData so profile
// teardown cancels any in-flight store reads or HIBP range fetches and scrubs
// all suffix buffers automatically.
class PasswordHealthController : public base::SupportsUserData::Data {
 public:
  explicit PasswordHealthController(Profile* profile)
      : audit_consumer_(this), breach_consumer_(this) {
    (void)profile;
  }

  ~PasswordHealthController() override {
    hibp_client_.CancelAndScrub();
  }

  static PasswordHealthController* GetOrCreate(Profile* profile) {
    if (!profile || profile->IsOffTheRecord()) {
      return nullptr;
    }
    auto* existing = static_cast<PasswordHealthController*>(
        profile->GetUserData(&kPasswordHealthControllerKey));
    if (existing) {
      return existing;
    }
    auto created = std::make_unique<PasswordHealthController>(profile);
    PasswordHealthController* ptr = created.get();
    profile->SetUserData(&kPasswordHealthControllerKey, std::move(created));
    return ptr;
  }

  void StartAudit(Profile* profile,
                  base::OnceCallback<void(PasswordHealthSummary)> callback) {
    scoped_refptr<password_manager::PasswordStoreInterface> store =
        ProfilePasswordStoreFactory::GetForProfile(
            profile, ServiceAccessType::EXPLICIT_ACCESS);
    if (!store) {
      PasswordHealthSummary summary;
      summary.available = false;
      summary.loaded = true;
      summary.summary = "Saved password store is not available for this profile.";
      std::move(callback).Run(std::move(summary));
      return;
    }
    audit_callbacks_.push_back(std::move(callback));
    if (audit_in_flight_) {
      return;
    }
    audit_in_flight_ = true;
    store->GetAllLogins(audit_consumer_.GetWeakPtr());
  }

  void StartOptInBreachCheck(
      Profile* profile,
      bool explicit_user_click,
      base::OnceCallback<void(BreachCheckSummary)> callback) {
    password_hygiene::BreachCheckConsent consent;
    consent.trigger =
        explicit_user_click
            ? password_hygiene::BreachCheckTrigger::kExplicitUserClick
            : password_hygiene::BreachCheckTrigger::kNone;
    consent.user_gesture_confirmed = explicit_user_click;
    consent.allow_automatic = password_hygiene::kAllowAutomaticBreachChecks;

    if (!password_hygiene::IsExplicitBreachCheckAllowed(consent)) {
      BreachCheckSummary summary;
      summary.available = true;
      summary.ran = false;
      summary.error = true;
      summary.status_message =
          "Breach checks only run when you explicitly click Check for breaches.";
      std::move(callback).Run(std::move(summary));
      return;
    }
    if (breach_in_flight_ || hibp_client_.in_flight()) {
      BreachCheckSummary summary;
      summary.available = true;
      summary.in_progress = true;
      summary.status_message = "A breach check is already in progress.";
      std::move(callback).Run(std::move(summary));
      return;
    }

    scoped_refptr<password_manager::PasswordStoreInterface> store =
        ProfilePasswordStoreFactory::GetForProfile(
            profile, ServiceAccessType::EXPLICIT_ACCESS);
    content::StoragePartition* partition =
        profile->GetDefaultStoragePartition();
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory =
        partition ? partition->GetURLLoaderFactoryForBrowserProcess() : nullptr;
    if (!store || !url_loader_factory) {
      BreachCheckSummary summary;
      summary.available = false;
      summary.error = true;
      summary.status_message =
          "Password store or network service is unavailable.";
      std::move(callback).Run(std::move(summary));
      return;
    }

    breach_in_flight_ = true;
    breach_consent_ = consent;
    breach_url_loader_factory_ = std::move(url_loader_factory);
    breach_callback_ = std::move(callback);
    store->GetAllLogins(breach_consumer_.GetWeakPtr());
  }

 private:
  class AuditConsumer : public password_manager::PasswordStoreConsumer {
   public:
    explicit AuditConsumer(PasswordHealthController* owner) : owner_(owner) {}
    ~AuditConsumer() override = default;

    base::WeakPtr<AuditConsumer> GetWeakPtr() {
      return weak_factory_.GetWeakPtr();
    }

    void OnGetPasswordStoreResultsOrErrorFrom(
        password_manager::PasswordStoreInterface* store,
        base::expected<std::vector<password_manager::StoredCredential>,
                       password_manager::PasswordStoreBackendError>
            results_or_error) override {
      owner_->OnAuditLoginsLoaded(std::move(results_or_error));
    }

   private:
    raw_ptr<PasswordHealthController> owner_;
    base::WeakPtrFactory<AuditConsumer> weak_factory_{this};
  };

  class BreachCheckConsumer : public password_manager::PasswordStoreConsumer {
   public:
    explicit BreachCheckConsumer(PasswordHealthController* owner)
        : owner_(owner) {}
    ~BreachCheckConsumer() override = default;

    base::WeakPtr<BreachCheckConsumer> GetWeakPtr() {
      return weak_factory_.GetWeakPtr();
    }

    void OnGetPasswordStoreResultsOrErrorFrom(
        password_manager::PasswordStoreInterface* store,
        base::expected<std::vector<password_manager::StoredCredential>,
                       password_manager::PasswordStoreBackendError>
            results_or_error) override {
      owner_->OnBreachLoginsLoaded(std::move(results_or_error));
    }

   private:
    raw_ptr<PasswordHealthController> owner_;
    base::WeakPtrFactory<BreachCheckConsumer> weak_factory_{this};
  };

  void OnAuditLoginsLoaded(
      base::expected<std::vector<password_manager::StoredCredential>,
                     password_manager::PasswordStoreBackendError>
          results_or_error) {
    audit_in_flight_ = false;
    PasswordHealthSummary out;
    out.available = true;
    out.loaded = true;

    if (!results_or_error.has_value()) {
      out.error = true;
      out.summary = "Could not read saved passwords for offline audit.";
    } else {
      password_hygiene::PasswordReuseAuditor reuse_auditor;
      const std::vector<password_manager::StoredCredential>& creds =
          results_or_error.value();

      for (const password_manager::StoredCredential& cred : creds) {
        if (ShouldSkipCredential(cred)) {
          continue;
        }
        if (out.total_saved >= password_hygiene::kMaxReuseEntries) {
          break;
        }

        const std::string site_host = ExtractSiteHost(cred);
        const std::string display_site =
            site_host.empty() ? std::string("saved site") : site_host;

        // Convert via SecureU16String directly into RAII-cleansed UTF-8 buffer.
        ScopedCleansedString pw_utf8;
        {
          const crypto::SecureU16String secure_pw =
              cred.password_value.secure_value();
          base::UTF16ToUTF8(secure_pw.data(), secure_pw.size(), &pw_utf8.value);
        }
        if (pw_utf8.value.empty()) {
          continue;
        }

        ScopedCleansedString user_utf8;
        if (!cred.username_value.empty()) {
          base::UTF16ToUTF8(cred.username_value.data(),
                            cred.username_value.size(), &user_utf8.value);
        }

        password_hygiene::PasswordAuditContext ctx;
        ctx.site_host = site_host;
        if (!user_utf8.value.empty()) {
          if (user_utf8.value.find('@') != std::string::npos) {
            ctx.email = user_utf8.value;
          } else {
            ctx.username = user_utf8.value;
          }
        }

        const password_hygiene::PasswordAuditResult audit =
            password_hygiene::AuditPasswordStrength(pw_utf8.value, ctx);
        reuse_auditor.AddCredential(display_site, pw_utf8.value);

        ++out.total_saved;
        switch (audit.strength) {
          case password_hygiene::PasswordStrength::kVeryWeak:
          case password_hygiene::PasswordStrength::kWeak:
            ++out.weak_count;
            if (out.weak_sites.size() < kMaxReportedWeakSites) {
              PasswordWeakSiteSummary item;
              item.site = display_site;
              item.strength_label = std::string(
                  password_hygiene::PasswordStrengthToString(audit.strength));
              item.tips = audit.tips;
              out.weak_sites.push_back(std::move(item));
            }
            break;
          case password_hygiene::PasswordStrength::kFair:
            ++out.fair_count;
            break;
          case password_hygiene::PasswordStrength::kStrong:
          case password_hygiene::PasswordStrength::kVeryStrong:
            ++out.strong_count;
            break;
        }
      }

      const password_hygiene::PasswordReuseReport reuse =
          reuse_auditor.BuildReport();
      reuse_auditor.Reset();

      out.reused_group_count = reuse.reused_group_count;
      out.reused_site_count = reuse.affected_site_count;
      for (const password_hygiene::ReuseGroup& group : reuse.reused_groups) {
        if (out.reused_groups.size() >= kMaxReportedReuseGroups) {
          break;
        }
        // Copy ONLY site hostnames, never group_id HMAC hex tags.
        PasswordReuseGroupSummary item;
        item.sites = group.sites;
        out.reused_groups.push_back(std::move(item));
      }

      if (out.total_saved == 0) {
        out.summary = "No saved passwords in this browser profile.";
      } else if (out.weak_count == 0 && out.reused_group_count == 0) {
        out.summary = "Checked " + std::to_string(out.total_saved) +
                      (out.total_saved == 1 ? " saved password"
                                            : " saved passwords") +
                      " offline. No weak or reused passwords found.";
      } else {
        out.summary = "Checked " + std::to_string(out.total_saved) +
                      (out.total_saved == 1 ? " saved password"
                                            : " saved passwords") +
                      " offline: " + std::to_string(out.weak_count) +
                      " weak, " + std::to_string(out.reused_group_count) +
                      (out.reused_group_count == 1 ? " reused group."
                                                   : " reused groups.");
      }
    }

    auto callbacks = std::move(audit_callbacks_);
    audit_callbacks_.clear();
    for (auto& cb : callbacks) {
      std::move(cb).Run(out);
    }
  }

  void OnBreachLoginsLoaded(
      base::expected<std::vector<password_manager::StoredCredential>,
                     password_manager::PasswordStoreBackendError>
          results_or_error) {
    if (!results_or_error.has_value()) {
      breach_in_flight_ = false;
      breach_url_loader_factory_.reset();
      BreachCheckSummary summary;
      summary.available = true;
      summary.ran = false;
      summary.error = true;
      summary.status_message =
          "Could not read saved passwords for breach check.";
      if (breach_callback_) {
        std::move(breach_callback_).Run(std::move(summary));
      }
      return;
    }

    // Hash every password synchronously into 5-char prefix requests + 35-char
    // suffix sessions, cleansing every temporary UTF-8 buffer via RAII before
    // any network request begins, and deduplicate by 5-char SHA-1 prefix.
    std::map<std::string, password_hygiene::HibpClient::BatchPrefixGroup>
        grouped_by_prefix;
    size_t processed = 0;
    for (const password_manager::StoredCredential& cred :
         results_or_error.value()) {
      if (ShouldSkipCredential(cred)) {
        continue;
      }
      if (processed >= password_hygiene::kMaxReuseEntries) {
        break;
      }

      ScopedCleansedString pw_utf8;
      {
        const crypto::SecureU16String secure_pw =
            cred.password_value.secure_value();
        base::UTF16ToUTF8(secure_pw.data(), secure_pw.size(), &pw_utf8.value);
      }
      if (pw_utf8.value.empty()) {
        continue;
      }

      password_hygiene::ScopedBreachCheckSession session;
      password_hygiene::RangeRequest req;
      const password_hygiene::HibpError start_err =
          session.Start(pw_utf8.value, breach_consent_, &req);
      // pw_utf8 is cleansed automatically when this loop iteration ends.
      if (start_err != password_hygiene::HibpError::kOk) {
        session.Scrub();
        continue;
      }

      ++processed;
      std::string site = ExtractSiteHost(cred);
      if (site.empty()) {
        site = "saved site";
      }
      auto& group = grouped_by_prefix[req.prefix_hex];
      if (group.request.prefix_hex.empty()) {
        group.request = std::move(req);
      }
      group.items.emplace_back(std::move(site), std::move(session));
    }

    std::vector<password_hygiene::HibpClient::BatchPrefixGroup> groups;
    groups.reserve(grouped_by_prefix.size());
    for (auto& [prefix, group] : grouped_by_prefix) {
      groups.push_back(std::move(group));
    }

    scoped_refptr<network::SharedURLLoaderFactory> factory =
        std::move(breach_url_loader_factory_);
    hibp_client_.CheckPreparedBatch(
        std::move(groups), breach_consent_, std::move(factory),
        base::BindOnce(&PasswordHealthController::OnHibpBatchComplete,
                       weak_factory_.GetWeakPtr()));
  }

  void OnHibpBatchComplete(password_hygiene::HibpClient::BatchResult result) {
    breach_in_flight_ = false;
    BreachCheckSummary summary;
    summary.available = true;
    summary.ran = true;
    summary.in_progress = false;
    summary.error = !result.ok;
    summary.checked_count = result.checked_count;
    summary.breached_count = result.breached_count;
    summary.prefixes_queried = result.unique_prefixes_queried;
    summary.breached_sites = std::move(result.breached_sites);
    summary.status_message = std::move(result.status_message);

    if (breach_callback_) {
      std::move(breach_callback_).Run(std::move(summary));
    }
  }

  AuditConsumer audit_consumer_;
  BreachCheckConsumer breach_consumer_;
  bool audit_in_flight_ = false;
  std::vector<base::OnceCallback<void(PasswordHealthSummary)>> audit_callbacks_;

  bool breach_in_flight_ = false;
  password_hygiene::BreachCheckConsent breach_consent_;
  scoped_refptr<network::SharedURLLoaderFactory> breach_url_loader_factory_;
  base::OnceCallback<void(BreachCheckSummary)> breach_callback_;
  password_hygiene::HibpClient hibp_client_;

  base::WeakPtrFactory<PasswordHealthController> weak_factory_{this};
};

struct PasskeyWorkerInput {
  bool webauthn_enabled = true;
  bool builtin_password_saving_enabled = true;
  bool builtin_password_autofill_enabled = true;
  bool native_hosts_managed = false;
  std::vector<std::string> allowed_native_hosts;
  std::vector<std::string> policy_blocklist;
  std::vector<std::string> policy_allowlist;
  std::vector<password_hygiene::InstalledExtensionInput> extensions;
};

bool IsHostAllowedInWorker(const PasskeyWorkerInput& input,
                           const std::string& host_name) {
  if (input.native_hosts_managed) {
    const bool blocked =
        std::find(input.policy_blocklist.begin(), input.policy_blocklist.end(),
                  host_name) != input.policy_blocklist.end() ||
        std::find(input.policy_blocklist.begin(), input.policy_blocklist.end(),
                  "*") != input.policy_blocklist.end();
    if (!blocked) {
      return true;
    }
    return std::find(input.policy_allowlist.begin(),
                     input.policy_allowlist.end(),
                     host_name) != input.policy_allowlist.end();
  }
  return std::find(input.allowed_native_hosts.begin(),
                   input.allowed_native_hosts.end(),
                   host_name) != input.allowed_native_hosts.end();
}

PasskeyHealthSummary EvaluatePasskeysOnWorker(PasskeyWorkerInput worker_in) {
  password_hygiene::PasskeyDiagnosticsInput input;
  input.platform_authenticator =
      password_hygiene::ProbePlatformAuthenticator();
  input.webauthn_enabled = worker_in.webauthn_enabled;
  input.builtin_password_saving_enabled =
      worker_in.builtin_password_saving_enabled;
  input.builtin_password_autofill_enabled =
      worker_in.builtin_password_autofill_enabled;
  input.extensions = std::move(worker_in.extensions);

  const std::vector<NativeHost> scanned = ScanNativeHosts();
  for (const NativeHost& host : scanned) {
    password_hygiene::NativeHostInput nh;
    nh.name = host.name;
    nh.manifest_valid = true;
    nh.executable_present = !host.app.empty() && base::PathExists(host.app);
    nh.allowed_by_browser = IsHostAllowedInWorker(worker_in, host.name);
    nh.allowed_extension_ids = host.add_on_ids;
    input.native_hosts.push_back(std::move(nh));
  }

  const password_hygiene::PasskeyDiagnosticsReport report =
      password_hygiene::EvaluatePasskeyAndManagerHealth(input);

  PasskeyHealthSummary out;
  out.available = true;
  out.overall_status = std::string(
      password_hygiene::HealthSeverityToString(report.overall_status));
  out.passkeys_ready = report.passkeys_ready;
  out.platform_authenticator_ready = report.platform_authenticator_ready;
  out.has_active_external_manager = report.has_active_external_manager;
  out.has_conflicting_managers = report.has_conflicting_managers;
  out.has_native_host_issue = report.has_native_host_issue;
  out.webauthn_api_version = report.webauthn_api_version;
  out.summary = report.summary;

  for (const password_hygiene::PasswordManagerStatus& mgr : report.managers) {
    PasskeyManagerEntrySummary entry;
    entry.display_name = mgr.display_name;
    entry.enabled = mgr.enabled;
    entry.ready = mgr.ready;
    entry.native_host_state = std::string(
        password_hygiene::NativeHostStateToString(mgr.native_host_state));
    out.managers.push_back(std::move(entry));
  }
  for (const password_hygiene::HealthCheckItem& check : report.checks) {
    PasskeyHealthCheckSummary item;
    item.code =
        std::string(password_hygiene::HealthCheckCodeToString(check.code));
    item.severity =
        std::string(password_hygiene::HealthSeverityToString(check.severity));
    item.title = check.title;
    item.detail = check.detail;
    item.action = check.action;
    out.checks.push_back(std::move(item));
  }
  return out;
}

}  // namespace

PasswordWeakSiteSummary::PasswordWeakSiteSummary() = default;
PasswordWeakSiteSummary::PasswordWeakSiteSummary(
    const PasswordWeakSiteSummary&) = default;
PasswordWeakSiteSummary& PasswordWeakSiteSummary::operator=(
    const PasswordWeakSiteSummary&) = default;
PasswordWeakSiteSummary::PasswordWeakSiteSummary(
    PasswordWeakSiteSummary&&) noexcept = default;
PasswordWeakSiteSummary& PasswordWeakSiteSummary::operator=(
    PasswordWeakSiteSummary&&) noexcept = default;
PasswordWeakSiteSummary::~PasswordWeakSiteSummary() = default;

PasswordReuseGroupSummary::PasswordReuseGroupSummary() = default;
PasswordReuseGroupSummary::PasswordReuseGroupSummary(
    const PasswordReuseGroupSummary&) = default;
PasswordReuseGroupSummary& PasswordReuseGroupSummary::operator=(
    const PasswordReuseGroupSummary&) = default;
PasswordReuseGroupSummary::PasswordReuseGroupSummary(
    PasswordReuseGroupSummary&&) noexcept = default;
PasswordReuseGroupSummary& PasswordReuseGroupSummary::operator=(
    PasswordReuseGroupSummary&&) noexcept = default;
PasswordReuseGroupSummary::~PasswordReuseGroupSummary() = default;

PasswordHealthSummary::PasswordHealthSummary() = default;
PasswordHealthSummary::PasswordHealthSummary(const PasswordHealthSummary&) =
    default;
PasswordHealthSummary& PasswordHealthSummary::operator=(
    const PasswordHealthSummary&) = default;
PasswordHealthSummary::PasswordHealthSummary(
    PasswordHealthSummary&&) noexcept = default;
PasswordHealthSummary& PasswordHealthSummary::operator=(
    PasswordHealthSummary&&) noexcept = default;
PasswordHealthSummary::~PasswordHealthSummary() = default;

PasskeyHealthCheckSummary::PasskeyHealthCheckSummary() = default;
PasskeyHealthCheckSummary::PasskeyHealthCheckSummary(
    const PasskeyHealthCheckSummary&) = default;
PasskeyHealthCheckSummary& PasskeyHealthCheckSummary::operator=(
    const PasskeyHealthCheckSummary&) = default;
PasskeyHealthCheckSummary::PasskeyHealthCheckSummary(
    PasskeyHealthCheckSummary&&) noexcept = default;
PasskeyHealthCheckSummary& PasskeyHealthCheckSummary::operator=(
    PasskeyHealthCheckSummary&&) noexcept = default;
PasskeyHealthCheckSummary::~PasskeyHealthCheckSummary() = default;

PasskeyManagerEntrySummary::PasskeyManagerEntrySummary() = default;
PasskeyManagerEntrySummary::PasskeyManagerEntrySummary(
    const PasskeyManagerEntrySummary&) = default;
PasskeyManagerEntrySummary& PasskeyManagerEntrySummary::operator=(
    const PasskeyManagerEntrySummary&) = default;
PasskeyManagerEntrySummary::PasskeyManagerEntrySummary(
    PasskeyManagerEntrySummary&&) noexcept = default;
PasskeyManagerEntrySummary& PasskeyManagerEntrySummary::operator=(
    PasskeyManagerEntrySummary&&) noexcept = default;
PasskeyManagerEntrySummary::~PasskeyManagerEntrySummary() = default;

PasskeyHealthSummary::PasskeyHealthSummary() = default;
PasskeyHealthSummary::PasskeyHealthSummary(const PasskeyHealthSummary&) =
    default;
PasskeyHealthSummary& PasskeyHealthSummary::operator=(
    const PasskeyHealthSummary&) = default;
PasskeyHealthSummary::PasskeyHealthSummary(PasskeyHealthSummary&&) noexcept =
    default;
PasskeyHealthSummary& PasskeyHealthSummary::operator=(
    PasskeyHealthSummary&&) noexcept = default;
PasskeyHealthSummary::~PasskeyHealthSummary() = default;

BreachCheckSummary::BreachCheckSummary() = default;
BreachCheckSummary::BreachCheckSummary(const BreachCheckSummary&) = default;
BreachCheckSummary& BreachCheckSummary::operator=(const BreachCheckSummary&) =
    default;
BreachCheckSummary::BreachCheckSummary(BreachCheckSummary&&) noexcept = default;
BreachCheckSummary& BreachCheckSummary::operator=(
    BreachCheckSummary&&) noexcept = default;
BreachCheckSummary::~BreachCheckSummary() = default;

void RequestPasswordHealthAudit(
    content::BrowserContext* context,
    base::OnceCallback<void(PasswordHealthSummary)> callback) {
  if (!callback) {
    return;
  }
  if (!context || context->IsOffTheRecord()) {
    PasswordHealthSummary summary;
    summary.available = false;
    summary.loaded = true;
    summary.summary =
        "Saved password health audit is not available in a private window.";
    std::move(callback).Run(std::move(summary));
    return;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  PasswordHealthController* controller =
      PasswordHealthController::GetOrCreate(profile);
  if (!controller) {
    PasswordHealthSummary summary;
    summary.available = false;
    summary.loaded = true;
    summary.summary = "Saved password audit is unavailable for this profile.";
    std::move(callback).Run(std::move(summary));
    return;
  }
  controller->StartAudit(profile, std::move(callback));
}

void RequestPasskeyHealthDiagnostics(
    content::BrowserContext* context,
    base::OnceCallback<void(PasskeyHealthSummary)> callback) {
  if (!callback) {
    return;
  }
  if (!context) {
    PasskeyHealthSummary summary;
    summary.available = false;
    summary.summary = "Passkey diagnostics are unavailable.";
    std::move(callback).Run(std::move(summary));
    return;
  }

  PasskeyWorkerInput worker_in;
  Profile* profile = Profile::FromBrowserContext(context);
  PrefService* prefs = profile ? profile->GetPrefs() : nullptr;
  if (prefs) {
    if (prefs->FindPreference(
            password_manager::prefs::kCredentialsEnableService)) {
      worker_in.builtin_password_saving_enabled = prefs->GetBoolean(
          password_manager::prefs::kCredentialsEnableService);
    }
    if (prefs->FindPreference(
            password_manager::prefs::kCredentialsEnableAutosignin)) {
      worker_in.builtin_password_autofill_enabled = prefs->GetBoolean(
          password_manager::prefs::kCredentialsEnableAutosignin);
    }
    worker_in.native_hosts_managed =
        prefs->IsManagedPreference(
            extensions::pref_names::kNativeMessagingBlocklist) ||
        prefs->IsManagedPreference(
            extensions::pref_names::kNativeMessagingAllowlist);
    if (prefs->FindPreference(prefs::kNativeHostsAllowed)) {
      for (const base::Value& v : prefs->GetList(prefs::kNativeHostsAllowed)) {
        if (v.is_string()) {
          worker_in.allowed_native_hosts.push_back(v.GetString());
        }
      }
    }
    if (prefs->IsManagedPreference(
            extensions::pref_names::kNativeMessagingBlocklist)) {
      for (const base::Value& v :
           prefs->GetList(extensions::pref_names::kNativeMessagingBlocklist)) {
        if (v.is_string()) {
          worker_in.policy_blocklist.push_back(v.GetString());
        }
      }
    }
    if (prefs->IsManagedPreference(
            extensions::pref_names::kNativeMessagingAllowlist)) {
      for (const base::Value& v :
           prefs->GetList(extensions::pref_names::kNativeMessagingAllowlist)) {
        if (v.is_string()) {
          worker_in.policy_allowlist.push_back(v.GetString());
        }
      }
    }
  }

  if (extensions::ExtensionRegistry* registry =
          extensions::ExtensionRegistry::Get(context)) {
    for (const auto& ext : registry->GenerateInstalledExtensionsSet()) {
      if (!ext || !ext->is_extension()) {
        continue;
      }
      password_hygiene::InstalledExtensionInput entry;
      entry.id = ext->id();
      entry.name = ext->name();
      entry.enabled = registry->enabled_extensions().Contains(ext->id());
      worker_in.extensions.push_back(std::move(entry));
    }
  }

  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
      base::BindOnce(&EvaluatePasskeysOnWorker, std::move(worker_in)),
      std::move(callback));
}

void RequestOptInBreachCheck(
    content::BrowserContext* context,
    bool explicit_user_click,
    base::OnceCallback<void(BreachCheckSummary)> callback) {
  if (!callback) {
    return;
  }
  if (!context || context->IsOffTheRecord()) {
    BreachCheckSummary summary;
    summary.available = false;
    summary.ran = false;
    summary.status_message =
        "Password breach checks are not available in a private window.";
    std::move(callback).Run(std::move(summary));
    return;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  PasswordHealthController* controller =
      PasswordHealthController::GetOrCreate(profile);
  if (!controller) {
    BreachCheckSummary summary;
    summary.available = false;
    summary.ran = false;
    summary.status_message = "Password breach check is unavailable.";
    std::move(callback).Run(std::move(summary));
    return;
  }
  controller->StartOptInBreachCheck(profile, explicit_user_click,
                                    std::move(callback));
}

}  // namespace boring
