// Copyright 2026 boring. BSD style license.

#include "components/boring/lists/scriptlet_updater.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/at_exit.h"
#include "base/base64.h"
#include "base/command_line.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/location.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/adblock/adblock_ffi.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/lists/list_paths.h"
#include "components/boring/lists/list_updater.h"
#include "components/boring/lists/list_versions.h"
#include "components/prefs/pref_service.h"
#include "crypto/sha2.h"
#include "net/base/load_flags.h"
#include "net/base/url_util.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/redirect_info.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/mojom/url_response_head.mojom.h"
#include "url/url_constants.h"

namespace boring {

namespace {

// Dedicated reviewed release tag for signed uBO scriptlet hot-updates.
// Shares the same GitHub release hosts disclosed under blocking_lists in
// components/boring/protection/connections.json.
constexpr char kDefaultScriptletFeedUrl[] =
    "https://github.com/JD-D3V/boring-web-browser/releases/download/"
    "scriptlets/";

constexpr std::string_view kReleaseAssetHosts[] = {
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
};

constexpr char kManifestName[] = "scriptlets.json";
constexpr char kManifestSignatureName[] = "scriptlets.json.sig";
constexpr char kResourcesFileName[] = "resources.json";

constexpr char kFeedUrlSwitch[] = "boring-scriptlet-url";
constexpr char kDisableSwitch[] = "disable-boring-list-updates";
constexpr char kCheckNowSwitch[] = "boring-check-lists-now";

constexpr std::string_view kOutcomeOk = "ok";
constexpr std::string_view kOutcomeNetwork = "network";
constexpr std::string_view kOutcomeSignature = "signature";
constexpr std::string_view kOutcomeManifest = "manifest";
constexpr std::string_view kOutcomeContent = "content";
constexpr std::string_view kOutcomeStale = "stale";

constexpr base::TimeDelta kStartupCheckDelay = base::Seconds(20);
constexpr base::TimeDelta kNetworkRetryBackoff = base::Minutes(15);
constexpr base::TimeDelta kInMemoryRecheckInterval = base::Hours(1);
constexpr base::TimeDelta kRecheckInterval = base::Hours(24);

constexpr size_t kMaxManifestBytes = 64 * 1024;
constexpr size_t kMaxSignatureBytes = 8 * 1024;
constexpr size_t kMaxResourceEntries = 2048;

constexpr std::string_view kAllowedMimes[] = {
    "application/javascript",
    "application/json",
    "application/octet-stream",
    "audio/mp3",
    "fn/javascript",
    "image/gif",
    "image/png",
    "text/css",
    "text/html",
    "text/plain",
    "text/xml",
    "video/mp4",
};

constexpr std::string_view kCoreRequiredResources[] = {
    "set-constant.js",
    "safe-self.fn",
    "noop.js",
};

int Today() {
  return ListDayNumber(base::Time::Now().InMillisecondsSinceUnixEpoch() / 1000);
}

std::string HashOfString(std::string_view data) {
  return base::HexEncodeLower(crypto::SHA256HashString(data));
}

bool IsHexString(std::string_view value, size_t expected_len) {
  if (value.size() != expected_len) {
    return false;
  }
  for (char c : value) {
    if (!base::IsHexDigit(c)) {
      return false;
    }
  }
  return true;
}

bool IsSafeTagString(std::string_view value) {
  if (value.empty() || value.size() > 64) {
    return false;
  }
  for (char c : value) {
    if (!base::IsAsciiAlpha(c) && !base::IsAsciiDigit(c) && c != '.' &&
        c != '-' && c != '_' && c != '+') {
      return false;
    }
  }
  return true;
}

bool IsSafeResourceName(std::string_view name) {
  if (name.empty() || name.size() > 128 ||
      (!base::IsAsciiAlpha(name.front()) &&
       !base::IsAsciiDigit(name.front())) ||
      name.find("..") != std::string_view::npos) {
    return false;
  }
  for (char c : name) {
    if (!base::IsAsciiAlpha(c) && !base::IsAsciiDigit(c) && c != '.' &&
        c != '-' && c != '_') {
      return false;
    }
  }
  return true;
}

// Redirect aliases in uBlock Origin may contain domain paths (e.g.
// "google-analytics.com/analytics.js") or ABP resource names (e.g.
// "abp-resource:blank-js"), but never traversal (".."), double slashes ("//"),
// or leading/trailing slashes or colons.
bool IsSafeResourceAlias(std::string_view alias) {
  if (alias.empty() || alias.size() > 128 ||
      (!base::IsAsciiAlpha(alias.front()) &&
       !base::IsAsciiDigit(alias.front())) ||
      alias.back() == '/' || alias.back() == ':' ||
      alias.find("..") != std::string_view::npos ||
      alias.find("//") != std::string_view::npos) {
    return false;
  }
  for (char c : alias) {
    if (!base::IsAsciiAlpha(c) && !base::IsAsciiDigit(c) && c != '.' &&
        c != '-' && c != '_' && c != '/' && c != ':') {
      return false;
    }
  }
  return true;
}

bool IsAllowedMime(std::string_view mime) {
  return std::ranges::find(kAllowedMimes, mime) != std::end(kAllowedMimes);
}

std::optional<std::array<int, 3>> ParseSemver(std::string_view text) {
  const std::vector<std::string_view> parts =
      base::SplitStringPiece(text, ".", base::KEEP_WHITESPACE,
                             base::SPLIT_WANT_ALL);
  if (parts.empty() || parts.size() > 3) {
    return std::nullopt;
  }
  std::array<int, 3> out = {0, 0, 0};
  for (size_t i = 0; i < parts.size(); ++i) {
    int num = -1;
    if (parts[i].empty() || !base::StringToInt(parts[i], &num) || num < 0) {
      return std::nullopt;
    }
    out[i] = num;
  }
  return out;
}

bool IsAllowedRedirect(const GURL& feed, const GURL& to) {
  if (to.scheme() == feed.scheme() && to.host() == feed.host() &&
      to.port() == feed.port()) {
    return true;
  }
  return to.SchemeIs(url::kHttpsScheme) &&
         std::ranges::find(kReleaseAssetHosts, to.host()) !=
             std::end(kReleaseAssetHosts);
}

std::unique_ptr<network::SimpleURLLoader> MakeLoader(const GURL& url,
                                                     bool no_cache) {
  net::NetworkTrafficAnnotationTag annotation =
      net::DefineNetworkTrafficAnnotation("boring_scriptlet_updates", R"(
        semantics {
          sender: "boring scriptlet updates"
          description:
            "Downloads reviewed, ECDSA-signed uBlock Origin scriptlet updates "
            "separately from daily filter lists so site-fix scriptlets stay "
            "current between browser releases."
          trigger:
            "Checked at most once a day when signed scriptlet hot-updates are "
            "enabled. Skipped in private windows."
          data:
            "Nothing about the user or the pages they visit. A plain request "
            "for a fixed signed manifest and resource file, with no cookies "
            "and no identifier of any kind."
          destination: OTHER
          destination_other: "The project's own release host."
        }
        policy {
          cookies_allowed: NO
          setting:
            "On by default. Turned off with Signed scriptlet updates on the "
            "Protection page."
          policy_exception_justification: "Not implemented yet."
        })");

  auto request = std::make_unique<network::ResourceRequest>();
  request->url = url;
  request->method = "GET";
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  if (no_cache) {
    request->load_flags = net::LOAD_DISABLE_CACHE;
  }
  return network::SimpleURLLoader::Create(std::move(request), annotation);
}

bool WriteFileAtomically(const base::FilePath& path, std::string_view content) {
  if (path.empty() || !base::CreateDirectory(path.DirName())) {
    return false;
  }
  const base::FilePath part = path.AddExtensionASCII(".part");
  if (!base::WriteFile(part, content)) {
    base::DeleteFile(part);
    return false;
  }
  if (!base::ReplaceFile(part, path, nullptr)) {
    base::DeleteFile(part);
    return false;
  }
  return true;
}

std::string FormatMarker(bool verified,
                         int version,
                         std::string_view ubo_tag,
                         std::string_view ubo_commit,
                         std::string_view sha256,
                         int64_t size,
                         std::string_view outcome) {
  return base::StrCat(
      {"# Verified signed scriptlet hot-update marker.\nverified=",
       verified ? "1" : "0", "\n", kMarkerVersionKey, "=",
       base::NumberToString(version), "\nubo_tag=", ubo_tag,
       "\nubo_commit=", ubo_commit, "\nsha256=", sha256,
       "\nsize=", base::NumberToString(size), "\noutcome=", outcome, "\n"});
}

}  // namespace

ScriptletUpdater::Status::Status() = default;
ScriptletUpdater::Status::Status(const Status&) = default;
ScriptletUpdater::Status& ScriptletUpdater::Status::operator=(const Status&) =
    default;
ScriptletUpdater::Status::~Status() = default;

// static
ScriptletUpdater* ScriptletUpdater::GetInstance() {
  static base::NoDestructor<ScriptletUpdater> instance;
  return instance.get();
}

ScriptletUpdater::ScriptletUpdater() {
  // GetInstance() may be constructed on a non-UI thread (e.g. when
  // AdblockService registers its update callback), while MaybeCheck() and
  // network callbacks run on the UI thread.
  DETACH_FROM_SEQUENCE(sequence_checker_);
}
ScriptletUpdater::~ScriptletUpdater() = default;

// static
GURL ScriptletUpdater::GetFeedUrl() {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  GURL url(kDefaultScriptletFeedUrl);
  if (command_line->HasSwitch(kFeedUrlSwitch)) {
    url = GURL(command_line->GetSwitchValueASCII(kFeedUrlSwitch));
    if (!url.is_valid() ||
        (!url.SchemeIs(url::kHttpsScheme) && !net::IsLocalhost(url))) {
      return GURL();
    }
  }
  std::string spec = url.spec();
  if (!spec.empty() && spec.back() != '/') {
    spec.push_back('/');
    url = GURL(spec);
  }
  return url;
}

// static
bool ScriptletUpdater::CanUpdate() {
  const GURL feed = GetFeedUrl();
  return feed.is_valid() && ListUpdater::HasUsableKeyForFeed(feed);
}

// static
bool ScriptletUpdater::IsEnabled(const PrefService* prefs) {
  if (!CanUpdate()) {
    return false;
  }
  if (base::CommandLine::ForCurrentProcess()->HasSwitch(kDisableSwitch)) {
    return false;
  }
  if (prefs && prefs->FindPreference(prefs::kBoringScriptletHotUpdates)) {
    return prefs->GetBoolean(prefs::kBoringScriptletHotUpdates);
  }
  return true;
}

// static
bool ScriptletUpdater::IsCrateVersionAtLeast(std::string_view actual,
                                             std::string_view minimum) {
  if (minimum.empty()) {
    return true;
  }
  const std::optional<std::array<int, 3>> lhs = ParseSemver(actual);
  const std::optional<std::array<int, 3>> rhs = ParseSemver(minimum);
  if (!lhs || !rhs) {
    return false;
  }
  return *lhs >= *rhs;
}

// static
bool ScriptletUpdater::ValidateResourcesJsonStructure(
    std::string_view json_text) {
  if (json_text.empty() || json_text.size() > kMaxScriptletBytes) {
    return false;
  }
  const std::optional<base::ListValue> parsed =
      base::JSONReader::ReadList(json_text, base::JSON_PARSE_RFC);
  if (!parsed || parsed->empty() || parsed->size() > kMaxResourceEntries) {
    return false;
  }

  std::set<std::string> seen_idents;
  std::set<std::string> primary_names;
  std::vector<std::string> needed_deps;
  for (const base::Value& item : *parsed) {
    const base::DictValue* entry = item.GetIfDict();
    if (!entry) {
      return false;
    }
    for (const auto [key, _] : *entry) {
      if (key != "name" && key != "aliases" && key != "kind" &&
          key != "content" && key != "dependencies" && key != "permission") {
        return false;
      }
    }
    const std::string* name = entry->FindString("name");
    const base::ListValue* aliases = entry->FindList("aliases");
    const base::DictValue* kind = entry->FindDict("kind");
    const std::string* mime = kind ? kind->FindString("mime") : nullptr;
    const std::string* content = entry->FindString("content");
    if (!name || !aliases || !mime || !content || !IsSafeResourceName(*name) ||
        !IsAllowedMime(*mime)) {
      return false;
    }
    const bool allow_empty_content =
        (*name == "empty" && *mime == "application/octet-stream");
    if (content->empty() && !allow_empty_content) {
      return false;
    }
    if (!seen_idents.insert(*name).second) {
      return false;
    }
    primary_names.insert(*name);
    for (const base::Value& alias : *aliases) {
      if (!alias.is_string() || !IsSafeResourceAlias(alias.GetString())) {
        return false;
      }
      if (!seen_idents.insert(alias.GetString()).second) {
        return false;
      }
    }
    if (!content->empty()) {
      std::string decoded;
      if (!base::Base64Decode(*content, &decoded)) {
        return false;
      }
    }
    if (const base::Value* deps_val = entry->Find("dependencies")) {
      const base::ListValue* deps = deps_val->GetIfList();
      if (!deps) {
        return false;
      }
      for (const base::Value& dep : *deps) {
        if (!dep.is_string() || !IsSafeResourceName(dep.GetString())) {
          return false;
        }
        needed_deps.push_back(dep.GetString());
      }
    }
    if (const base::Value* perm_val = entry->Find("permission")) {
      const std::optional<int> perm = perm_val->GetIfInt();
      if (!perm || (*perm != 0 && *perm != 1)) {
        return false;
      }
    }
  }

  for (const std::string& dep : needed_deps) {
    if (!primary_names.contains(dep)) {
      return false;
    }
  }
  for (std::string_view required : kCoreRequiredResources) {
    if (!primary_names.contains(std::string(required))) {
      return false;
    }
  }
  return true;
}

void ScriptletUpdater::AddUpdateCallback(base::RepeatingClosure callback) {
  if (!callback) {
    return;
  }
  base::AutoLock lock(callbacks_lock_);
  update_callbacks_.push_back(std::move(callback));
}

void ScriptletUpdater::RegisterAtExitCleanupOnce() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (at_exit_registered_) {
    return;
  }
  at_exit_registered_ = true;
  base::AtExitManager::RegisterTask(base::BindOnce([] {
    ScriptletUpdater::GetInstance()->ResetForShutdown();
  }));
}

void ScriptletUpdater::ResetForShutdown() {
  weak_factory_.InvalidateWeakPtrs();
  loader_.reset();
  factory_.reset();
  check_scheduled_ = false;
  running_ = false;
}

void ScriptletUpdater::NotifyPrefChanged(const PrefService* prefs) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (prefs && prefs->FindPreference(prefs::kBoringScriptletHotUpdates)) {
    const bool disabled = !prefs->GetBoolean(prefs::kBoringScriptletHotUpdates);
    disabled_by_pref_.store(disabled, std::memory_order_release);
    if (disabled && check_scheduled_) {
      weak_factory_.InvalidateWeakPtrs();
      check_scheduled_ = false;
    }
  }
}

void ScriptletUpdater::MaybeCheck(
    const PrefService* prefs,
    scoped_refptr<network::SharedURLLoaderFactory> factory) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (prefs && prefs->FindPreference(prefs::kBoringScriptletHotUpdates)) {
    disabled_by_pref_.store(
        !prefs->GetBoolean(prefs::kBoringScriptletHotUpdates),
        std::memory_order_release);
  }
  if (!IsEnabled(prefs)) {
    if (check_scheduled_) {
      weak_factory_.InvalidateWeakPtrs();
      check_scheduled_ = false;
    }
    return;
  }
  if (disabled_by_pref_.load(std::memory_order_acquire)) {
    return;
  }
  if (running_ || check_scheduled_ || !factory || !GetFeedUrl().is_valid()) {
    return;
  }
  const bool check_now =
      base::CommandLine::ForCurrentProcess()->HasSwitch(kCheckNowSwitch);
  if (!check_now && !last_disk_check_.is_null() &&
      (base::TimeTicks::Now() - last_disk_check_) < kInMemoryRecheckInterval) {
    return;
  }
  if (!check_now && !startup_deferred_ &&
      base::SequencedTaskRunner::HasCurrentDefault()) {
    RegisterAtExitCleanupOnce();
    startup_deferred_ = true;
    check_scheduled_ = true;
    // Never bind raw per-profile PrefService* across the 20s delay: this
    // singleton outlives individual Profiles under multi-profile teardown.
    // MaybeCheck()/NotifyPrefChanged() update `disabled_by_pref_` and cancel
    // the pending callback when disabled, and StartScheduledCheck() re-checks
    // both `disabled_by_pref_` and IsEnabled(/*prefs=*/nullptr).
    base::SequencedTaskRunner::GetCurrentDefault()->PostDelayedTask(
        FROM_HERE,
        base::BindOnce(&ScriptletUpdater::StartScheduledCheck,
                       weak_factory_.GetWeakPtr(), std::move(factory)),
        kStartupCheckDelay);
    return;
  }
  StartCheck(std::move(factory));
}

void ScriptletUpdater::StartScheduledCheck(
    scoped_refptr<network::SharedURLLoaderFactory> factory) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  check_scheduled_ = false;
  if (running_ || !factory ||
      disabled_by_pref_.load(std::memory_order_acquire) ||
      !IsEnabled(/*prefs=*/nullptr)) {
    return;
  }
  StartCheck(std::move(factory));
}

void ScriptletUpdater::StartCheck(
    scoped_refptr<network::SharedURLLoaderFactory> factory) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  RegisterAtExitCleanupOnce();
  running_ = true;
  asked_ = false;
  saved_ok_ = false;
  offer_ = Offer();
  manifest_.clear();
  outcome_.clear();
  factory_ = std::move(factory);
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
       base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
      base::BindOnce(&ScriptletUpdater::LookAtWhatWeHave),
      base::BindOnce(&ScriptletUpdater::OnLookedAtDisk,
                     weak_factory_.GetWeakPtr()));
}

// static
ScriptletUpdater::Local ScriptletUpdater::LookAtWhatWeHave() {
  Local local;
  if (GetDownloadedScriptletsDir().empty()) {
    return local;
  }

  const base::Time now = base::Time::Now();
  const base::Time marker_at = GetWrittenAt(GetScriptletMarkerPath());
  const std::string marker = ReadScriptletMarker();
  const bool check_now =
      base::CommandLine::ForCurrentProcess()->HasSwitch(kCheckNowSwitch);
  const base::TimeDelta cooldown =
      (!marker.empty() && MarkerValue(marker, "outcome") == kOutcomeNetwork)
          ? kNetworkRetryBackoff
          : kRecheckInterval;
  if (!check_now && !marker_at.is_null() && marker_at <= now &&
      (now - marker_at) < cooldown) {
    return local;
  }

  local.worth_asking = true;
  local.shipped_version = GetShippedScriptletVersion();

  if (!marker.empty()) {
    local.has_verified_copy = MarkerValue(marker, "verified") == "1";
    int parsed_version = 0;
    if (base::StringToInt(MarkerValue(marker, kMarkerVersionKey),
                          &parsed_version) &&
        parsed_version > 0) {
      local.downloaded_version = parsed_version;
    }
    local.downloaded_sha256 =
        base::ToLowerASCII(MarkerValue(marker, "sha256"));
    local.downloaded_tag = MarkerValue(marker, "ubo_tag");
    local.downloaded_commit = MarkerValue(marker, "ubo_commit");
    base::StringToInt64(MarkerValue(marker, "size"), &local.downloaded_size);
  }
  return local;
}

void ScriptletUpdater::OnLookedAtDisk(Local local) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  last_disk_check_ = base::TimeTicks::Now();
  if (!local.worth_asking ||
      disabled_by_pref_.load(std::memory_order_acquire) ||
      !IsEnabled(/*prefs=*/nullptr)) {
    Finish();
    return;
  }
  local_ = std::move(local);
  asked_ = true;
  loader_ = MakeLoader(GetFeedUrl().Resolve(kManifestName), /*no_cache=*/true);
  LimitRedirects();
  loader_->DownloadToString(
      factory_.get(),
      base::BindOnce(&ScriptletUpdater::OnManifest, weak_factory_.GetWeakPtr()),
      kMaxManifestBytes);
}

void ScriptletUpdater::OnManifest(std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  loader_.reset();
  if (!body) {
    FinishWith(kOutcomeNetwork);
    return;
  }
  // Hold the exact bytes served so ECDSA P-256 verification checks the signed
  // payload verbatim before any JSON parsing happens.
  manifest_ = std::move(*body);
  loader_ = MakeLoader(GetFeedUrl().Resolve(kManifestSignatureName),
                       /*no_cache=*/true);
  LimitRedirects();
  loader_->DownloadToString(
      factory_.get(),
      base::BindOnce(&ScriptletUpdater::OnManifestSignature,
                     weak_factory_.GetWeakPtr()),
      kMaxSignatureBytes);
}

void ScriptletUpdater::OnManifestSignature(std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  loader_.reset();
  if (!body ||
      !ListUpdater::VerifySignedManifest(manifest_, *body, GetFeedUrl())) {
    FinishWith(kOutcomeSignature);
    return;
  }
  ApplyManifest();
}

void ScriptletUpdater::ApplyManifest() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  const std::optional<base::DictValue> parsed =
      base::JSONReader::ReadDict(manifest_, base::JSON_PARSE_RFC);
  if (!parsed) {
    FinishWith(kOutcomeManifest);
    return;
  }
  const std::optional<int> version = parsed->FindInt("version");
  const std::string* file = parsed->FindString("file");
  const std::string* sha256 = parsed->FindString("sha256");
  const std::optional<int> size = parsed->FindInt("size");
  const std::string* ubo_tag = parsed->FindString("ubo_tag");
  const std::string* ubo_commit = parsed->FindString("ubo_commit");
  const std::string* min_crate = parsed->FindString("min_engine_crate_version");
  if (!version || !file || *file != kResourcesFileName || !sha256 ||
      !IsHexString(*sha256, 64) || !size || *size <= 0 ||
      static_cast<size_t>(*size) > kMaxScriptletBytes || !ubo_tag ||
      !IsSafeTagString(*ubo_tag) || !ubo_commit ||
      !IsHexString(*ubo_commit, 40)) {
    FinishWith(kOutcomeManifest);
    return;
  }

  // Strict monotonic floor: refuse anything <= downloaded OR <= shipped.
  if (*version <= local_.downloaded_version) {
    FinishWith(kOutcomeStale);
    return;
  }
  if (*version <= local_.shipped_version) {
    FinishWith(kOutcomeStale);
    return;
  }
  if (!IsRealListVersion(*version, Today())) {
    FinishWith(kOutcomeManifest);
    return;
  }

  offer_.version = *version;
  offer_.size = *size;
  offer_.sha256 = base::ToLowerASCII(*sha256);
  offer_.ubo_tag = *ubo_tag;
  offer_.ubo_commit = base::ToLowerASCII(*ubo_commit);
  offer_.min_engine_crate_version = min_crate ? *min_crate : std::string();

  loader_ =
      MakeLoader(GetFeedUrl().Resolve(kResourcesFileName), /*no_cache=*/false);
  LimitRedirects();
  loader_->DownloadToString(
      factory_.get(),
      base::BindOnce(&ScriptletUpdater::OnResourcesDownloaded,
                     weak_factory_.GetWeakPtr()),
      kMaxScriptletBytes);
}

void ScriptletUpdater::LimitRedirects() {
  loader_->SetOnRedirectCallback(base::BindRepeating(
      [](base::WeakPtr<ScriptletUpdater> self, const GURL& url_before_redirect,
         const net::RedirectInfo& redirect_info,
         const network::mojom::URLResponseHead& response_head,
         std::vector<std::string>* removed_headers) {
        if (!self || IsAllowedRedirect(GetFeedUrl(), redirect_info.new_url)) {
          return;
        }
        self->loader_.reset();
        self->FinishWith(kOutcomeNetwork);
      },
      weak_factory_.GetWeakPtr()));
}

void ScriptletUpdater::OnResourcesDownloaded(std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  loader_.reset();
  if (!body) {
    FinishWith(kOutcomeNetwork);
    return;
  }
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
      base::BindOnce(&ScriptletUpdater::ValidateAndSave, offer_,
                     std::move(*body)),
      base::BindOnce(&ScriptletUpdater::OnResourcesSaved,
                     weak_factory_.GetWeakPtr()));
}

// static
bool ScriptletUpdater::ValidateAndSave(Offer offer, std::string body) {
  if (body.empty() || body.size() > kMaxScriptletBytes ||
      static_cast<int64_t>(body.size()) != offer.size) {
    return false;
  }
  if (HashOfString(body) != offer.sha256) {
    return false;
  }
  if (!ValidateResourcesJsonStructure(body)) {
    return false;
  }

  // Parse with the real Rust adblock engine (`boring_resources_new`) BEFORE
  // atomically placing the file on disk.
  const BoringLibrary* lib = GetBoringLibrary();
  if (!lib || !lib->resources_new || !lib->resources_count ||
      !lib->resources_free) {
    return false;
  }
  if (!offer.min_engine_crate_version.empty()) {
    const char* crate_ver =
        lib->adblock_crate_version ? lib->adblock_crate_version() : nullptr;
    if (!crate_ver ||
        !IsCrateVersionAtLeast(crate_ver, offer.min_engine_crate_version)) {
      return false;
    }
  }
  void* parsed = lib->resources_new(
      reinterpret_cast<const unsigned char*>(body.data()), body.size());
  if (!parsed) {
    return false;
  }
  const size_t resource_count = lib->resources_count(parsed);
  lib->resources_free(parsed);
  if (resource_count == 0) {
    return false;
  }

  const base::FilePath resources_path = GetDownloadedScriptletPath();
  const base::FilePath marker_path = GetScriptletMarkerPath();
  if (!WriteFileAtomically(resources_path, body)) {
    return false;
  }
  const std::string marker_text =
      FormatMarker(/*verified=*/true, offer.version, offer.ubo_tag,
                   offer.ubo_commit, offer.sha256, offer.size, kOutcomeOk);
  if (!WriteFileAtomically(marker_path, marker_text)) {
    return false;
  }
  return true;
}

void ScriptletUpdater::OnResourcesSaved(bool saved) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!saved) {
    FinishWith(kOutcomeContent);
    return;
  }
  saved_ok_ = true;
  NotifyUpdated();
  FinishWith(kOutcomeOk);
}

void ScriptletUpdater::NotifyUpdated() {
  std::vector<base::RepeatingClosure> callbacks;
  {
    base::AutoLock lock(callbacks_lock_);
    callbacks = update_callbacks_;
  }
  for (const base::RepeatingClosure& cb : callbacks) {
    cb.Run();
  }
}

// static
void ScriptletUpdater::RecordOutcome(const Local& local, std::string outcome) {
  const base::FilePath marker_path = GetScriptletMarkerPath();
  if (marker_path.empty()) {
    return;
  }
  const std::string text = FormatMarker(
      local.has_verified_copy, local.downloaded_version, local.downloaded_tag,
      local.downloaded_commit, local.downloaded_sha256, local.downloaded_size,
      outcome);
  WriteFileAtomically(marker_path, text);
}

// static
ScriptletUpdater::Status ScriptletUpdater::ReadStatus() {
  Status status;
  status.shipped_version = GetShippedScriptletVersion();
  status.shipped_tag = GetShippedScriptletTag();
  status.active_version = status.shipped_version;
  status.active_tag = status.shipped_tag;

  const base::FilePath marker_path = GetScriptletMarkerPath();
  const std::string marker = ReadScriptletMarker();
  if (!marker.empty()) {
    status.checked_at = GetWrittenAt(marker_path);
    base::StringToInt(MarkerValue(marker, kMarkerVersionKey),
                      &status.downloaded_version);
    status.downloaded_tag = MarkerValue(marker, "ubo_tag");
    status.downloaded_commit = MarkerValue(marker, "ubo_commit");
    status.outcome = MarkerValue(marker, "outcome");
  }

  if (!GetVerifiedScriptletPath().empty()) {
    status.using_hot_update = true;
    status.active_version = status.downloaded_version;
    if (!status.downloaded_tag.empty()) {
      status.active_tag = status.downloaded_tag;
    }
  }
  return status;
}

void ScriptletUpdater::FinishWith(std::string_view outcome) {
  outcome_ = std::string(outcome);
  Finish();
}

void ScriptletUpdater::Finish() {
  // Record up-to-date (stale) or permanent verification refusal outcomes on
  // disk so we respect the 24-hour cooldown. Do NOT overwrite the marker file
  // on transient offline network errors: updating marker mtime would lock out
  // retries for 24 hours; instead use a short in-memory retry backoff.
  const std::string final_outcome =
      outcome_.empty() ? std::string(kOutcomeNetwork) : outcome_;
  const bool is_transient_network_error = (final_outcome == kOutcomeNetwork);
  if (asked_ && !saved_ok_ && !is_transient_network_error) {
    base::ThreadPool::PostTask(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
        base::BindOnce(&ScriptletUpdater::RecordOutcome, local_,
                       final_outcome));
  }
  if (asked_ && !saved_ok_ && is_transient_network_error) {
    last_disk_check_ = base::TimeTicks::Now() -
                       (kInMemoryRecheckInterval - kNetworkRetryBackoff);
  }
  loader_.reset();
  factory_.reset();
  local_ = Local();
  offer_ = Offer();
  manifest_.clear();
  outcome_.clear();
  asked_ = false;
  saved_ok_ = false;
  running_ = false;
}

}  // namespace boring
