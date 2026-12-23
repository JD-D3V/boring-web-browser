// Copyright 2026 boring. BSD style license.

#include "components/boring/update/browser_updater.h"

#include <windows.h>

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/at_exit.h"
#include "base/base64.h"
#include "base/callback_list.h"
#include "base/command_line.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/logging.h"
#include "base/no_destructor.h"
#include "base/path_service.h"
#include "base/scoped_native_library.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/win/registry.h"
#include "components/boring/core/boring_release.h"
#include "components/boring/update/update_policy.h"
#include "components/version_info/version_info.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_task_traits.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/storage_partition.h"
#include "net/base/load_flags.h"
#include "net/base/url_util.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/referrer_policy.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/mojom/fetch_api.mojom.h"
#include "url/gurl.h"
#include "url/url_constants.h"

namespace boring {

namespace {

// One address that never mentions a version, so a browser several
// releases behind still knows where to look. On our GitHub Pages site,
// published by the release steps beside the download page.
constexpr char kFeedUrl[] =
    "https://jd-d3v.github.io/boring-web-browser/appcast.xml";

// Fallback download page on our GitHub Pages site for portable copies when
// a release page URL cannot be derived from the validated enclosure URL.
constexpr char kFallbackDownloadUrl[] =
    "https://jd-d3v.github.io/boring-web-browser/";

// The EdDSA (Ed25519) public key our installers are signed with, base64,
// as `winsparkle-tool generate-key` prints it.
// The private half never enters the repo; losing it means no installed
// copy can ever be updated again.
//
// The key is checked first, so a build without a valid one makes no
// update request at all.
constexpr char kUpdateKey[] = "eGBavLH6pWpJTkkAfJ2nsRn7J40F85MbPCstiigKcko=";

// For the updater test, which serves a feed from this machine: read the
// feed from here, and trust this key as well. Both honoured only for a
// feed on localhost, so a shortcut with a switch on it cannot point a
// browser at somebody else's installers.
constexpr char kFeedUrlSwitch[] = "boring-update-url";
constexpr char kTestKeySwitch[] = "boring-update-key";
// Turn the updater off for one run, without changing anyone's setting.
constexpr char kDisableSwitch[] = "disable-boring-updates";

constexpr wchar_t kLibraryName[] = L"WinSparkle.dll";

// Where WinSparkle keeps its settings (last check, skipped version, the
// daily check switch), under HKEY_CURRENT_USER.
constexpr char kRegistryPath[] = "Software\\Boring Browser\\Updates";
constexpr wchar_t kRegistryPathW[] = L"Software\\Boring Browser\\Updates";
// WinSparkle's own name for the daily check setting.
constexpr wchar_t kAutomaticValue[] = L"CheckForUpdates";

// Strict 64 KB ceiling for appcast XML pre-flight fetches.
constexpr size_t kMaxAppcastBytes = 64 * 1024;
constexpr size_t kMaxAppcastDeltas = 32;
constexpr base::TimeDelta kPreflightTimeout = base::Seconds(15);

// The part of WinSparkle's API we call, from include/winsparkle.h.
struct Api {
  using VoidFn = void(__cdecl*)();
  using SetStrFn = void(__cdecl*)(const char*);
  using SetKeyFn = int(__cdecl*)(const char*);
  using DetailsFn = void(__cdecl*)(const wchar_t*,
                                   const wchar_t*,
                                   const wchar_t*);
  using SetWStrFn = void(__cdecl*)(const wchar_t*);
  using SetIntFn = void(__cdecl*)(int);
  using GetIntFn = int(__cdecl*)();
  using CanShutdownFn = int(__cdecl*)();
  using SetCanShutdownFn = void(__cdecl*)(CanShutdownFn);
  using SetShutdownFn = void(__cdecl*)(VoidFn);

  VoidFn init = nullptr;
  VoidFn cleanup = nullptr;
  SetStrFn set_appcast_url = nullptr;
  SetKeyFn set_eddsa_public_key = nullptr;
  DetailsFn set_app_details = nullptr;
  SetWStrFn set_app_build_version = nullptr;
  SetStrFn set_registry_path = nullptr;
  SetIntFn set_automatic_check_for_updates = nullptr;
  GetIntFn get_automatic_check_for_updates = nullptr;
  SetCanShutdownFn set_can_shutdown_callback = nullptr;
  SetShutdownFn set_shutdown_request_callback = nullptr;
  VoidFn check_update_with_ui = nullptr;
};

struct Updater {
  BrowserUpdater::State state = BrowserUpdater::State::kStarting;
  bool started = false;
  bool winsparkle_configured = false;
  bool winsparkle_initialized = false;
  bool loader_cleanup_registered = false;
  bool portable_automatic_enabled = true;
  bool preflight_in_flight = false;
  bool preflight_checked = false;
  bool preflight_user_initiated = false;
  bool held_by_policy = false;
  bool has_update = false;
  std::string latest_version;
  std::string portable_release_url;
  update::UpdatePolicyDecision last_decision =
      update::UpdatePolicyDecision::kAllow;
  update::UpdateRecoveryState recovery_state;
  base::ScopedNativeLibrary library;
  Api api;
  base::RepeatingClosure request_exit;
  scoped_refptr<base::SequencedTaskRunner> ui_task_runner;
  scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory;
  std::unique_ptr<network::SimpleURLLoader> preflight_loader;
  base::RepeatingClosureList listeners;
};

Updater& Get() {
  static base::NoDestructor<Updater> updater;
  return *updater;
}

void NotifyListeners() {
  Get().listeners.Notify();
}

int64_t NowUnixSeconds() {
  return (base::Time::Now() - base::Time::UnixEpoch()).InSeconds();
}

template <typename Fn>
bool Bind(base::NativeLibrary lib, const char* name, Fn* out) {
  void* symbol = base::GetFunctionPointerFromNativeLibrary(lib, name);
  if (!symbol) {
    LOG(ERROR) << "boring: WinSparkle is missing " << name;
    return false;
  }
  *out = reinterpret_cast<Fn>(symbol);
  return true;
}

bool IsEd25519Key(const std::string& base64) {
  if (!update::IsValidEd25519PublicKeyBase64(base64)) {
    return false;
  }
  const std::optional<std::vector<uint8_t>> key = base::Base64Decode(base64);
  return key && key->size() == update::kEd25519PublicKeyBytes;
}

GURL FeedUrl() {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (command_line->HasSwitch(kFeedUrlSwitch)) {
    const std::string raw_url =
        command_line->GetSwitchValueASCII(kFeedUrlSwitch);
    GURL url(raw_url);
    if (url.is_valid() && net::IsLocalhost(url) &&
        update::ValidateFeedUrl(raw_url, /*allow_localhost_http=*/true) ==
            update::UpdatePolicyDecision::kAllow &&
        update::ValidateFeedUrl(url.spec(), /*allow_localhost_http=*/true) ==
            update::UpdatePolicyDecision::kAllow) {
      return url;
    }
  }
  return GURL(kFeedUrl);
}

// The key to hand WinSparkle, or empty when there is none worth using.
std::string KeyToTrust(const GURL& feed) {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (net::IsLocalhost(feed) && command_line->HasSwitch(kTestKeySwitch)) {
    const std::string test_key =
        command_line->GetSwitchValueASCII(kTestKeySwitch);
    return IsEd25519Key(test_key) ? test_key : std::string();
  }
  return IsEd25519Key(kUpdateKey) ? std::string(kUpdateKey) : std::string();
}

// Reads WinSparkle's CheckForUpdates registry toggle (defaults to true when
// absent so first-run copies check for security releases).
bool ReadRegistryAutomaticToggle() {
  base::win::RegKey key(HKEY_CURRENT_USER, kRegistryPathW, KEY_QUERY_VALUE);
  if (!key.Valid() || !key.HasValue(kAutomaticValue)) {
    return true;
  }
  DWORD dword_val = 1;
  if (key.ReadValueDW(kAutomaticValue, &dword_val) == ERROR_SUCCESS) {
    return dword_val != 0;
  }
  std::wstring str_val;
  if (key.ReadValue(kAutomaticValue, &str_val) == ERROR_SUCCESS) {
    return str_val != L"0" && !base::EqualsCaseInsensitiveASCII(str_val, L"false");
  }
  return true;
}

// Called by WinSparkle from its own thread, never the UI thread.
int __cdecl CanShutdown() {
  return 1;
}

// Called by WinSparkle from its own thread once the installer is running.
void __cdecl RequestShutdown() {
  Updater& updater = Get();
  if (updater.ui_task_runner && updater.request_exit) {
    updater.ui_task_runner->PostTask(FROM_HERE, updater.request_exit);
  }
}

std::string UnescapeXmlEntities(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (size_t i = 0; i < input.size(); ++i) {
    if (input[i] != '&') {
      out.push_back(input[i]);
      continue;
    }
    const std::string_view tail = input.substr(i);
    if (tail.starts_with("&amp;")) {
      out.push_back('&');
      i += 4;
    } else if (tail.starts_with("&lt;")) {
      out.push_back('<');
      i += 3;
    } else if (tail.starts_with("&gt;")) {
      out.push_back('>');
      i += 3;
    } else if (tail.starts_with("&quot;")) {
      out.push_back('"');
      i += 5;
    } else if (tail.starts_with("&apos;")) {
      out.push_back('\'');
      i += 5;
    } else {
      out.push_back(input[i]);
    }
  }
  return out;
}

// Strips XML comments (<!-- ... -->) and CDATA blocks (<![CDATA[ ... ]]>) so
// untrusted description text cannot spoof <item>, <pubDate>, or <enclosure>.
std::optional<std::string> StripXmlCommentsAndCdata(std::string_view xml) {
  std::string clean;
  clean.reserve(xml.size());
  size_t i = 0;
  while (i < xml.size()) {
    if (xml[i] == '\0') {
      return std::nullopt;
    }
    if (xml.substr(i).starts_with("<!--")) {
      const size_t end = xml.find("-->", i + 4);
      if (end == std::string_view::npos) {
        return std::nullopt;
      }
      i = end + 3;
      continue;
    }
    if (xml.substr(i).starts_with("<![CDATA[")) {
      const size_t end = xml.find("]]>", i + 9);
      if (end == std::string_view::npos) {
        return std::nullopt;
      }
      i = end + 3;
      continue;
    }
    clean.push_back(xml[i]);
    ++i;
  }
  return clean;
}

bool IsXmlTagBoundary(char c) {
  return c == '>' || c == '/' || std::isspace(static_cast<unsigned char>(c));
}

size_t FindOpeningTag(std::string_view xml,
                      std::string_view tag_name,
                      size_t start_pos) {
  const std::string needle = "<" + std::string(tag_name);
  size_t pos = start_pos;
  while (pos < xml.size()) {
    pos = xml.find(needle, pos);
    if (pos == std::string_view::npos) {
      return std::string_view::npos;
    }
    const size_t after = pos + needle.size();
    if (after < xml.size() && IsXmlTagBoundary(xml[after])) {
      return pos;
    }
    pos = after;
  }
  return std::string_view::npos;
}

// Extracts the end index '>' of an XML tag starting at |tag_start|, respecting
// quoted attribute values.
size_t FindTagEnd(std::string_view xml, size_t tag_start) {
  char quote = '\0';
  for (size_t i = tag_start + 1; i < xml.size(); ++i) {
    const char c = xml[i];
    if (quote != '\0') {
      if (c == quote) {
        quote = '\0';
      }
      continue;
    }
    if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == '>') {
      return i;
    }
  }
  return std::string_view::npos;
}

std::optional<std::string> ExtractElementText(std::string_view scope,
                                              std::string_view tag_name) {
  const size_t open = FindOpeningTag(scope, tag_name, 0);
  if (open == std::string_view::npos) {
    return std::nullopt;
  }
  const size_t open_end = FindTagEnd(scope, open);
  if (open_end == std::string_view::npos || open_end <= open) {
    return std::nullopt;
  }
  if (scope[open_end - 1] == '/') {
    return std::string();
  }
  const std::string close_tag = "</" + std::string(tag_name) + ">";
  const size_t close = scope.find(close_tag, open_end + 1);
  if (close == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view raw = scope.substr(open_end + 1, close - open_end - 1);
  return std::string(
      base::TrimWhitespaceASCII(UnescapeXmlEntities(raw), base::TRIM_ALL));
}

bool ParseXmlAttributes(std::string_view tag_body,
                        std::vector<std::pair<std::string, std::string>>* out) {
  size_t i = 0;
  // Skip '<tagname'.
  while (i < tag_body.size() &&
         !std::isspace(static_cast<unsigned char>(tag_body[i])) &&
         tag_body[i] != '/' && tag_body[i] != '>') {
    ++i;
  }
  while (i < tag_body.size()) {
    while (i < tag_body.size() &&
           std::isspace(static_cast<unsigned char>(tag_body[i]))) {
      ++i;
    }
    if (i >= tag_body.size() || tag_body[i] == '/' || tag_body[i] == '>') {
      break;
    }
    const size_t name_start = i;
    while (i < tag_body.size() &&
           !std::isspace(static_cast<unsigned char>(tag_body[i])) &&
           tag_body[i] != '=' && tag_body[i] != '/' && tag_body[i] != '>') {
      ++i;
    }
    const std::string_view name = tag_body.substr(name_start, i - name_start);
    if (name.empty()) {
      return false;
    }
    while (i < tag_body.size() &&
           std::isspace(static_cast<unsigned char>(tag_body[i]))) {
      ++i;
    }
    if (i >= tag_body.size() || tag_body[i] != '=') {
      return false;
    }
    ++i;
    while (i < tag_body.size() &&
           std::isspace(static_cast<unsigned char>(tag_body[i]))) {
      ++i;
    }
    if (i >= tag_body.size() || (tag_body[i] != '"' && tag_body[i] != '\'')) {
      return false;
    }
    const char quote = tag_body[i++];
    const size_t val_start = i;
    while (i < tag_body.size() && tag_body[i] != quote) {
      ++i;
    }
    if (i >= tag_body.size()) {
      return false;
    }
    const std::string_view raw_val = tag_body.substr(val_start, i - val_start);
    ++i;  // Closing quote.
    out->emplace_back(std::string(name), UnescapeXmlEntities(raw_val));
  }
  return true;
}

update::UpdateFailureKind DecisionToFailureKind(
    update::UpdatePolicyDecision decision) {
  switch (decision) {
    case update::UpdatePolicyDecision::kAllow:
      return update::UpdateFailureKind::kNone;
    case update::UpdatePolicyDecision::kRejectDowngrade:
      return update::UpdateFailureKind::kDowngradeBlocked;
    case update::UpdatePolicyDecision::kRejectSameChromiumVersion:
      return update::UpdateFailureKind::kSameChromiumBlocked;
    case update::UpdatePolicyDecision::kRejectMalformedUrl:
    case update::UpdatePolicyDecision::kRejectInsecureScheme:
    case update::UpdatePolicyDecision::kRejectUrlCredentials:
    case update::UpdatePolicyDecision::kRejectUntrustedHost:
    case update::UpdatePolicyDecision::kRejectDisallowedPort:
    case update::UpdatePolicyDecision::kRejectPathTraversal:
      return update::UpdateFailureKind::kInvalidUrl;
    case update::UpdatePolicyDecision::kRejectMissingSignature:
    case update::UpdatePolicyDecision::kRejectMalformedSignature:
      return update::UpdateFailureKind::kSignatureMismatch;
    case update::UpdatePolicyDecision::kRejectMissingSha256:
    case update::UpdatePolicyDecision::kRejectMalformedSha256:
      return update::UpdateFailureKind::kDigestMismatch;
    case update::UpdatePolicyDecision::kRejectStaleFeed:
      return update::UpdateFailureKind::kStaleFeed;
    case update::UpdatePolicyDecision::kRejectInvalidCurrentVersion:
    case update::UpdatePolicyDecision::kRejectInvalidCandidateVersion:
    case update::UpdatePolicyDecision::kRejectInvalidPayloadLength:
    case update::UpdatePolicyDecision::kRejectInvalidDeltaFromVersion:
    case update::UpdatePolicyDecision::kRejectDeltaBaseMismatch:
      return update::UpdateFailureKind::kFeedUnreachable;
    case update::UpdatePolicyDecision::kRejectDeltaNotMonotonic:
      return update::UpdateFailureKind::kDowngradeBlocked;
  }
  return update::UpdateFailureKind::kFeedUnreachable;
}

// Derives a safe HTTPS release page URL from a policy-validated enclosure URL
// (for example mapping /<owner>/<repo>/releases/download/<tag>/<file> to
// /<owner>/<repo>/releases/tag/<tag>). Never hardcodes unallowlisted hosts.
std::string DeriveReleasePageUrl(std::string_view enclosure_url,
                                 bool allow_local_feed) {
  if (update::ValidateEnclosureUrl(enclosure_url, allow_local_feed) !=
      update::UpdatePolicyDecision::kAllow) {
    return kFallbackDownloadUrl;
  }
  const GURL parsed(enclosure_url);
  if (!parsed.is_valid() || !parsed.SchemeIs(url::kHttpsScheme)) {
    return kFallbackDownloadUrl;
  }
  const std::string path(parsed.path());
  constexpr std::string_view kDownloadSegment = "/releases/download/";
  const size_t dl_pos = path.find(kDownloadSegment);
  if (dl_pos != std::string::npos) {
    const size_t tag_start = dl_pos + kDownloadSegment.size();
    const size_t tag_end = path.find('/', tag_start);
    if (tag_end != std::string::npos && tag_end > tag_start) {
      const std::string tag = path.substr(tag_start, tag_end - tag_start);
      if (!tag.empty() && tag != "." && tag != ".." &&
          tag.find('\\') == std::string::npos) {
        const std::string candidate = "https://" + std::string(parsed.host()) +
                                      path.substr(0, dl_pos) +
                                      "/releases/tag/" + tag;
        if (update::ValidateEnclosureUrl(candidate, allow_local_feed) ==
            update::UpdatePolicyDecision::kAllow) {
          return candidate;
        }
      }
    }
  }
  return kFallbackDownloadUrl;
}

void RegisterLoaderCleanupOnce(Updater& updater) {
  if (updater.loader_cleanup_registered) {
    return;
  }
  updater.loader_cleanup_registered = true;
  base::AtExitManager::RegisterTask(base::BindOnce([] {
    Updater& u = Get();
    u.preflight_loader.reset();
    u.url_loader_factory.reset();
    u.preflight_in_flight = false;
  }));
}

void EnsureWinSparkleInitialized(Updater& updater) {
  if (!updater.winsparkle_configured || updater.winsparkle_initialized ||
      updater.state != BrowserUpdater::State::kReady) {
    return;
  }
  updater.api.init();
  updater.winsparkle_initialized = true;
  // WinSparkle checks, downloads and shows its window on threads of its
  // own. Stop them before the process ends, as winsparkle.h asks, rather
  // than have them cut off halfway when it does. This runs on the main
  // thread once the browser has shut down; the library stays loaded.
  base::AtExitManager::RegisterTask(base::BindOnce([] {
    Updater& u = Get();
    if (u.winsparkle_initialized && u.api.cleanup) {
      u.api.cleanup();
      u.winsparkle_initialized = false;
    }
  }));
}

std::unique_ptr<network::SimpleURLLoader> MakePreflightLoader(
    const GURL& feed) {
  const net::NetworkTrafficAnnotationTag annotation =
      net::DefineNetworkTrafficAnnotation("boring_browser_update_preflight", R"(
        semantics {
          sender: "Boring Browser updater"
          description:
            "Reads the signed Boring Browser update appcast XML to enforce "
            "monotonic version, signature, checksum, and freshness policy "
            "before offering or starting an update, and to notify portable "
            "copies of newer security releases."
          trigger:
            "Once per day when automatic browser updates are enabled, or when "
            "the user clicks Check for updates on chrome://boring-protection."
          data:
            "None. No cookies, no account identifier, and no referrer are sent."
          destination: OTHER
          destination_other:
            "The Boring Browser update feed hosted on jd-d3v.github.io."
        }
        policy {
          cookies_allowed: NO
          setting:
            "Controlled by the Browser updates switch on "
            "chrome://boring-protection or --disable-boring-updates."
          policy_exception_justification:
            "Can be disabled per user via the Browser updates switch or on "
            "the command line with --disable-boring-updates."
        })");

  auto request = std::make_unique<network::ResourceRequest>();
  request->url = feed;
  request->method = "GET";
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  request->referrer_policy = net::ReferrerPolicy::NO_REFERRER;
  request->load_flags = net::LOAD_DISABLE_CACHE;
  request->redirect_mode = network::mojom::RedirectMode::kError;
  request->headers.SetHeader("Accept", "application/rss+xml, application/xml");

  auto loader =
      network::SimpleURLLoader::Create(std::move(request), annotation);
  loader->SetTimeoutDuration(kPreflightTimeout);
  return loader;
}

void OnPreflightComplete(GURL feed,
                         bool user_initiated,
                         std::optional<std::string> body) {
  Updater& updater = Get();
  updater.preflight_loader.reset();
  updater.url_loader_factory.reset();
  updater.preflight_in_flight = false;
  updater.preflight_checked = true;
  const bool trigger_ui = user_initiated || updater.preflight_user_initiated;
  updater.preflight_user_initiated = false;

  const int64_t now_secs = NowUnixSeconds();
  const std::string current_version = BrowserUpdater::BuildVersion();
  const bool allow_local_feed = net::IsLocalhost(feed);

  if (!body || body->empty()) {
    updater.held_by_policy = false;
    updater.has_update = false;
    updater.last_decision = update::UpdatePolicyDecision::kRejectMalformedUrl;
    update::RecordUpdateFailure(updater.recovery_state,
                                update::UpdateFailureKind::kFeedUnreachable,
                                now_secs);
    NotifyListeners();
    return;
  }

  const std::optional<BrowserUpdater::ParsedAppcastItem> parsed =
      BrowserUpdater::ParseAppcastXml(*body);
  if (!parsed) {
    updater.held_by_policy = false;
    updater.has_update = false;
    updater.last_decision = update::UpdatePolicyDecision::kRejectMalformedUrl;
    update::RecordUpdateFailure(updater.recovery_state,
                                update::UpdateFailureKind::kFeedUnreachable,
                                now_secs);
    NotifyListeners();
    return;
  }

  update::UpdatePolicyConfig cfg;
  cfg.allow_localhost_http = allow_local_feed;
  cfg.require_sha256 = !parsed->sha256.empty();
  cfg.enforce_feed_freshness = true;

  // Check exact up-to-date match first so an already-current browser is not
  // misclassified as a same-Chromium replay while still verifying feed URL,
  // enclosure URL, Ed25519 signature syntax, optional SHA-256, and freshness.
  const std::optional<update::BoringVersion> current_parsed =
      update::ParseBoringVersion(current_version);
  const std::optional<update::BoringVersion> candidate_parsed =
      update::ParseBoringVersion(parsed->version);
  const bool already_current = current_parsed.has_value() &&
                               candidate_parsed.has_value() &&
                               (*current_parsed == *candidate_parsed);

  if (already_current) {
    update::UpdatePolicyDecision decision =
        update::ValidateFeedUrl(feed.spec(), cfg.allow_localhost_http);
    if (decision == update::UpdatePolicyDecision::kAllow) {
      decision = update::ValidateEnclosureUrl(parsed->enclosure_url,
                                              cfg.allow_localhost_http);
    }
    if (decision == update::UpdatePolicyDecision::kAllow &&
        (parsed->length_bytes == 0 ||
         parsed->length_bytes > cfg.max_installer_bytes)) {
      decision = update::UpdatePolicyDecision::kRejectInvalidPayloadLength;
    }
    if (decision == update::UpdatePolicyDecision::kAllow) {
      if (parsed->ed_signature.empty()) {
        decision = update::UpdatePolicyDecision::kRejectMissingSignature;
      } else if (!update::IsValidEd25519SignatureBase64(parsed->ed_signature)) {
        decision = update::UpdatePolicyDecision::kRejectMalformedSignature;
      }
    }
    if (decision == update::UpdatePolicyDecision::kAllow &&
        !parsed->sha256.empty() && !update::IsValidSha256Hex(parsed->sha256)) {
      decision = update::UpdatePolicyDecision::kRejectMalformedSha256;
    }
    if (decision == update::UpdatePolicyDecision::kAllow) {
      update::UpdateRecoveryPolicy freshness_policy;
      freshness_policy.max_feed_age_seconds = cfg.max_feed_age_seconds;
      freshness_policy.max_future_skew_seconds = cfg.max_future_skew_seconds;
      if (update::IsFeedStale(parsed->published_unix_seconds, now_secs,
                              freshness_policy)) {
        decision = update::UpdatePolicyDecision::kRejectStaleFeed;
      }
    }

    updater.last_decision = decision;
    if (decision != update::UpdatePolicyDecision::kAllow) {
      updater.held_by_policy = true;
      updater.has_update = false;
      updater.latest_version.clear();
      updater.portable_release_url.clear();
      update::RecordUpdateFailure(updater.recovery_state,
                                  DecisionToFailureKind(decision), now_secs,
                                  parsed->version);
      NotifyListeners();
      return;
    }

    updater.held_by_policy = false;
    updater.has_update = false;
    updater.latest_version = parsed->version;
    updater.portable_release_url =
        DeriveReleasePageUrl(parsed->enclosure_url, allow_local_feed);
    update::RecordUpdateSuccess(updater.recovery_state, current_version,
                                parsed->published_unix_seconds, now_secs);
    if (updater.state == BrowserUpdater::State::kReady && trigger_ui) {
      EnsureWinSparkleInitialized(updater);
      if (updater.winsparkle_initialized && updater.api.check_update_with_ui) {
        updater.api.check_update_with_ui();
      }
    }
    NotifyListeners();
    return;
  }

  update::UpdateOffer offer;
  offer.current_version = current_version;
  offer.candidate_version = parsed->version;
  offer.feed_url = feed.spec();
  offer.enclosure_url = parsed->enclosure_url;
  offer.ed25519_signature = parsed->ed_signature;
  offer.expected_sha256 = parsed->sha256;
  offer.expected_length_bytes = parsed->length_bytes;
  offer.feed_published_unix_seconds = parsed->published_unix_seconds;
  offer.now_unix_seconds = now_secs;

  const update::UpdateValidationResult validation =
      update::ValidateUpdateOffer(offer, cfg);
  updater.last_decision = validation.decision;

  if (!validation.allowed()) {
    updater.held_by_policy = true;
    updater.has_update = false;
    updater.latest_version.clear();
    updater.portable_release_url.clear();
    update::RecordUpdateFailure(updater.recovery_state,
                                DecisionToFailureKind(validation.decision),
                                now_secs, parsed->version);
    NotifyListeners();
    return;
  }

  // Validated upgrade offer!
  updater.held_by_policy = false;
  updater.has_update = true;
  updater.latest_version = parsed->version;
  update::RecordUpdateSuccess(updater.recovery_state, current_version,
                              parsed->published_unix_seconds, now_secs);

  if (updater.state == BrowserUpdater::State::kReady) {
    // Installed copy: only initialize/trigger WinSparkle after
    // ValidateUpdateOffer succeeds.
    EnsureWinSparkleInitialized(updater);
    if (trigger_ui && updater.winsparkle_initialized &&
        updater.api.check_update_with_ui) {
      updater.api.check_update_with_ui();
    }
  } else if (updater.state == BrowserUpdater::State::kNotInstalled) {
    // Portable zip copy: read-only notification only, never overwrite files.
    updater.portable_release_url =
        DeriveReleasePageUrl(parsed->enclosure_url, allow_local_feed);
  }

  NotifyListeners();
}

void StartPreflight(bool user_initiated) {
  Updater& updater = Get();
  if (updater.state == BrowserUpdater::State::kStarting) {
    return;
  }
  if (updater.state != BrowserUpdater::State::kReady &&
      updater.state != BrowserUpdater::State::kNotInstalled) {
    if (!updater.preflight_in_flight) {
      updater.url_loader_factory.reset();
    }
    return;
  }
  if (base::CommandLine::ForCurrentProcess()->HasSwitch(kDisableSwitch)) {
    updater.state = BrowserUpdater::State::kDisabled;
    if (!updater.preflight_in_flight) {
      updater.url_loader_factory.reset();
    }
    return;
  }
  const GURL feed = FeedUrl();
  const bool allow_local_feed = net::IsLocalhost(feed);
  if (update::ValidateFeedUrl(feed.spec(), allow_local_feed) !=
          update::UpdatePolicyDecision::kAllow ||
      KeyToTrust(feed).empty()) {
    updater.state = BrowserUpdater::State::kNoKey;
    if (!updater.preflight_in_flight) {
      updater.url_loader_factory.reset();
    }
    return;
  }
  if (!user_initiated) {
    const bool auto_allowed =
        updater.state == BrowserUpdater::State::kReady
            ? (updater.winsparkle_configured &&
               updater.api.get_automatic_check_for_updates() == 1)
            : updater.portable_automatic_enabled;
    if (!auto_allowed) {
      if (!updater.preflight_in_flight) {
        updater.url_loader_factory.reset();
      }
      return;
    }
    if (updater.preflight_checked &&
        !update::CanAutoRetryNow(updater.recovery_state, NowUnixSeconds())) {
      if (!updater.preflight_in_flight) {
        updater.url_loader_factory.reset();
      }
      return;
    }
  }
  if (!updater.url_loader_factory) {
    return;
  }
  if (updater.preflight_in_flight) {
    if (user_initiated) {
      updater.preflight_user_initiated = true;
    }
    return;
  }

  RegisterLoaderCleanupOnce(updater);
  updater.preflight_in_flight = true;
  updater.preflight_user_initiated = user_initiated;
  updater.preflight_loader = MakePreflightLoader(feed);
  updater.preflight_loader->DownloadToString(
      updater.url_loader_factory.get(),
      base::BindOnce(&OnPreflightComplete, feed, user_initiated),
      kMaxAppcastBytes);
  NotifyListeners();
}

struct Loaded {
  BrowserUpdater::State state = BrowserUpdater::State::kNoLibrary;
  base::ScopedNativeLibrary library;
  Api api;
  bool first_run = false;
  bool portable_automatic_enabled = true;
};

// Blocking work, on a pool thread: find out whether this copy can update
// at all, and load the library if it can.
Loaded Load() {
  Loaded loaded;
  base::FilePath dir;
  if (!base::PathService::Get(base::DIR_MODULE, &dir)) {
    return loaded;
  }
  // The installer puts setup.exe in <version>\Installer beside chrome.dll.
  // A copy unpacked from the zip has none, and an installer run from it
  // would install a second browser rather than update this one.
  if (!base::PathExists(
          dir.AppendASCII("Installer").AppendASCII("setup.exe"))) {
    loaded.state = BrowserUpdater::State::kNotInstalled;
    loaded.portable_automatic_enabled = ReadRegistryAutomaticToggle();
    return loaded;
  }

  // An absolute path beside the browser, never a bare name, so the
  // library search order cannot put another WinSparkle.dll first.
  const base::FilePath path = dir.Append(kLibraryName);
  base::NativeLibraryLoadError error;
  base::ScopedNativeLibrary library(base::LoadNativeLibrary(path, &error));
  if (!library.is_valid()) {
    LOG(WARNING) << "boring: could not load WinSparkle: " << error.ToString();
    return loaded;
  }
  Api api;
  base::NativeLibrary lib = library.get();
  const bool bound =
      Bind(lib, "win_sparkle_init", &api.init) &&
      Bind(lib, "win_sparkle_cleanup", &api.cleanup) &&
      Bind(lib, "win_sparkle_set_appcast_url", &api.set_appcast_url) &&
      Bind(lib, "win_sparkle_set_eddsa_public_key",
           &api.set_eddsa_public_key) &&
      Bind(lib, "win_sparkle_set_app_details", &api.set_app_details) &&
      Bind(lib, "win_sparkle_set_app_build_version",
           &api.set_app_build_version) &&
      Bind(lib, "win_sparkle_set_registry_path", &api.set_registry_path) &&
      Bind(lib, "win_sparkle_set_automatic_check_for_updates",
           &api.set_automatic_check_for_updates) &&
      Bind(lib, "win_sparkle_get_automatic_check_for_updates",
           &api.get_automatic_check_for_updates) &&
      Bind(lib, "win_sparkle_set_can_shutdown_callback",
           &api.set_can_shutdown_callback) &&
      Bind(lib, "win_sparkle_set_shutdown_request_callback",
           &api.set_shutdown_request_callback) &&
      Bind(lib, "win_sparkle_check_update_with_ui", &api.check_update_with_ui);
  if (!bound) {
    return loaded;
  }

  // No setting yet means nobody has chosen. The daily check is on by
  // default, because a browser that never hears about a new version
  // keeps every hole fixed since the day it was installed.
  base::win::RegKey key(HKEY_CURRENT_USER, kRegistryPathW, KEY_QUERY_VALUE);
  loaded.first_run = !key.Valid() || !key.HasValue(kAutomaticValue);

  loaded.library = std::move(library);
  loaded.api = api;
  loaded.state = BrowserUpdater::State::kReady;
  return loaded;
}

void Configure(Loaded loaded) {
  Updater& updater = Get();
  updater.state = loaded.state;
  updater.portable_automatic_enabled = loaded.portable_automatic_enabled;
  updater.recovery_state.last_known_good_version =
      BrowserUpdater::BuildVersion();

  if (loaded.state == BrowserUpdater::State::kNotInstalled) {
    // Portable copy: run read-only appcast pre-flight if a non-OTR loader
    // factory is already attached (otherwise AttachBrowserContext triggers it).
    StartPreflight(/*user_initiated=*/false);
    NotifyListeners();
    return;
  }

  if (loaded.state != BrowserUpdater::State::kReady) {
    if (!updater.preflight_in_flight) {
      updater.url_loader_factory.reset();
    }
    NotifyListeners();
    return;
  }

  updater.library = std::move(loaded.library);
  updater.api = loaded.api;
  const Api& api = updater.api;

  const GURL feed = FeedUrl();
  const bool allow_local_feed = net::IsLocalhost(feed);
  if (update::ValidateFeedUrl(feed.spec(), allow_local_feed) !=
      update::UpdatePolicyDecision::kAllow) {
    updater.state = BrowserUpdater::State::kNoKey;
    NotifyListeners();
    return;
  }
  const std::string key = KeyToTrust(feed);
  // Checked again here, not only before loading, because the test key
  // decides it too. A key WinSparkle does not accept means no updates:
  // it would otherwise fall back to looking for one in our resources.
  if (key.empty() || api.set_eddsa_public_key(key.c_str()) != 1) {
    updater.state = BrowserUpdater::State::kNoKey;
    NotifyListeners();
    return;
  }
  api.set_appcast_url(feed.spec().c_str());
  const std::wstring version = base::UTF8ToWide(BrowserUpdater::BuildVersion());
  api.set_app_details(L"Boring Browser", L"Boring Browser", version.c_str());
  api.set_app_build_version(version.c_str());
  api.set_registry_path(kRegistryPath);
  api.set_can_shutdown_callback(&CanShutdown);
  api.set_shutdown_request_callback(&RequestShutdown);
  if (loaded.first_run) {
    api.set_automatic_check_for_updates(1);
  }
  updater.winsparkle_configured = true;

  // Do NOT call api.init() until our update_policy appcast pre-flight
  // validates the feed and offer (blocks downgrades, same-Chromium replays,
  // untrusted hosts, malformed signatures/SHA-256, and stale feeds).
  StartPreflight(/*user_initiated=*/false);
  NotifyListeners();
}

// The part of StartOnce() that waits for the browser to finish starting.
void Start(base::RepeatingClosure request_exit) {
  Updater& updater = Get();
  if (base::CommandLine::ForCurrentProcess()->HasSwitch(kDisableSwitch)) {
    updater.state = BrowserUpdater::State::kDisabled;
    updater.url_loader_factory.reset();
    NotifyListeners();
    return;
  }
  // Nothing to load and nothing to ask while there is no key to check an
  // installer against.
  if (KeyToTrust(FeedUrl()).empty()) {
    updater.state = BrowserUpdater::State::kNoKey;
    updater.url_loader_factory.reset();
    NotifyListeners();
    return;
  }
  updater.request_exit = std::move(request_exit);
  updater.ui_task_runner = base::SequencedTaskRunner::GetCurrentDefault();
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
      base::BindOnce(&Load), base::BindOnce(&Configure));
}

}  // namespace

// static
void BrowserUpdater::StartOnce(base::RepeatingClosure request_exit) {
  Updater& updater = Get();
  if (updater.started) {
    return;
  }
  updater.started = true;
  // Nothing about an update is urgent enough to slow the first window.
  // The UI thread runs BEST_EFFORT tasks only once Chromium counts
  // startup as complete (first page shown, or a timeout), the same
  // point AfterStartupTaskUtils waits for.
  content::GetUIThreadTaskRunner({base::TaskPriority::BEST_EFFORT})
      ->PostTask(FROM_HERE, base::BindOnce(&Start, std::move(request_exit)));
}

// static
void BrowserUpdater::AttachBrowserContext(content::BrowserContext* context) {
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  content::StoragePartition* partition = context->GetDefaultStoragePartition();
  if (!partition) {
    return;
  }
  Updater& updater = Get();
  if (updater.preflight_in_flight) {
    return;
  }
  if (updater.state == State::kStarting) {
    // Cache briefly until Configure() runs StartPreflight() and releases it.
    updater.url_loader_factory =
        partition->GetURLLoaderFactoryForBrowserProcess();
    RegisterLoaderCleanupOnce(updater);
    return;
  }
  if (!updater.preflight_checked &&
      (updater.state == State::kReady ||
       updater.state == State::kNotInstalled)) {
    updater.url_loader_factory =
        partition->GetURLLoaderFactoryForBrowserProcess();
    RegisterLoaderCleanupOnce(updater);
    StartPreflight(/*user_initiated=*/false);
  }
}

// static
BrowserUpdater::State BrowserUpdater::GetState() {
  return Get().state;
}

// static
bool BrowserUpdater::IsAutomatic() {
  Updater& updater = Get();
  return updater.state == State::kReady && updater.winsparkle_configured &&
         updater.api.get_automatic_check_for_updates() == 1;
}

// static
void BrowserUpdater::SetAutomatic(bool automatic) {
  Updater& updater = Get();
  if (updater.state == State::kReady && updater.winsparkle_configured) {
    updater.api.set_automatic_check_for_updates(automatic ? 1 : 0);
    if (automatic && !updater.preflight_checked) {
      StartPreflight(/*user_initiated=*/false);
    }
    NotifyListeners();
  }
}

// static
void BrowserUpdater::CheckNow() {
  Updater& updater = Get();
  if (updater.state == State::kReady || updater.state == State::kNotInstalled) {
    StartPreflight(/*user_initiated=*/true);
  }
}

// static
void BrowserUpdater::CheckNowForContext(content::BrowserContext* context) {
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  content::StoragePartition* partition = context->GetDefaultStoragePartition();
  if (!partition) {
    return;
  }
  Updater& updater = Get();
  if (updater.state != State::kReady && updater.state != State::kNotInstalled) {
    return;
  }
  if (!updater.preflight_in_flight) {
    updater.url_loader_factory =
        partition->GetURLLoaderFactoryForBrowserProcess();
    RegisterLoaderCleanupOnce(updater);
  }
  CheckNow();
}

// static
BrowserUpdater::PortableUpdateStatus BrowserUpdater::GetPortableUpdateStatus() {
  const Updater& updater = Get();
  PortableUpdateStatus status;
  if (updater.state != State::kNotInstalled) {
    return status;
  }
  status.checked = updater.preflight_checked;
  status.checking = updater.preflight_in_flight;
  status.has_update = updater.has_update && !updater.held_by_policy;
  status.latest_version = updater.latest_version;
  status.release_url = updater.portable_release_url.empty()
                           ? std::string(kFallbackDownloadUrl)
                           : updater.portable_release_url;
  status.recovery_phase =
      std::string(update::RecoveryPhaseToString(updater.recovery_state.phase));
  status.recovery_message =
      update::FormatRecoveryStatusMessage(updater.recovery_state);
  status.recovery_guidance =
      update::FormatRecoveryGuidance(updater.recovery_state);
  return status;
}

// static
BrowserUpdater::RecoveryStatus BrowserUpdater::GetRecoveryStatus() {
  const Updater& updater = Get();
  RecoveryStatus status;
  status.checked = updater.preflight_checked;
  status.checking = updater.preflight_in_flight;
  status.held_by_policy = updater.held_by_policy;
  status.has_update = updater.has_update && !updater.held_by_policy;
  status.phase =
      std::string(update::RecoveryPhaseToString(updater.recovery_state.phase));
  status.last_failure = std::string(
      update::FailureKindToString(updater.recovery_state.last_failure));
  status.decision = std::string(update::DecisionToString(updater.last_decision));
  status.latest_version = updater.latest_version;
  status.message = update::FormatRecoveryStatusMessage(updater.recovery_state);
  status.guidance = update::FormatRecoveryGuidance(updater.recovery_state);
  status.consecutive_failures = updater.recovery_state.consecutive_failures;
  return status;
}

// static
base::CallbackListSubscription BrowserUpdater::Subscribe(
    base::RepeatingClosure callback) {
  return Get().listeners.Add(std::move(callback));
}

// static
std::optional<BrowserUpdater::ParsedAppcastItem>
BrowserUpdater::ParseAppcastXml(std::string_view xml_body) {
  if (xml_body.empty() || xml_body.size() > kMaxAppcastBytes) {
    return std::nullopt;
  }
  const std::optional<std::string> clean = StripXmlCommentsAndCdata(xml_body);
  if (!clean) {
    return std::nullopt;
  }
  const std::string_view doc(*clean);

  const size_t item_open = FindOpeningTag(doc, "item", 0);
  if (item_open == std::string_view::npos) {
    return std::nullopt;
  }
  const size_t item_open_end = FindTagEnd(doc, item_open);
  if (item_open_end == std::string_view::npos) {
    return std::nullopt;
  }
  const size_t item_close = doc.find("</item>", item_open_end + 1);
  if (item_close == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view item_scope =
      doc.substr(item_open_end + 1, item_close - item_open_end - 1);

  ParsedAppcastItem result;
  if (const std::optional<std::string> pub_date =
          ExtractElementText(item_scope, "pubDate");
      pub_date && !pub_date->empty()) {
    base::Time parsed_time;
    if (base::Time::FromString(pub_date->c_str(), &parsed_time) &&
        !parsed_time.is_null()) {
      result.published_unix_seconds =
          (parsed_time - base::Time::UnixEpoch()).InSeconds();
    }
  }

  // Optional <sparkle:deltas> block containing per-base <enclosure
  // sparkle:deltaFrom="..."> offers. Excise its span before searching for the
  // primary full-installer <enclosure> so ordering inside <item> cannot spoof
  // or shadow the main enclosure.
  std::string item_without_deltas;
  std::string_view main_enclosure_scope = item_scope;
  const size_t deltas_open = FindOpeningTag(item_scope, "sparkle:deltas", 0);
  if (deltas_open != std::string_view::npos) {
    const size_t deltas_open_end = FindTagEnd(item_scope, deltas_open);
    if (deltas_open_end == std::string_view::npos) {
      return std::nullopt;
    }
    size_t deltas_block_end = deltas_open_end + 1;
    if (item_scope[deltas_open_end - 1] != '/') {
      constexpr std::string_view kDeltasClose = "</sparkle:deltas>";
      const size_t deltas_close =
          item_scope.find(kDeltasClose, deltas_open_end + 1);
      if (deltas_close == std::string_view::npos) {
        return std::nullopt;
      }
      deltas_block_end = deltas_close + kDeltasClose.size();

      const std::string_view deltas_scope = item_scope.substr(
          deltas_open_end + 1, deltas_close - deltas_open_end - 1);
      size_t delta_pos = 0;
      while (delta_pos < deltas_scope.size() &&
             result.deltas.size() < kMaxAppcastDeltas) {
        const size_t d_open =
            FindOpeningTag(deltas_scope, "enclosure", delta_pos);
        if (d_open == std::string_view::npos) {
          break;
        }
        const size_t d_end = FindTagEnd(deltas_scope, d_open);
        if (d_end == std::string_view::npos) {
          return std::nullopt;
        }
        const std::string_view d_tag =
            deltas_scope.substr(d_open, d_end - d_open + 1);
        std::vector<std::pair<std::string, std::string>> d_attrs;
        if (!ParseXmlAttributes(d_tag, &d_attrs)) {
          return std::nullopt;
        }

        update::DeltaOffer delta_offer;
        std::string delta_sparkle_sha256;
        for (const auto& [d_name, d_value] : d_attrs) {
          if (d_name == "sparkle:deltaFrom") {
            delta_offer.delta_from_version = d_value;
          } else if (d_name == "url") {
            delta_offer.url = d_value;
          } else if (d_name == "sparkle:edSignature") {
            delta_offer.ed_signature_b64 = d_value;
          } else if (d_name == "boring:sha256") {
            delta_offer.sha256_hex = d_value;
          } else if (d_name == "sparkle:sha256") {
            delta_sparkle_sha256 = d_value;
          } else if (d_name == "length") {
            uint64_t parsed_delta_len = 0;
            if (base::StringToUint64(d_value, &parsed_delta_len)) {
              delta_offer.length_bytes = parsed_delta_len;
            }
          }
        }
        if (delta_offer.sha256_hex.empty() && !delta_sparkle_sha256.empty()) {
          delta_offer.sha256_hex = std::move(delta_sparkle_sha256);
        }
        if (!delta_offer.delta_from_version.empty() &&
            !delta_offer.url.empty()) {
          result.deltas.push_back(std::move(delta_offer));
        }
        delta_pos = d_end + 1;
      }
    }

    item_without_deltas.reserve(item_scope.size());
    item_without_deltas.append(item_scope.substr(0, deltas_open));
    item_without_deltas.append(item_scope.substr(deltas_block_end));
    main_enclosure_scope = item_without_deltas;
  }

  const size_t enc_open = FindOpeningTag(main_enclosure_scope, "enclosure", 0);
  if (enc_open == std::string_view::npos) {
    return std::nullopt;
  }
  const size_t enc_end = FindTagEnd(main_enclosure_scope, enc_open);
  if (enc_end == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view enc_tag =
      main_enclosure_scope.substr(enc_open, enc_end - enc_open + 1);

  std::vector<std::pair<std::string, std::string>> attrs;
  if (!ParseXmlAttributes(enc_tag, &attrs)) {
    return std::nullopt;
  }

  std::string sparkle_sha256;
  for (const auto& [name, value] : attrs) {
    if (name == "url") {
      result.enclosure_url = value;
    } else if (name == "sparkle:version") {
      result.version = value;
    } else if (name == "sparkle:edSignature") {
      result.ed_signature = value;
    } else if (name == "boring:sha256") {
      result.sha256 = value;
    } else if (name == "sparkle:sha256") {
      sparkle_sha256 = value;
    } else if (name == "length") {
      uint64_t parsed_len = 0;
      if (base::StringToUint64(value, &parsed_len)) {
        result.length_bytes = parsed_len;
      }
    }
  }
  if (result.sha256.empty() && !sparkle_sha256.empty()) {
    result.sha256 = std::move(sparkle_sha256);
  }
  if (result.version.empty() || result.enclosure_url.empty()) {
    return std::nullopt;
  }
  return result;
}

// static
std::optional<update::DeltaOffer> BrowserUpdater::SelectDeltaOfferForVersion(
    const ParsedAppcastItem& item,
    std::string_view current_version,
    bool allow_localhost_http) {
  update::UpdatePolicyConfig cfg;
  cfg.allow_localhost_http = allow_localhost_http;
  for (const update::DeltaOffer& delta : item.deltas) {
    if (update::ValidateDeltaOffer(delta, current_version, item.version, cfg)
            .allowed()) {
      return delta;
    }
  }
  return std::nullopt;
}

// static
std::string BrowserUpdater::BuildVersion() {
  return std::string(version_info::GetVersionNumber()) + "." +
         base::NumberToString(kBoringRelease);
}

}  // namespace boring
