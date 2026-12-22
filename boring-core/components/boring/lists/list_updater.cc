// Copyright 2026 boring. BSD style license.

#include "components/boring/lists/list_updater.h"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/command_line.h"
#include "base/containers/span.h"
#include "base/files/file_enumerator.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/location.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/lists/list_versions.h"
#include "components/prefs/pref_service.h"
#include "crypto/keypair.h"
#include "crypto/sha2.h"
#include "crypto/sign.h"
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

// Where lists come from. One release tag that is replaced every week,
// so this address never has to change.
constexpr char kDefaultFeedUrl[] =
    "https://github.com/JD-D3V/boring-web-browser/releases/download/lists/";

// GitHub answers a release download with a redirect to one of these.
// release-assets is the current host, objects the one it used before.
// Keep in step with components/boring/protection/connections.json.
constexpr std::string_view kReleaseAssetHosts[] = {
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
};

constexpr char kManifestName[] = "lists.json";
constexpr char kManifestSignatureName[] = "lists.json.sig";

// The only signature algorithm we accept. Named in the signature file
// so a future one can be added without a browser mistaking the two.
constexpr char kSignatureAlgorithm[] = "ecdsa-p256-sha256";

// Read lists from somewhere else, which is how the smoke test drives
// this without touching the real host.
constexpr char kFeedUrlSwitch[] = "boring-list-url";
// Trust one more manifest signing key, given as the base64 of its
// SubjectPublicKeyInfo. Honoured only for a feed on this machine, the
// same rule the feed address itself follows, so nothing on the network
// can talk a browser into trusting a key of its choosing.
constexpr char kTestKeySwitch[] = "boring-list-key";
// Turn updates off for one run, without changing anyone's setting.
constexpr char kDisableSwitch[] = "disable-boring-list-updates";
// Look now, whatever the lists say about their own age. Only the
// smoke test uses this; nothing would ever finish testing if it
// had to wait a week for the real schedule to come round.
constexpr char kCheckNowSwitch[] = "boring-check-lists-now";

// Lines of the marker file beside its version, see GetListMarkerPath().
// The rest are one per downloaded list, its name in the manifest and its
// version, which is how GetListPath() tells whether the shipped copy is
// newer.
constexpr std::string_view kMarkerDegradedKey = "degraded";
constexpr std::string_view kMarkerOutcomeKey = "outcome";

// How a check ended. One word each, written to the marker file so the
// browser can say what happened rather than guess from the lists'
// timestamps.
constexpr std::string_view kOutcomeOk = "ok";
constexpr std::string_view kOutcomeNetwork = "network";
constexpr std::string_view kOutcomeSignature = "signature";
constexpr std::string_view kOutcomeManifest = "manifest";
constexpr std::string_view kOutcomeContent = "content";
constexpr std::string_view kOutcomeStale = "stale";

// A key the browser will believe a manifest from, as the base64 of its
// SubjectPublicKeyInfo and the name it goes by. The name is the first
// 16 hex characters of the SHA-256 of that same DER, so a manifest can
// say which key signed it and a browser can say which key it trusted.
//
// There is room for more than one on purpose. A rotation ships as a
// build carrying both the old and the new key; once every published
// bundle is signed by the new one, a later build drops the old. A key
// that has to be revoked is removed the same way.
struct TrustedKey {
  std::string_view id;
  std::string_view spki_base64;
};

// JD's list publishing key, made 2026-09-25 (ECDSA P-256). The private
// half stays with JD and is only ever handed to publish_lists.py by
// path; this is the public half.
constexpr TrustedKey kTrustedKeys[] = {
    {"9ae7a55e96128e93",
     "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExg3NJqnVcqheRyGhePcb7aIv/fX5VnrQ2nF"
     "wcYfBFfFgX0C9u8OcB14zTJfuCfGjVK6aDo7VlKvDB4U8LSunvQ=="},
};

// Delay before the first background list freshness check on startup so
// disk stats, sources.json parsing, and list hashing never contend with
// first window or first page paint. Bypassed by --boring-check-lists-now.
constexpr base::TimeDelta kStartupCheckDelay = base::Seconds(15);

// Minimum interval between in-memory disk checks within one browser session.
// Real updates are at most daily, so avoiding re-statting on every new tab
// keeps tab creation and warm session restore off disk.
constexpr base::TimeDelta kInMemoryRecheckInterval = base::Hours(1);

// The manifest is a few hundred bytes, its signature under two, and
// the lists a few megabytes. These are what we refuse to read, not
// what we expect.
constexpr size_t kMaxManifestBytes = 64 * 1024;
constexpr size_t kMaxSignatureBytes = 8 * 1024;
constexpr size_t kMaxListBytes = 32 * 1024 * 1024;

// Seconds since the Unix epoch, nothing for a null time.
std::optional<int64_t> SecondsOf(base::Time time) {
  if (time.is_null()) {
    return std::nullopt;
  }
  return (time - base::Time::UnixEpoch()).InSeconds();
}

// Today as a list version, see list_versions.h.
int Today() {
  return ListDayNumber(*SecondsOf(base::Time::Now()));
}

std::string HashOfString(std::string_view data) {
  return base::HexEncodeLower(crypto::SHA256HashString(data));
}

// Downloaded regional files live in a folder of their own; the manifest
// names them flat. See GetDownloadTarget().
constexpr base::FilePath::CharType kRegionalDir[] =
    FILE_PATH_LITERAL("regional");
constexpr char kRegionalIndexFile[] = "index.json";
constexpr char kRegionalIndexName[] = "regional-index.json";
constexpr char kRegionalPrefix[] = "regional-";

std::string HashOfFile(const base::FilePath& path) {
  std::string data;
  if (path.empty() ||
      !base::ReadFileToStringWithMaxSize(path, &data, kMaxListBytes)) {
    return std::string();
  }
  return HashOfString(data);
}

// The name a key goes by, so a manifest can say which one signed it.
std::string KeyIdFor(base::span<const uint8_t> spki) {
  return base::HexEncodeLower(crypto::SHA256Hash(spki)).substr(0, 16);
}

// The extra key a test may name on the command line, empty when there
// is none to honour.
std::vector<uint8_t> TestKeyForFeed(const GURL& feed_url) {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (!command_line->HasSwitch(kTestKeySwitch)) {
    return {};
  }
  // Same rule as the feed address: anything but the built in default
  // is honoured only for a server on this machine. Without this, a
  // shortcut with an extra switch on it would be enough to make a
  // browser trust somebody else's lists.
  if (!feed_url.is_valid() || !net::IsLocalhost(feed_url)) {
    return {};
  }
  const std::optional<std::vector<uint8_t>> spki =
      base::Base64Decode(command_line->GetSwitchValueASCII(kTestKeySwitch));
  return spki.value_or(std::vector<uint8_t>());
}

std::vector<uint8_t> TestKey() {
  return TestKeyForFeed(ListUpdater::GetFeedUrl());
}

// The SubjectPublicKeyInfo of the key with this name, empty when we do
// not trust a key by that name.
std::vector<uint8_t> TrustedKeyNamed(std::string_view id,
                                     const GURL& feed_url) {
  for (const TrustedKey& key : kTrustedKeys) {
    if (key.id != id) {
      continue;
    }
    const std::optional<std::vector<uint8_t>> spki =
        base::Base64Decode(key.spki_base64);
    if (spki) {
      return *spki;
    }
  }
  const std::vector<uint8_t> test_key = TestKeyForFeed(feed_url);
  if (!test_key.empty() && KeyIdFor(test_key) == id) {
    return test_key;
  }
  return {};
}

// True when some built-in key passes validation. Cached once since
// kTrustedKeys is compiled in, avoiding Base64 + SHA-256 on every new tab.
bool HasBuiltInKey() {
  static const bool has_key = [] {
    for (const TrustedKey& key : kTrustedKeys) {
      const std::optional<std::vector<uint8_t>> spki =
          base::Base64Decode(key.spki_base64);
      if (spki && !spki->empty() && KeyIdFor(*spki) == key.id) {
        return true;
      }
    }
    return false;
  }();
  return has_key;
}

// True when some manifest could pass the signature check at all. With
// only the placeholder built in, none can, so asking for one is a
// request that is certain to be thrown away.
bool HasUsableKey() {
  return HasBuiltInKey() || !TestKey().empty();
}

// True when this manifest really was written by someone holding a key
// this browser was built to trust.
//
// The manifest's own bytes are what is signed, so they are checked
// before they are parsed. The signature file has to be read first to
// find out which key to look up, but nothing in it is believed: a name
// we do not know, or a signature that does not verify, both end here.
bool ManifestIsSigned(const std::string& manifest,
                      const std::string& signature_file,
                      const GURL& feed_url = ListUpdater::GetFeedUrl()) {
  const std::optional<base::DictValue> parsed =
      base::JSONReader::ReadDict(signature_file, base::JSON_PARSE_RFC);
  if (!parsed) {
    return false;
  }
  const std::string* algorithm = parsed->FindString("alg");
  const std::string* key_id = parsed->FindString("key");
  const std::string* signature_base64 = parsed->FindString("sig");
  if (!algorithm || !key_id || !signature_base64 ||
      *algorithm != kSignatureAlgorithm) {
    return false;
  }

  const std::vector<uint8_t> spki = TrustedKeyNamed(*key_id, feed_url);
  if (spki.empty()) {
    return false;
  }
  const std::optional<std::vector<uint8_t>> signature =
      base::Base64Decode(*signature_base64);
  if (!signature) {
    return false;
  }

  // A key that does not parse, has bytes after it, or is not a P-256 EC
  // key is refused here. crypto::sign::Verify would CHECK on a key of the
  // wrong type rather than return false.
  const std::optional<crypto::keypair::PublicKey> key =
      crypto::keypair::PublicKey::FromSubjectPublicKeyInfo(spki);
  if (!key || !key->IsEcP256()) {
    return false;
  }
  return crypto::sign::Verify(crypto::sign::ECDSA_SHA256, *key,
                              base::as_byte_span(manifest), *signature);
}

std::unique_ptr<network::SimpleURLLoader> MakeLoader(const GURL& url,
                                                     bool no_cache) {
  net::NetworkTrafficAnnotationTag annotation =
      net::DefineNetworkTrafficAnnotation("boring_blocking_lists", R"(
        semantics {
          sender: "boring blocking lists"
          description:
            "Downloads the ad and tracker blocking lists the browser "
            "filters with, so that a browser installed months ago "
            "still recognises what is being served today."
          trigger:
            "Checked at most once a day, and only once the lists "
            "already in use are more than a week old. A list is "
            "downloaded only when its hash shows it changed."
          data:
            "Nothing about the user or the pages they visit. A plain "
            "request for a fixed file, with no cookies and no "
            "identifier of any kind."
          destination: OTHER
          destination_other: "The project's own release host."
        }
        policy {
          cookies_allowed: NO
          setting:
            "On by default. Turned off with Keep blocking lists up to "
            "date, on the Protection page."
          policy_exception_justification: "Not implemented yet."
        })");

  auto request = std::make_unique<network::ResourceRequest>();
  request->url = url;
  request->method = "GET";
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  if (no_cache) {
    // A cached manifest would answer the one question this is asking.
    request->load_flags = net::LOAD_DISABLE_CACHE;
  }
  return network::SimpleURLLoader::Create(std::move(request), annotation);
}

// A download may be sent on to the feed's own host or, over https, to
// GitHub's release download hosts. Nowhere else.
bool IsAllowedRedirect(const GURL& feed, const GURL& to) {
  if (to.scheme() == feed.scheme() && to.host() == feed.host() &&
      to.port() == feed.port()) {
    return true;
  }
  return to.SchemeIs(url::kHttpsScheme) &&
         std::ranges::find(kReleaseAssetHosts, to.host()) !=
             std::end(kReleaseAssetHosts);
}

}  // namespace

// static
ListUpdater* ListUpdater::GetInstance() {
  static base::NoDestructor<ListUpdater> instance;
  return instance.get();
}

ListUpdater::ListUpdater() = default;

ListUpdater::~ListUpdater() = default;

// static
GURL ListUpdater::GetFeedUrl() {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  GURL url(kDefaultFeedUrl);
  if (command_line->HasSwitch(kFeedUrlSwitch)) {
    url = GURL(command_line->GetSwitchValueASCII(kFeedUrlSwitch));
    // Plain http is allowed only for a server on this machine, which is
    // how the smoke test drives it. Anywhere else these files have to
    // arrive over something nobody on the path can rewrite.
    if (!url.is_valid() ||
        (!url.SchemeIs(url::kHttpsScheme) && !net::IsLocalhost(url))) {
      return GURL();
    }
  }
  // The feed names a folder, so make it read like one before anything
  // is resolved against it.
  std::string spec = url.spec();
  if (!spec.empty() && spec.back() != '/') {
    spec.push_back('/');
    url = GURL(spec);
  }
  return url;
}

// static
bool ListUpdater::CanUpdate() {
  return HasUsableKey();
}

// static
bool ListUpdater::IsEnabled(const PrefService* prefs) {
  if (!CanUpdate()) {
    return false;
  }
  if (base::CommandLine::ForCurrentProcess()->HasSwitch(kDisableSwitch)) {
    return false;
  }
  // No prefs means nobody has said otherwise, so the default stands.
  return !prefs || prefs->GetBoolean(prefs::kListUpdates);
}

// static
bool ListUpdater::HasUsableKeyForFeed(const GURL& feed_url) {
  return HasBuiltInKey() || !TestKeyForFeed(feed_url).empty();
}

// static
bool ListUpdater::VerifySignedManifest(const std::string& manifest,
                                       const std::string& signature_file,
                                       const GURL& feed_url) {
  return ManifestIsSigned(manifest, signature_file, feed_url);
}

void ListUpdater::MaybeCheck(
    const PrefService* prefs,
    scoped_refptr<network::SharedURLLoaderFactory> factory) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (running_ || check_scheduled_ || !factory || !IsEnabled(prefs) ||
      !GetFeedUrl().is_valid()) {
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
    startup_deferred_ = true;
    check_scheduled_ = true;
    base::SequencedTaskRunner::GetCurrentDefault()->PostDelayedTask(
        FROM_HERE,
        base::BindOnce(&ListUpdater::StartScheduledCheck,
                       weak_factory_.GetWeakPtr(), std::move(factory)),
        kStartupCheckDelay);
    return;
  }
  StartCheck(std::move(factory));
}

void ListUpdater::StartScheduledCheck(
    scoped_refptr<network::SharedURLLoaderFactory> factory) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  check_scheduled_ = false;
  if (running_ || !factory) {
    return;
  }
  StartCheck(std::move(factory));
}

void ListUpdater::StartCheck(
    scoped_refptr<network::SharedURLLoaderFactory> factory) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  running_ = true;
  asked_ = false;
  all_saved_ = true;
  degraded_ = false;
  outcome_.clear();
  factory_ = std::move(factory);
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
       base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
      base::BindOnce(&ListUpdater::LookAtWhatWeHave),
      base::BindOnce(&ListUpdater::OnLookedAtDisk, weak_factory_.GetWeakPtr()));
}

// static
ListUpdater::Local ListUpdater::LookAtWhatWeHave() {
  Local local;
  if (GetDownloadedListDir().empty()) {
    return local;  // Nowhere to put a list, so nothing worth asking for.
  }

  // While the lists actually in use are still fresh there is nothing to
  // ask about. A missing list has no time at all, which counts as the
  // most urgent case rather than the freshest. Past that, look no more than
  // once a day.
  const base::Time filters_at = GetListFreshAt(ListKind::kFilters);
  const base::Time scam_at =
      kScamBlockingAvailable ? GetListFreshAt(ListKind::kScam) : filters_at;
  if (!base::CommandLine::ForCurrentProcess()->HasSwitch(kCheckNowSwitch) &&
      !IsTimeToCheck(SecondsOf(filters_at), SecondsOf(scam_at),
                     SecondsOf(GetWrittenAt(GetListMarkerPath())),
                     *SecondsOf(base::Time::Now()))) {
    return local;
  }

  local.worth_asking = true;
  local.shipped_version = GetShippedListVersion();
  const std::string marker = ReadListMarker();
  base::StringToInt(MarkerValue(marker, kMarkerVersionKey), &local.version);
  local.degraded = MarkerValue(marker, kMarkerDegradedKey) == "1";
  const auto hold = [&local, &marker](const std::string& name,
                                      const base::FilePath& path) {
    std::string sha256 = HashOfFile(path);
    if (sha256.empty()) {
      return;
    }
    local.held_sha256[name] = std::move(sha256);
    if (const std::optional<int> version =
            DownloadedListVersion(marker, name)) {
      local.held_version[name] = *version;
    }
  };
  for (ListKind kind : kAllListKinds) {
    if (kind == ListKind::kScam && !kScamBlockingAvailable) {
      continue;
    }
    if (kind == ListKind::kResources) {
      // An older browser may have downloaded one. It is never read now
      // (the service reads the shipped copy only), so it goes.
      base::DeleteFile(GetDownloadedListPath(kind));
      continue;
    }
    hold(ListFileName(kind), GetDownloadedListPath(kind));
  }
  // The regional lists and their index, by their names in the manifest.
  const base::FilePath regional = GetDownloadedListDir().Append(kRegionalDir);
  base::FileEnumerator files(regional, /*recursive=*/false,
                             base::FileEnumerator::FILES);
  for (base::FilePath path = files.Next(); !path.empty(); path = files.Next()) {
    const std::string file = path.BaseName().MaybeAsASCII();
    const std::string name = file == kRegionalIndexFile
                                 ? std::string(kRegionalIndexName)
                                 : base::StrCat({kRegionalPrefix, file});
    const std::optional<base::FilePath> target = GetDownloadTarget(name);
    if (!target || target->BaseName() != path.BaseName()) {
      continue;  // Not a file a download would have put here.
    }
    hold(name, path);
  }
  return local;
}

void ListUpdater::OnLookedAtDisk(Local local) {
  last_disk_check_ = base::TimeTicks::Now();
  if (!local.worth_asking) {
    Finish();
    return;
  }
  local_ = std::move(local);
  // Until a manifest says otherwise, the version on record is the one
  // already on disk. Without this, giving up part way through would
  // write down version 0 and let a stale manifest back in next time.
  version_ = local_.version;
  asked_ = true;
  loader_ = MakeLoader(GetFeedUrl().Resolve(kManifestName), /*no_cache=*/true);
  LimitRedirects();
  loader_->DownloadToString(
      factory_.get(),
      base::BindOnce(&ListUpdater::OnManifest, weak_factory_.GetWeakPtr()),
      kMaxManifestBytes);
}

void ListUpdater::OnManifest(std::optional<std::string> body) {
  loader_.reset();
  if (!body) {
    FinishWith(kOutcomeNetwork);
    return;
  }
  // Hold the bytes exactly as served. They are what was signed, and
  // nothing in them is looked at until the signature says who wrote
  // them.
  manifest_ = std::move(*body);
  loader_ = MakeLoader(GetFeedUrl().Resolve(kManifestSignatureName),
                       /*no_cache=*/true);
  LimitRedirects();
  loader_->DownloadToString(factory_.get(),
                            base::BindOnce(&ListUpdater::OnManifestSignature,
                                           weak_factory_.GetWeakPtr()),
                            kMaxSignatureBytes);
}

void ListUpdater::OnManifestSignature(std::optional<std::string> body) {
  loader_.reset();
  // A missing signature and a wrong one are the same answer. Either
  // way this manifest is not one we can say came from us, so nothing
  // changes and the version on disk stays where it is. Treated exactly
  // like a download that did not arrive.
  if (!body || !ManifestIsSigned(manifest_, *body)) {
    FinishWith(kOutcomeSignature);
    return;
  }
  ApplyManifest();
}

void ListUpdater::ApplyManifest() {
  // Strict JSON: this file is one we generate ourselves, so there is no
  // reason to accept comments or trailing commas in it.
  const std::optional<base::DictValue> parsed =
      base::JSONReader::ReadDict(manifest_, base::JSON_PARSE_RFC);
  if (!parsed) {
    FinishWith(kOutcomeManifest);
    return;
  }
  const std::optional<int> version = parsed->FindInt("version");
  const base::ListValue* files = parsed->FindList("files");
  if (!version || !files) {
    FinishWith(kOutcomeManifest);
    return;
  }
  // The publisher only ever counts up, so a manifest older than the one
  // already applied is a stale copy and must not walk us backwards. An equal
  // one is refused too: the version is a day number, so two bundles of one
  // day share it, and whoever hosts the files could swap one for the other.
  if (*version <= local_.version) {
    FinishWith(kOutcomeStale);
    return;
  }
  // Nor is anything taken that is not newer than what shipped with the
  // browser. A fresh install has applied no manifest at all, so without this
  // the first one it saw would replace newer lists with older ones.
  if (*version <= local_.shipped_version) {
    FinishWith(kOutcomeStale);
    return;
  }
  // A number far past today is a mistake, whoever signed it. Taking it would
  // refuse every real one after it, and the lists of the next browser update
  // too.
  const int today = Today();
  if (!IsRealListVersion(*version, today)) {
    FinishWith(kOutcomeManifest);
    return;
  }
  version_ = *version;
  // The publisher says so when it built a bundle without one of its
  // sources. Passed on as it stands, so nothing downstream has to
  // guess whether a thin list is thin on purpose.
  degraded_ = parsed->FindBool("degraded").value_or(false);

  wanted_.clear();
  next_ = 0;
  for (const base::Value& item : *files) {
    const base::DictValue* entry = item.GetIfDict();
    if (!entry) {
      continue;
    }
    const std::string* name = entry->FindString("name");
    const std::string* sha256 = entry->FindString("sha256");
    const std::optional<int> size = entry->FindInt("size");
    if (!name || !sha256 || !size || *size <= 0 ||
        static_cast<size_t>(*size) > kMaxListBytes) {
      continue;
    }
    // Unknown names are lists this version does not know, and a
    // resources file is refused whatever the manifest says: see the
    // class comment.
    std::optional<base::FilePath> target = GetDownloadTarget(*name);
    if (!target) {
      continue;
    }
    if (ListKindFromName(*name) == ListKind::kScam && !kScamBlockingAvailable) {
      // This version ships no scam list and must not start using one
      // an update feed happens to offer.
      continue;
    }
    const auto have = local_.held_sha256.find(*name);
    if (have != local_.held_sha256.end() &&
        base::EqualsCaseInsensitiveASCII(have->second, *sha256)) {
      // Already holding exactly this one, which makes it this version too.
      local_.held_version[*name] = version_;
      continue;
    }
    if (const auto held = local_.held_version.find(*name);
        held != local_.held_version.end() &&
        HoldsNewerCopy(held->second, version_, today)) {
      // An update that was cut off already put a newer one in place.
      continue;
    }
    wanted_.push_back(
        {*name, std::move(*target), base::ToLowerASCII(*sha256), *size});
  }
  FetchNextList();
}

void ListUpdater::FetchNextList() {
  if (next_ >= wanted_.size()) {
    // Everything the manifest offered is either already here or has
    // just been put in place, so this version is the one in use.
    FinishWith(kOutcomeOk);
    return;
  }
  const Wanted& wanted = wanted_[next_];
  // The name passed GetDownloadTarget(), so it is a plain file name.
  loader_ = MakeLoader(GetFeedUrl().Resolve(wanted.name), /*no_cache=*/false);
  LimitRedirects();
  loader_->DownloadToString(factory_.get(),
                            base::BindOnce(&ListUpdater::OnListDownloaded,
                                           weak_factory_.GetWeakPtr()),
                            kMaxListBytes);
}

void ListUpdater::LimitRedirects() {
  loader_->SetOnRedirectCallback(base::BindRepeating(
      [](base::WeakPtr<ListUpdater> self, const GURL& url_before_redirect,
         const net::RedirectInfo& redirect_info,
         const network::mojom::URLResponseHead& response_head,
         std::vector<std::string>* removed_headers) {
        if (!self || IsAllowedRedirect(GetFeedUrl(), redirect_info.new_url)) {
          return;
        }
        // Deleting the loader here is allowed and stops the download.
        self->loader_.reset();
        self->FinishWith(kOutcomeNetwork);
      },
      weak_factory_.GetWeakPtr()));
}

void ListUpdater::OnListDownloaded(std::optional<std::string> body) {
  loader_.reset();
  if (!body) {
    FinishWith(kOutcomeNetwork);
    return;
  }
  const Wanted& wanted = wanted_[next_];
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
      base::BindOnce(&ListUpdater::SaveList, wanted.target, wanted.sha256,
                     wanted.size, std::move(*body)),
      base::BindOnce(&ListUpdater::OnListSaved, weak_factory_.GetWeakPtr()));
}

// static
bool ListUpdater::SaveList(base::FilePath target,
                           std::string sha256,
                           int64_t size,
                           std::string body) {
  // What arrived has to be exactly what the manifest promised. Anything
  // else is thrown away and the list in use is left as it is, because a
  // stale list still blocks and a mangled one blocks nothing.
  if (static_cast<int64_t>(body.size()) != size ||
      HashOfString(body) != sha256) {
    return false;
  }
  const base::FilePath dir = GetDownloadedListDir();
  if (dir.empty()) {
    return false;
  }
  const base::FilePath path = dir.Append(target);
  if (!base::CreateDirectory(path.DirName())) {
    return false;
  }
  const base::FilePath part = path.AddExtensionASCII(".part");
  if (!base::WriteFile(part, body)) {
    // A write that ran out of room leaves part of a file behind, and
    // the next run would write over it anyway, but a stray .part in
    // the folder reads like a half finished update to anyone looking.
    base::DeleteFile(part);
    return false;
  }
  // Into place in one step, so a browser reading the list never finds
  // half a file there.
  if (!base::ReplaceFile(part, path, nullptr)) {
    base::DeleteFile(part);
    return false;
  }
  return true;
}

void ListUpdater::OnListSaved(bool saved) {
  if (!saved) {
    // What arrived was not what the manifest promised, or it could not
    // be put in place. Either way the list in use is left alone.
    FinishWith(kOutcomeContent);
    return;
  }
  local_.held_version[wanted_[next_].name] = version_;
  ++next_;
  FetchNextList();
}

// static
void ListUpdater::RecordCheck(int version,
                              bool degraded,
                              std::string outcome,
                              base::flat_map<std::string, int> held_version) {
  const base::FilePath dir = GetDownloadedListDir();
  if (dir.empty() || !base::CreateDirectory(dir)) {
    return;
  }
  std::string text = base::StrCat(
      {"# The time on this file is when the browser last looked for newer "
       "lists.\n",
       kMarkerVersionKey, "=", base::NumberToString(version), "\n",
       kMarkerDegradedKey, "=", degraded ? "1" : "0", "\n", kMarkerOutcomeKey,
       "=", outcome, "\n"});
  for (const auto& [name, list_version] : held_version) {
    base::StrAppend(&text,
                    {name, "=", base::NumberToString(list_version), "\n"});
  }
  // Into place in one step, like the lists: this file decides which copy of
  // a list is read, and half of it would lose the versions on record.
  const base::FilePath path = GetListMarkerPath();
  const base::FilePath part = path.AddExtensionASCII(".part");
  if (!base::WriteFile(part, text) || !base::ReplaceFile(part, path, nullptr)) {
    base::DeleteFile(part);
    // Written down somehow, or a host that is down is asked on every tab.
    base::WriteFile(path, text);
  }
}

// static
ListUpdater::Status ListUpdater::ReadStatus() {
  Status status;
  const base::FilePath path = GetListMarkerPath();
  if (path.empty()) {
    return status;
  }
  const std::string text = ReadListMarker();
  if (text.empty()) {
    return status;
  }
  status.checked_at = GetWrittenAt(path);
  base::StringToInt(MarkerValue(text, kMarkerVersionKey), &status.version);
  status.degraded = MarkerValue(text, kMarkerDegradedKey) == "1";
  status.outcome = MarkerValue(text, kMarkerOutcomeKey);
  return status;
}

void ListUpdater::FinishWith(std::string_view outcome) {
  // Anything other than a clean finish leaves the version on record at
  // the one still on disk, so a check that stopped part way through is
  // picked up again tomorrow instead of being written down as done.
  if (outcome != kOutcomeOk) {
    all_saved_ = false;
  }
  outcome_ = std::string(outcome);
  Finish();
}

void ListUpdater::Finish() {
  // Write down that a check happened even when it did not work, so a
  // host that is down is asked once a day and not on every new tab. The
  // version recorded is the one actually on disk, so a part finished
  // update is picked up again tomorrow.
  if (asked_) {
    base::ThreadPool::PostTask(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
        base::BindOnce(&ListUpdater::RecordCheck,
                       all_saved_ ? version_ : local_.version,
                       all_saved_ ? degraded_ : local_.degraded,
                       outcome_.empty() ? std::string(kOutcomeOk) : outcome_,
                       std::move(local_.held_version)));
  }
  loader_.reset();
  factory_.reset();
  local_ = Local();
  wanted_.clear();
  manifest_.clear();
  next_ = 0;
  version_ = 0;
  degraded_ = false;
  outcome_.clear();
  asked_ = false;
  running_ = false;
}

}  // namespace boring
