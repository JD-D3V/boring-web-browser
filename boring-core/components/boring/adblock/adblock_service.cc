// Copyright 2026 boring. BSD style license.

#include "components/boring/adblock/adblock_service.h"

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/command_line.h"
#include "base/compiler_specific.h"
#include "base/containers/span.h"
#include "base/files/file.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/files/memory_mapped_file.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/logging.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/ref_counted.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/string_view_util.h"
#include "base/supports_user_data.h"
#include "base/task/thread_pool.h"
#include "base/threading/platform_thread.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/adblock/adblock_ffi.h"
#include "components/boring/adblock/custom_rules.h"
#include "components/boring/adblock/startup_cache.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/lists/list_paths.h"
#include "components/boring/lists/scriptlet_updater.h"
#include "components/prefs/pref_change_registrar.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "crypto/sha2.h"
#include "url/gurl.h"

namespace boring {

namespace {

constexpr char kDisableSwitch[] = "disable-boring-adblock";

// How often the files are looked at again. Long enough to cost nothing
// per request, short enough that refreshed lists are picked up without
// restarting the browser.
constexpr base::TimeDelta kCheckInterval = base::Minutes(30);

const char kProfileListsKey[] = "boring_adblock_profile_lists";

// The Aggressive blocking level, prefs::kBoringBlockingLevel.
constexpr int kAggressiveLevel = 1;

// Engine cache. Format v2 writes a fast stat fingerprint on line 1 (checked
// without reading or hashing the raw list files) and the full content SHA-256
// header on line 2 (checked as a fallback when file timestamps or paths shift).
constexpr base::FilePath::CharType kEngineCacheDir[] =
    FILE_PATH_LITERAL("engine-cache");
// The main engine serializes to about 8.5 MB. This is what we refuse
// to read, not what we expect.
constexpr size_t kMaxEngineCacheBytes = 256 * 1024 * 1024;
// Test only: append "<cache name> cache" or "<cache name> text" to this
// file for every engine built from lists, so the smoke test can see
// which way it went.
constexpr char kCacheReportSwitch[] = "boring-adblock-cache-report";

// Keeps one ProfileLists per profile. On regular (non-OTR) profiles, binds a
// PrefChangeRegistrar to the 5 adblock prefs so hot-path calls from
// CreateURLLoaderThrottles perform zero pref reads, zero vector allocations,
// and zero mutex locks when prefs have not changed. Never binds
// PrefChangeRegistrar to OTR BrowserContexts whose PrefService tears down
// before ~SupportsUserData().
struct ProfileListsHolder : public base::SupportsUserData::Data {
  explicit ProfileListsHolder(bool is_off_the_record)
      : lists(base::MakeRefCounted<ProfileLists>(is_off_the_record)) {}
  ~ProfileListsHolder() override { pref_registrar.Reset(); }

  void MarkDirty() { prefs_dirty = true; }

  scoped_refptr<ProfileLists> lists;
  PrefChangeRegistrar pref_registrar;
  bool observing_prefs = false;
  bool initialized = false;
  bool prefs_dirty = true;
  bool has_custom_rules = false;
  bool has_user_lists = false;
  base::TimeTicks last_user_list_check;
  EnabledLists ui_snapshot;
};

constexpr base::TimeDelta kUserListCheckInterval = base::Minutes(1);

constexpr const char* kWatchedAdblockPrefs[] = {
    prefs::kBoringBlockCookieBanners,
    prefs::kBoringRegionalLists,
    prefs::kBoringBlockingLevel,
    prefs::kBoringUserLists,
    prefs::kBoringCustomRules,
};

ProfileListsHolder* RefreshProfileListsHolder(
    content::BrowserContext* context) {
  const bool is_otr = context->IsOffTheRecord();
  auto* holder =
      static_cast<ProfileListsHolder*>(context->GetUserData(kProfileListsKey));
  if (!holder) {
    auto owned = std::make_unique<ProfileListsHolder>(is_otr);
    holder = owned.get();
    context->SetUserData(kProfileListsKey, std::move(owned));
  }

  PrefService* prefs = user_prefs::UserPrefs::IsInitialized(context)
                           ? user_prefs::UserPrefs::Get(context)
                           : nullptr;

  if (!is_otr && !holder->observing_prefs && prefs) {
    holder->pref_registrar.Init(prefs);
    auto on_change = base::BindRepeating(&ProfileListsHolder::MarkDirty,
                                         base::Unretained(holder));
    for (const char* pref_name : kWatchedAdblockPrefs) {
      if (prefs->FindPreference(pref_name)) {
        holder->pref_registrar.Add(pref_name, on_change);
      }
    }
    holder->observing_prefs = true;
    holder->prefs_dirty = true;
  }

  // Fast path for regular (non-OTR) profiles when no watched pref has changed
  // and no external user-list files require periodic re-checking.
  if (!is_otr && holder->initialized && !holder->prefs_dirty) {
    if (!holder->has_user_lists) {
      return holder;
    }
    const base::TimeTicks now = base::TimeTicks::Now();
    if (!holder->last_user_list_check.is_null() &&
        (now - holder->last_user_list_check) < kUserListCheckInterval) {
      return holder;
    }
  }

  EnabledLists lists;
  lists.is_off_the_record = is_otr;
  if (prefs) {
    lists.cookie_notices = prefs->GetBoolean(prefs::kBoringBlockCookieBanners);
    const base::ListValue& regional_pref =
        prefs->GetList(prefs::kBoringRegionalLists);
    if (!regional_pref.empty()) {
      lists.regional.reserve(regional_pref.size());
      for (const base::Value& id : regional_pref) {
        if (id.is_string()) {
          lists.regional.push_back(id.GetString());
        }
      }
    }
    lists.aggressive =
        prefs->GetInteger(prefs::kBoringBlockingLevel) == kAggressiveLevel;
  }

  AdblockService* service = AdblockService::GetInstance();
  const bool lists_changed =
      !holder->initialized ||
      lists.cookie_notices != holder->ui_snapshot.cookie_notices ||
      lists.aggressive != holder->ui_snapshot.aggressive ||
      lists.is_off_the_record != holder->ui_snapshot.is_off_the_record ||
      lists.regional != holder->ui_snapshot.regional;
  if (lists_changed) {
    holder->initialized = true;
    holder->ui_snapshot = lists;
    service->WantLists(lists);
    holder->lists->Set(std::move(lists));
  }

  if (prefs) {
    const bool has_user_lists = !prefs->GetList(prefs::kBoringUserLists).empty();
    holder->has_user_lists = has_user_lists;
    if (has_user_lists) {
      holder->last_user_list_check = base::TimeTicks::Now();
      if (!is_otr) {
        MaybeRefreshUserLists(context);
      }
    }
    const std::string& custom = prefs->GetString(prefs::kBoringCustomRules);
    UserListFiles user;
    if (has_user_lists) {
      user = GetUserListFiles(prefs, context->GetPath());
    }
    const std::string key =
        user.key.empty() ? custom
                         : base::StrCat({custom, "\n!user-lists\n", user.key});
    holder->has_custom_rules = !key.empty();
    if (holder->lists->NoteCustomRules(key)) {
      service->BuildCustomRules(holder->lists, key, custom,
                                std::move(user.paths));
    }
  } else {
    holder->has_user_lists = false;
    holder->has_custom_rules = false;
  }

  if (!is_otr && holder->observing_prefs) {
    holder->prefs_dirty = false;
  }
  return holder;
}

// A regional list id becomes part of a file name, and it comes from a
// pref, so only plain ids are accepted.
bool IsPlainId(const std::string& id) {
  if (id.empty() || id.size() > 64) {
    return false;
  }
  return std::ranges::all_of(id, [](char c) {
    return base::IsAsciiLower(c) || base::IsAsciiDigit(c) || c == '-' ||
           c == '_';
  });
}

int64_t WrittenAtUs(const base::FilePath& path) {
  base::File::Info info;
  if (path.empty() || !base::GetFileInfo(path, &info)) {
    return 0;
  }
  return info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
}

// Owns a string the engine returned.
struct EngineString {
  explicit EngineString(char* s) : value(s) {}
  ~EngineString() {
    if (value) {
      GetBoringLibrary()->adblock_string_free(value);
    }
  }
  EngineString(const EngineString&) = delete;
  EngineString& operator=(const EngineString&) = delete;

  char* value;
};

// Owns a packed byte buffer returned by the engine (freed via
// adblock_bytes_free).
struct EngineBytes {
  EngineBytes(unsigned char* b, size_t l) : bytes(b), len(l) {}
  ~EngineBytes() {
    if (bytes) {
      GetBoringLibrary()->adblock_bytes_free(bytes, len);
    }
  }
  EngineBytes(const EngineBytes&) = delete;
  EngineBytes& operator=(const EngineBytes&) = delete;

  unsigned char* bytes;
  size_t len;
};

// Where the cache for one engine is kept: beside the downloaded lists,
// so it is per machine like they are, and a test's --boring-list-dir
// keeps its cache apart too.
base::FilePath EngineCachePath(std::string_view cache_name) {
  const base::FilePath dir = GetDownloadedListDir();
  if (dir.empty()) {
    return base::FilePath();
  }
  return dir.Append(kEngineCacheDir)
      .AppendASCII(base::StrCat({cache_name, ".dat"}));
}

std::string EngineStatHeader(const std::vector<ListStatInput>& entries) {
  const std::string descriptor = BuildEngineStatDescriptor(
      kEngineCacheFormatVersion, GetBoringLibrary()->adblock_crate_version(),
      entries);
  return FormatEngineCacheLine(
      kEngineCacheStatMagic,
      base::HexEncodeLower(crypto::SHA256HashString(descriptor)));
}

std::string EngineContentHeader(const std::vector<std::string>& texts,
                                const std::vector<bool>& trusted) {
  std::vector<ListContentInput> entries;
  entries.reserve(texts.size());
  for (size_t i = 0; i < texts.size(); ++i) {
    entries.push_back(
        {base::HexEncodeLower(crypto::SHA256HashString(texts[i])), trusted[i]});
  }
  const std::string descriptor = BuildEngineContentDescriptor(
      kEngineCacheFormatVersion, GetBoringLibrary()->adblock_crate_version(),
      entries);
  return FormatEngineCacheLine(
      kEngineCacheContentMagic,
      base::HexEncodeLower(crypto::SHA256HashString(descriptor)));
}

// Writes `engine` to the cache at `path` with the two-line v2 header.
// Streams directly to a temp file without an extra ~8.5 MB heap copy.
// A failure only costs the next start some time, so it is not reported.
void SaveCachedEngine(const base::FilePath& path,
                      const std::string& stat_header,
                      const std::string& content_header,
                      void* engine) {
  const BoringLibrary* lib = GetBoringLibrary();
  if (path.empty() || !base::CreateDirectory(path.DirName())) {
    return;
  }
  size_t len = 0;
  unsigned char* bytes = lib->adblock_serialize(engine, &len);
  if (!bytes) {
    return;
  }
  // Into place in one step, so a browser starting meanwhile never reads
  // half a file.
  const base::FilePath part = path.AddExtensionASCII(".part");
  bool wrote = false;
  {
    base::File file(part,
                    base::File::FLAG_CREATE_ALWAYS | base::File::FLAG_WRITE);
    if (file.IsValid()) {
      // SAFETY: `bytes` points to `len` readable bytes returned by
      // adblock_serialize until adblock_bytes_free is called below.
      const base::span<const uint8_t> payload =
          UNSAFE_BUFFERS(base::span<const uint8_t>(bytes, len));
      wrote = file.WriteAtCurrentPosAndCheck(base::as_byte_span(stat_header)) &&
              file.WriteAtCurrentPosAndCheck(
                  base::as_byte_span(content_header)) &&
              file.WriteAtCurrentPosAndCheck(payload);
    }
  }
  lib->adblock_bytes_free(bytes, len);
  if (!wrote || !base::ReplaceFile(part, path, nullptr)) {
    base::DeleteFile(part);
  }
}

void ReportCacheUse(std::string_view cache_name, bool from_cache) {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (!command_line->HasSwitch(kCacheReportSwitch)) {
    return;
  }
  const base::FilePath report_path =
      command_line->GetSwitchValuePath(kCacheReportSwitch);
  // base::AppendToFile opens with OPEN_EXISTING on Windows, so it silently
  // does nothing if the file is missing (a test deleted it, or nothing has
  // written to this path yet). Create it first so the switch always works.
  if (!base::PathExists(report_path)) {
    base::WriteFile(report_path, "");
  }
  base::AppendToFile(
      report_path,
      base::StrCat({cache_name, from_cache ? " cache\n" : " text\n"}));
}

void AppendStrings(const base::DictValue& dict,
                   std::string_view key,
                   std::set<std::string>* out) {
  const base::ListValue* list = dict.FindList(key);
  if (!list) {
    return;
  }
  for (const base::Value& item : *list) {
    if (const std::string* s = item.GetIfString()) {
      out->insert(*s);
    }
  }
}

void MoveStrings(base::DictValue& dict,
                 std::string_view key,
                 std::vector<std::string>* out) {
  base::ListValue* list = dict.FindList(key);
  if (!list) {
    return;
  }
  out->reserve(list->size());
  for (base::Value& item : *list) {
    if (item.is_string()) {
      out->push_back(std::move(item.GetString()));
    }
  }
}

std::vector<const char*> CStrings(const std::vector<std::string>& strings) {
  std::vector<const char*> out;
  out.reserve(strings.size());
  for (const std::string& s : strings) {
    out.push_back(s.c_str());
  }
  return out;
}

}  // namespace

AdblockEngine::AdblockEngine(void* handle) : handle_(handle) {}

AdblockEngine::~AdblockEngine() {
  if (!handle_) {
    return;
  }
  if (const BoringLibrary* lib = GetBoringLibrary()) {
    lib->adblock_free(handle_);
  }
}

EnabledLists::EnabledLists() = default;
EnabledLists::EnabledLists(const EnabledLists&) = default;
EnabledLists& EnabledLists::operator=(const EnabledLists&) = default;
EnabledLists::~EnabledLists() = default;

// static
scoped_refptr<ProfileLists> ProfileLists::ForContext(
    content::BrowserContext* context) {
  return RefreshProfileListsHolder(context)->lists;
}

// static
EnabledLists ProfileLists::GetSnapshotForContext(
    content::BrowserContext* context) {
  if (!context) {
    return EnabledLists();
  }
  ProfileListsHolder* holder = RefreshProfileListsHolder(context);
  if (!holder->has_custom_rules) {
    return holder->ui_snapshot;
  }
  return holder->lists->Get();
}

ProfileLists::ProfileLists(bool is_off_the_record)
    : is_off_the_record_(is_off_the_record) {
  lists_.is_off_the_record = is_off_the_record_;
}
ProfileLists::~ProfileLists() = default;

EnabledLists ProfileLists::Get() const {
  base::AutoLock lock(lock_);
  EnabledLists lists = lists_;
  lists.is_off_the_record = is_off_the_record_;
  lists.custom = custom_;
  return lists;
}

void ProfileLists::Set(EnabledLists lists) {
  base::AutoLock lock(lock_);
  lists.is_off_the_record = is_off_the_record_;
  lists_ = std::move(lists);
}

bool ProfileLists::NoteCustomRules(const std::string& text) {
  base::AutoLock lock(lock_);
  if (!custom_noted_ && text.empty()) {
    // Default empty rules on startup need no background build task.
    custom_noted_ = true;
    custom_text_.clear();
    return false;
  }
  if (custom_noted_ && text == custom_text_) {
    return false;
  }
  custom_noted_ = true;
  custom_text_ = text;
  return true;
}

void ProfileLists::SetCustomEngine(const std::string& text,
                                   scoped_refptr<AdblockEngine> engine) {
  base::AutoLock lock(lock_);
  // Built from rules that have changed since: a newer build is coming.
  if (text != custom_text_) {
    return;
  }
  custom_ = std::move(engine);
}

AdblockService::Decision::Decision() = default;
AdblockService::Decision::Decision(const Decision&) = default;
AdblockService::Decision& AdblockService::Decision::operator=(const Decision&) =
    default;
AdblockService::Decision::~Decision() = default;

// static
AdblockService* AdblockService::GetInstance() {
  static base::NoDestructor<AdblockService> instance;
  return instance.get();
}

AdblockService::AdblockService()
    : load_runner_(base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE})) {
  // Hot-swap scriptlets across all active engines immediately whenever
  // ScriptletUpdater installs a verified signed bundle.
  ScriptletUpdater::GetInstance()->AddUpdateCallback(base::BindRepeating(
      &AdblockService::ReloadResources, base::Unretained(this)));
}

AdblockService::~AdblockService() = default;

void AdblockService::ReloadResources() {
  load_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&AdblockService::ReloadResourcesOnBackgroundThread,
                     base::Unretained(this)));
}

void AdblockService::ReloadResourcesOnBackgroundThread() {
  resources_mtime_us_ = 0;
  resources_path_.clear();
  LoadResources();
}

// static
bool AdblockService::IsDisabled() {
  return base::CommandLine::ForCurrentProcess()->HasSwitch(kDisableSwitch);
}

void AdblockService::PostLoad() {
  if (!load_coalescer_.RequestLoad()) {
    return;
  }
  load_runner_->PostTask(FROM_HERE,
                         base::BindOnce(&AdblockService::LoadOnBackgroundThread,
                                        base::Unretained(this)));
}

void AdblockService::EnsureLoading() {
  const int64_t now_us =
      base::Time::Now().ToDeltaSinceWindowsEpoch().InMicroseconds();

  if (!load_started_.exchange(true)) {
    last_checked_us_.store(now_us, std::memory_order_relaxed);
    PostLoad();
    return;
  }

  // Already loaded once. Look for newer lists now and then, rate
  // limited so this never touches the disk on a per request path.
  int64_t last = last_checked_us_.load(std::memory_order_relaxed);
  if (now_us - last < kCheckInterval.InMicroseconds()) {
    return;
  }
  if (!last_checked_us_.compare_exchange_strong(last, now_us,
                                                std::memory_order_relaxed)) {
    return;  // Another thread is already doing the check.
  }
  PostLoad();
}

void AdblockService::LoadOnBackgroundThread() {
  // Clear queued bit before inspecting wanted-list state so any concurrent
  // WantLists() call after this point schedules a follow-up pass.
  load_coalescer_.BeginRun();

  if (!GetBoringLibrary()) {
    LOG(ERROR) << "boring adblock: the engine did not load, ad and tracker "
                  "blocking is OFF";
    base::AutoLock lock(lock_);
    status_.store(Status::kFailed, std::memory_order_release);
    status_message_ = "the engine did not load";
    return;
  }

  // Resources first, so engines built below get the current ones.
  LoadResources();
  LoadMain();

  bool cookies_wanted;
  bool aggressive_wanted;
  std::set<std::string> regional_wanted;
  {
    base::AutoLock lock(lock_);
    cookies_wanted = cookies_wanted_;
    aggressive_wanted = aggressive_wanted_;
    regional_wanted = regional_wanted_;
  }
  if (cookies_wanted) {
    LoadCookies();
  }
  for (const std::string& id : regional_wanted) {
    LoadRegional(id);
  }
  if (aggressive_wanted) {
    LoadAggressive();
  }
}

void AdblockService::LoadResources() {
  const BoringLibrary* lib = GetBoringLibrary();
  if (!lib) {
    return;
  }

  // Prefer a verified ECDSA-signed hot-update scriptlet bundle when present
  // and newer than shipped; fall back unconditionally to the shipped copy if
  // missing, older, hash-mismatched, or unparseable.
  const base::FilePath verified_path = GetVerifiedScriptletPath();
  const base::FilePath shipped_path = GetShippedListPath(ListKind::kResources);

  auto try_parse_file = [lib](const base::FilePath& candidate) -> void* {
    if (candidate.empty()) {
      return nullptr;
    }
    void* parsed = nullptr;
    base::MemoryMappedFile mapped;
    if (mapped.Initialize(candidate) && mapped.IsValid() &&
        !mapped.bytes().empty()) {
      parsed =
          lib->resources_new(mapped.bytes().data(), mapped.bytes().size());
    } else {
      std::string json;
      if (base::ReadFileToString(candidate, &json) && !json.empty()) {
        parsed = lib->resources_new(
            reinterpret_cast<const unsigned char*>(json.data()), json.size());
      }
    }
    if (parsed && lib->resources_count(parsed) == 0) {
      lib->resources_free(parsed);
      return nullptr;
    }
    return parsed;
  };

  const base::FilePath target_path =
      !verified_path.empty() ? verified_path : shipped_path;
  const int64_t target_mtime_us = WrittenAtUs(target_path);
  if (target_mtime_us == 0) {
    if (!verified_path.empty() && !shipped_path.empty()) {
      // Verified copy disappeared between check and stat; fall back to shipped.
      const int64_t shipped_mtime_us = WrittenAtUs(shipped_path);
      if (shipped_mtime_us == 0 ||
          (shipped_path == resources_path_ &&
           shipped_mtime_us == resources_mtime_us_)) {
        return;
      }
    } else {
      return;
    }
  } else if (target_path == resources_path_ &&
             target_mtime_us == resources_mtime_us_) {
    return;  // Nothing has changed since we read it.
  }

  base::FilePath loaded_path = target_path;
  int64_t loaded_mtime_us = target_mtime_us;
  void* parsed = try_parse_file(target_path);
  if (!parsed && !verified_path.empty() && !shipped_path.empty() &&
      verified_path != shipped_path) {
    LOG(WARNING) << "boring adblock: verified scriptlet bundle "
                 << verified_path
                 << " could not be parsed, falling back to shipped copy";
    const int64_t shipped_mtime_us = WrittenAtUs(shipped_path);
    if (shipped_path == resources_path_ &&
        shipped_mtime_us == resources_mtime_us_) {
      return;
    }
    loaded_path = shipped_path;
    loaded_mtime_us = shipped_mtime_us;
    parsed = try_parse_file(shipped_path);
  }

  // Remember it even when it turns out broken, so a bad file is not
  // parsed again on every refresh.
  resources_path_ = loaded_path;
  resources_mtime_us_ = loaded_mtime_us;

  if (!parsed) {
    // Blocking does not need them. Keep whatever was loaded before.
    LOG(WARNING) << "boring adblock: " << loaded_path << " could not be read, "
                 << "scriptlets and $redirect stay as they were";
    return;
  }
  VLOG(1) << "boring adblock: " << lib->resources_count(parsed)
          << " scriptlets and stubs from " << loaded_path;

  if (resources_) {
    lib->resources_free(resources_);
  }
  resources_ = parsed;

  // Engines already in use take the new ones too. Safe while they are
  // checking requests; the library locks each engine for the swap.
  std::vector<scoped_refptr<AdblockEngine>> engines;
  {
    base::AutoLock lock(lock_);
    if (main_) {
      engines.push_back(main_);
    }
    if (cookies_) {
      engines.push_back(cookies_);
    }
    for (const auto& [id, engine] : regional_) {
      engines.push_back(engine);
    }
    if (aggressive_) {
      engines.push_back(aggressive_);
    }
  }
  for (const auto& engine : engines) {
    lib->adblock_use_resources(engine->handle(), resources_);
  }
}

scoped_refptr<AdblockEngine> AdblockService::Build(
    const std::vector<ListSpec>& specs,
    Sources* sources,
    std::string_view cache_name) {
  const BoringLibrary* lib = GetBoringLibrary();
  sources->clear();
  if (specs.empty()) {
    return nullptr;
  }

  std::vector<ListStatInput> stat_entries;
  stat_entries.reserve(specs.size());
  for (const ListSpec& spec : specs) {
    (*sources)[spec.path] = spec.mtime_us;
    stat_entries.push_back(
        {spec.path.AsUTF8Unsafe(), spec.size, spec.mtime_us, spec.trusted});
  }

  const base::FilePath cache_path = EngineCachePath(cache_name);
  const std::string stat_header = EngineStatHeader(stat_entries);

  void* handle = nullptr;
  bool from_cache = false;
  std::vector<std::string> texts;
  std::vector<bool> trusted;
  std::string content_header;

  // Scope the memory mapping so the file handle is always closed before
  // SaveCachedEngine replaces cache_path on Windows.
  {
    base::MemoryMappedFile mapped;
    ParsedEngineCache parsed;
    if (!cache_path.empty() && mapped.Initialize(cache_path) &&
        mapped.IsValid() && mapped.length() <= kMaxEngineCacheBytes) {
      parsed = ParseEngineCacheHeaders(base::as_string_view(mapped.bytes()));
    }

    bool tried_deserialize = false;
    // Fast path: stat metadata matches exactly, so deserialize straight from
    // the memory-mapped cache without reading or hashing the raw list files.
    if (parsed.valid && parsed.stat_line == stat_header) {
      tried_deserialize = true;
      const base::span<const uint8_t> payload =
          mapped.bytes().subspan(parsed.payload_offset, parsed.payload_size);
      handle = lib->adblock_deserialize(payload.data(), payload.size());
      from_cache = handle != nullptr;
    }

    if (!handle) {
      // Stat miss or corrupt cache: read the list texts to compute the
      // content hash and either reuse the cache (when only timestamps/paths
      // shifted) or rebuild from text.
      sources->clear();
      stat_entries.clear();
      texts.reserve(specs.size());
      trusted.reserve(specs.size());
      for (const ListSpec& spec : specs) {
        std::string text;
        if (!base::ReadFileToString(spec.path, &text) || text.empty()) {
          continue;
        }
        (*sources)[spec.path] = spec.mtime_us;
        stat_entries.push_back(
            {spec.path.AsUTF8Unsafe(), static_cast<int64_t>(text.size()),
             spec.mtime_us, spec.trusted});
        texts.push_back(std::move(text));
        trusted.push_back(spec.trusted);
      }
      if (texts.empty()) {
        return nullptr;
      }
      content_header = EngineContentHeader(texts, trusted);
      if (parsed.valid && !tried_deserialize &&
          parsed.content_line == content_header) {
        const base::span<const uint8_t> payload =
            mapped.bytes().subspan(parsed.payload_offset, parsed.payload_size);
        handle = lib->adblock_deserialize(payload.data(), payload.size());
        from_cache = handle != nullptr;
      }
    }
  }

  if (!handle) {
    std::vector<BoringAdblockList> entries(texts.size());
    for (size_t i = 0; i < texts.size(); ++i) {
      entries[i].text = reinterpret_cast<const unsigned char*>(texts[i].data());
      entries[i].len = texts[i].size();
      entries[i].trusted = trusted[i] ? 1 : 0;
    }
    handle = lib->adblock_new_lists(entries.data(), entries.size());
    if (!handle) {
      return nullptr;
    }
    SaveCachedEngine(cache_path, EngineStatHeader(stat_entries), content_header,
                     handle);
  }
  VLOG(1) << "boring adblock: " << cache_name << " engine "
          << (from_cache ? "loaded from its cache" : "built from the lists");
  ReportCacheUse(cache_name, from_cache);
  // Resources are never part of the cache, so a loaded engine gets them
  // the same way a built one does.
  if (resources_) {
    lib->adblock_use_resources(handle, resources_);
  }
  return base::MakeRefCounted<AdblockEngine>(handle);
}

void AdblockService::LoadMain() {
  // uBO's lists are trusted with every scriptlet, EasyList is not, so a
  // trusted scriptlet can only ever come from uBO's own rules.
  const std::vector<std::pair<base::FilePath, bool>> lists = {
      {GetListPath(ListKind::kFilters), false},
      {GetListPath(ListKind::kUbo), true},
  };
  Sources now;
  std::vector<ListSpec> specs;
  specs.reserve(lists.size());
  for (const auto& [path, trusted] : lists) {
    base::File::Info info;
    if (path.empty() || !base::GetFileInfo(path, &info) || info.size <= 0) {
      continue;
    }
    const int64_t mtime_us =
        info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
    if (mtime_us == 0) {
      continue;
    }
    now[path] = mtime_us;
    specs.push_back({path, info.size, mtime_us, trusted});
  }

  auto fail = [this](const std::string& why) {
    base::AutoLock lock(lock_);
    // A failed refresh leaves the engine already in use alone. Only
    // report blocking as off when there is genuinely nothing loaded.
    if (!main_) {
      status_.store(Status::kFailed, std::memory_order_release);
      status_message_ = why;
    }
  };

  if (now.empty()) {
    LOG(ERROR) << "boring adblock: no filter list to load, ad and tracker "
                  "blocking is OFF";
    fail("the filter list file is missing");
    return;
  }
  {
    base::AutoLock lock(lock_);
    if (main_ && now == main_sources_) {
      return;  // Nothing has changed since we read them.
    }
  }

  Sources read;
  scoped_refptr<AdblockEngine> built = Build(specs, &read, "main");
  if (!built) {
    LOG(ERROR) << "boring adblock: engine failed to build, ad and tracker "
                  "blocking is OFF";
    fail("the filter lists could not be read");
    return;
  }
  base::Time made_at;
  for (const auto& [path, mtime_us] : read) {
    made_at = std::max(
        made_at, GetListMadeAt(path, base::Time::FromDeltaSinceWindowsEpoch(
                                         base::Microseconds(mtime_us))));
  }
  {
    base::AutoLock lock(lock_);
    main_ = std::move(built);
    main_sources_ = std::move(read);
    list_time_ = made_at;
    status_message_.clear();
    PublishSnapshotLocked();
    status_.store(Status::kReady, std::memory_order_release);
  }
  VLOG(1) << "boring adblock: main engine ready";
}

void AdblockService::LoadCookies() {
  const base::FilePath path = GetListPath(ListKind::kCookies);
  base::File::Info info;
  if (path.empty() || !base::GetFileInfo(path, &info) || info.size <= 0) {
    return;
  }
  const int64_t mtime_us =
      info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
  {
    base::AutoLock lock(lock_);
    if (mtime_us == 0 || (cookies_ && cookies_sources_[path] == mtime_us)) {
      return;
    }
  }
  Sources read;
  scoped_refptr<AdblockEngine> built =
      Build({{path, info.size, mtime_us, false}}, &read, "cookies");
  if (!built) {
    LOG(WARNING) << "boring adblock: cookie notice list did not build";
    return;
  }
  base::AutoLock lock(lock_);
  cookies_ = std::move(built);
  cookies_sources_ = std::move(read);
  PublishSnapshotLocked();
}

void AdblockService::LoadRegional(const std::string& id) {
  if (!IsPlainId(id)) {
    return;
  }
  const base::FilePath path = GetRegionalListPath(id);
  base::File::Info info;
  if (path.empty() || !base::GetFileInfo(path, &info) || info.size <= 0) {
    return;
  }
  const int64_t mtime_us =
      info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
  {
    base::AutoLock lock(lock_);
    if (mtime_us == 0 ||
        (regional_.contains(id) && regional_sources_[id][path] == mtime_us)) {
      return;
    }
  }
  Sources read;
  scoped_refptr<AdblockEngine> built =
      Build({{path, info.size, mtime_us, false}}, &read,
            base::StrCat({"regional-", id}));
  if (!built) {
    LOG(WARNING) << "boring adblock: regional list " << id << " did not build";
    return;
  }
  base::AutoLock lock(lock_);
  regional_[id] = std::move(built);
  regional_sources_[id] = std::move(read);
  PublishSnapshotLocked();
}

void AdblockService::LoadAggressive() {
  // uBO's annoyance filters are trusted like the rest of uBO's lists;
  // Fanboy's are not.
  const std::vector<std::pair<base::FilePath, bool>> lists = {
      {GetListPath(ListKind::kAggressiveUbo), true},
      {GetListPath(ListKind::kAggressiveFanboy), false},
  };
  Sources now;
  std::vector<ListSpec> specs;
  specs.reserve(lists.size());
  for (const auto& [path, trusted] : lists) {
    base::File::Info info;
    if (path.empty() || !base::GetFileInfo(path, &info) || info.size <= 0) {
      continue;
    }
    const int64_t mtime_us =
        info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
    if (mtime_us == 0) {
      continue;
    }
    now[path] = mtime_us;
    specs.push_back({path, info.size, mtime_us, trusted});
  }
  {
    base::AutoLock lock(lock_);
    if (now.empty() || (aggressive_ && now == aggressive_sources_)) {
      return;
    }
  }
  Sources read;
  scoped_refptr<AdblockEngine> built = Build(specs, &read, "aggressive");
  if (!built) {
    LOG(WARNING) << "boring adblock: the Aggressive lists did not build";
    return;
  }
  base::AutoLock lock(lock_);
  aggressive_ = std::move(built);
  aggressive_sources_ = std::move(read);
  PublishSnapshotLocked();
}

void AdblockService::BuildCustomRules(scoped_refptr<ProfileLists> lists,
                                      std::string key,
                                      std::string text,
                                      std::vector<base::FilePath> files) {
  if (IsDisabled()) {
    return;
  }
  if (files.empty() &&
      base::TrimWhitespaceASCII(text, base::TRIM_ALL).empty()) {
    // Clearing custom rules needs no background thread hop or engine load.
    lists->SetCustomEngine(key, nullptr);
    return;
  }
  load_runner_->PostTask(
      FROM_HERE, base::BindOnce(&AdblockService::BuildCustomOnBackgroundThread,
                                base::Unretained(this), std::move(lists),
                                std::move(key), std::move(text),
                                std::move(files)));
}

void AdblockService::BuildCustomOnBackgroundThread(
    scoped_refptr<ProfileLists> lists,
    std::string key,
    std::string text,
    std::vector<base::FilePath> files) {
  const BoringLibrary* lib = GetBoringLibrary();
  scoped_refptr<AdblockEngine> engine;
  // The downloaded lists first and the person's own rules last, so
  // their exceptions answer everything above them.
  std::vector<std::string> bodies;
  for (const base::FilePath& file : files) {
    std::string body;
    if (base::ReadFileToStringWithMaxSize(file, &body, 8 * 1024 * 1024)) {
      bodies.push_back(std::move(body));
    }
  }
  if (!base::TrimWhitespaceASCII(text, base::TRIM_ALL).empty()) {
    bodies.push_back(text);
  }
  if (lib && !bodies.empty()) {
    // For ##+js rules. Loaded here too in case this runs before the
    // first load has.
    LoadResources();
    // Standard permissions, never trusted: a rule copied from a web page
    // or a list from the internet must not be able to run a trusted
    // scriptlet.
    std::vector<BoringAdblockList> entries;
    for (const std::string& body : bodies) {
      BoringAdblockList entry;
      entry.text = reinterpret_cast<const unsigned char*>(body.data());
      entry.len = body.size();
      entry.trusted = 0;
      entries.push_back(entry);
    }
    if (void* handle = lib->adblock_new_lists(entries.data(), entries.size())) {
      if (resources_) {
        lib->adblock_use_resources(handle, resources_);
      }
      engine = base::MakeRefCounted<AdblockEngine>(handle);
    }
  }
  lists->SetCustomEngine(key, std::move(engine));
}

void AdblockService::WantLists(const EnabledLists& lists) {
  if (IsDisabled()) {
    return;
  }
  bool need_load = false;
  {
    base::AutoLock lock(lock_);
    if (lists.cookie_notices) {
      if (cookies_) {
        // Already loaded.
      } else if (!cookies_wanted_) {
        cookies_wanted_ = true;
        need_load = true;
      }
    }
    if (lists.aggressive && !aggressive_ && !aggressive_wanted_) {
      aggressive_wanted_ = true;
      need_load = true;
    }
    for (const std::string& id : lists.regional) {
      if (!regional_.contains(id) && IsPlainId(id) &&
          regional_wanted_.insert(id).second) {
        need_load = true;
      }
    }
    if (need_load) {
      PublishSnapshotLocked();
    }
  }
  if (!need_load) {
    return;
  }
  // The first load builds the main engine and then every engine wanted
  // by then. Once it has started, a later wish needs a load of its own.
  if (!load_started_.exchange(true)) {
    last_checked_us_.store(
        base::Time::Now().ToDeltaSinceWindowsEpoch().InMicroseconds(),
        std::memory_order_relaxed);
  }
  PostLoad();
}

AdblockService::EngineSnapshot::EngineSnapshot() = default;
AdblockService::EngineSnapshot::~EngineSnapshot() = default;

scoped_refptr<AdblockEngine> AdblockService::EngineSnapshot::FindRegional(
    std::string_view id) const {
  for (const auto& [entry_id, engine] : regional) {
    if (entry_id == id) {
      return engine;
    }
  }
  return nullptr;
}

bool AdblockService::EngineSnapshot::IsRegionalWanted(
    std::string_view id) const {
  return std::ranges::find(regional_wanted, id) != regional_wanted.end();
}

AdblockService::SnapshotCell::Slot::Slot() = default;
AdblockService::SnapshotCell::Slot::~Slot() = default;

AdblockService::SnapshotCell::SnapshotCell() = default;
AdblockService::SnapshotCell::~SnapshotCell() = default;

// static
size_t AdblockService::SnapshotCell::ThreadStripe() {
  static std::atomic<size_t> next_stripe{0};
  thread_local const size_t stripe =
      next_stripe.fetch_add(1, std::memory_order_relaxed) % kReaderStripes;
  return stripe;
}

scoped_refptr<const AdblockService::EngineSnapshot>
AdblockService::SnapshotCell::Load() const {
  const size_t stripe = ThreadStripe();
  while (true) {
    const size_t idx = active_slot_.load(std::memory_order_acquire);
    Slot& slot = slots_[idx];
    slot.stripes[stripe].count.fetch_add(1, std::memory_order_seq_cst);
    if (active_slot_.load(std::memory_order_seq_cst) == idx) {
      const EngineSnapshot* raw = slot.ptr.load(std::memory_order_acquire);
      scoped_refptr<const EngineSnapshot> snap(raw);
      slot.stripes[stripe].count.fetch_sub(1, std::memory_order_release);
      return snap;
    }
    slot.stripes[stripe].count.fetch_sub(1, std::memory_order_release);
  }
}

void AdblockService::SnapshotCell::WaitForZeroReaders(
    size_t slot_index) const {
  const Slot& slot = slots_[slot_index];
  for (const ReaderStripe& stripe : slot.stripes) {
    while (stripe.count.load(std::memory_order_seq_cst) != 0) {
      base::PlatformThread::YieldCurrentThread();
    }
  }
}

void AdblockService::SnapshotCell::Store(
    scoped_refptr<const EngineSnapshot> next) {
  const size_t old_idx = active_slot_.load(std::memory_order_relaxed);
  const size_t new_idx = old_idx ^ 1u;
  WaitForZeroReaders(new_idx);
  slots_[new_idx].owned = std::move(next);
  slots_[new_idx].ptr.store(slots_[new_idx].owned.get(),
                            std::memory_order_release);
  active_slot_.store(new_idx, std::memory_order_seq_cst);
  WaitForZeroReaders(old_idx);
  slots_[old_idx].ptr.store(nullptr, std::memory_order_release);
  slots_[old_idx].owned.reset();
}

void AdblockService::PublishSnapshotLocked() {
  auto snap = base::MakeRefCounted<EngineSnapshot>();
  snap->main = main_;
  snap->cookies = cookies_;
  snap->aggressive = aggressive_;
  snap->regional.reserve(regional_.size());
  for (const auto& [id, engine] : regional_) {
    snap->regional.emplace_back(id, engine);
  }
  snap->cookies_wanted = cookies_wanted_;
  snap->aggressive_wanted = aggressive_wanted_;
  snap->regional_wanted.assign(regional_wanted_.begin(),
                               regional_wanted_.end());
  snapshot_cell_.Store(std::move(snap));
}

AdblockService::EngineList::EngineList() = default;
AdblockService::EngineList::EngineList(EngineList&&) noexcept = default;
AdblockService::EngineList& AdblockService::EngineList::operator=(
    EngineList&&) noexcept = default;
AdblockService::EngineList::~EngineList() = default;

void AdblockService::EngineList::push_back(
    scoped_refptr<AdblockEngine> engine) {
  if (count < kInlineCapacity) {
    inline_engines[count++] = std::move(engine);
  } else {
    overflow.push_back(std::move(engine));
    ++count;
  }
}

AdblockService::EngineList AdblockService::EnginesFor(
    const EnabledLists& lists) {
  EngineList engines;
  scoped_refptr<const EngineSnapshot> snap = snapshot_cell_.Load();
  if (!snap || !snap->main) {
    return engines;
  }
  engines.push_back(snap->main);
  bool need_want = false;
  if (lists.cookie_notices) {
    if (snap->cookies) {
      engines.push_back(snap->cookies);
    } else if (!snap->cookies_wanted) {
      need_want = true;
    }
  }
  for (const std::string& id : lists.regional) {
    if (scoped_refptr<AdblockEngine> regional_engine = snap->FindRegional(id)) {
      engines.push_back(std::move(regional_engine));
    } else if (IsPlainId(id) && !snap->IsRegionalWanted(id)) {
      need_want = true;
    }
  }
  if (lists.aggressive) {
    if (snap->aggressive) {
      engines.push_back(snap->aggressive);
    } else if (!snap->aggressive_wanted) {
      need_want = true;
    }
  }
  // The person's own rules go last, like uBO's "My filters": their
  // exceptions answer every list's blocks.
  if (lists.custom) {
    engines.push_back(lists.custom);
  }
  // Until an optional engine is built, its lists are simply not used.
  // Only touches lock_ once when a newly requested optional list has never
  // been queued yet.
  if (need_want) {
    WantLists(lists);
  }
  return engines;
}

bool AdblockService::IsReady() const {
  return status() == Status::kReady;
}

AdblockService::Status AdblockService::status() const {
  return status_.load(std::memory_order_acquire);
}

std::string AdblockService::status_message() const {
  base::AutoLock lock(lock_);
  return status_message_;
}

base::Time AdblockService::list_time() const {
  base::AutoLock lock(lock_);
  return list_time_;
}

AdblockService::Decision AdblockService::Check(const GURL& url,
                                               const GURL& initiator,
                                               const std::string& request_type,
                                               const EnabledLists& lists) {
  Decision decision;
  if (!url.SchemeIsHTTPOrHTTPS() && !url.SchemeIsWSOrWSS()) {
    return decision;
  }

  // Avoid heap-copying url.spec() and initiator.spec() on every subresource.
  const char* spec = url.spec().c_str();
  const char* source = initiator.is_valid() ? initiator.spec().c_str() : "";

  // Fast path when only the main engine is enabled: lock-free snapshot read
  // avoids both lock_ contention and vector allocations on every subresource.
  if (!lists.cookie_notices && !lists.aggressive && lists.regional.empty() &&
      !lists.custom) {
    scoped_refptr<const EngineSnapshot> snap = snapshot_cell_.Load();
    const scoped_refptr<AdblockEngine> main_engine =
        snap ? snap->main : nullptr;
    if (!main_engine) {
      return decision;
    }
    const BoringLibrary* lib = GetBoringLibrary();
    if (!lib) {
      return decision;
    }
    char* engine_redirect = nullptr;
    const int flags = lib->adblock_check_request(
        main_engine->handle(), spec, source, request_type.c_str(),
        /*previously_matched=*/0, /*force_check_exceptions=*/0,
        &engine_redirect);
    EngineString owned(engine_redirect);
    const bool matched = (flags & kAdblockMatched) != 0;
    const bool exception = (flags & kAdblockException) != 0;
    const bool important = (flags & kAdblockImportant) != 0;
    decision.block = important || (matched && !exception);
    if (decision.block && owned.value) {
      decision.redirect = owned.value;
    }
    return decision;
  }

  // Check whether the engine is ready before touching GetBoringLibrary(), so
  // navigation and renderer threads never block on DLL verification while the
  // background startup load is still initializing.
  const EngineList engines = EnginesFor(lists);
  if (engines.empty()) {
    return decision;
  }
  const BoringLibrary* lib = GetBoringLibrary();
  if (!lib) {
    return decision;
  }

  // Single-engine check when optional engines are still building.
  if (engines.size() == 1) {
    char* engine_redirect = nullptr;
    const int flags = lib->adblock_check_request(
        engines[0]->handle(), spec, source, request_type.c_str(),
        /*previously_matched=*/0, /*force_check_exceptions=*/0,
        &engine_redirect);
    EngineString owned(engine_redirect);
    const bool matched = (flags & kAdblockMatched) != 0;
    const bool exception = (flags & kAdblockException) != 0;
    const bool important = (flags & kAdblockImportant) != 0;
    decision.block = important || (matched && !exception);
    if (decision.block && owned.value) {
      decision.redirect = owned.value;
    }
    return decision;
  }

  // Multi-engine fast path (default users run main + cookies): cross FFI once
  // and parse Request::new once in Rust across up to kMaxAdblockMultiEngines.
  if (engines.size() <= kMaxAdblockMultiEngines &&
      lib->adblock_check_request_multi) {
    std::array<const void*, kMaxAdblockMultiEngines> handles{};
    for (size_t i = 0; i < engines.size(); ++i) {
      handles[i] = engines[i]->handle();
    }
    char* engine_redirect = nullptr;
    const int flags = lib->adblock_check_request_multi(
        handles.data(), engines.size(), spec, source, request_type.c_str(),
        &engine_redirect);
    EngineString owned(engine_redirect);
    const bool matched = (flags & kAdblockMatched) != 0;
    const bool exception = (flags & kAdblockException) != 0;
    const bool important = (flags & kAdblockImportant) != 0;
    decision.block = important || (matched && !exception);
    if (decision.block && owned.value) {
      decision.redirect = owned.value;
    }
    return decision;
  }

  // Fallback when more than kMaxAdblockMultiEngines engines are active.
  // With more than one engine, every engine reports its exceptions even
  // when it has no block of its own, because a later engine's block has
  // to answer to them.
  const int force_exceptions = engines.size() > 1 ? 1 : 0;
  bool matched = false;
  bool exception = false;
  bool important = false;
  std::string redirect;
  for (size_t i = 0; i < engines.size(); ++i) {
    char* engine_redirect = nullptr;
    const int flags = lib->adblock_check_request(
        engines[i]->handle(), spec, source, request_type.c_str(),
        matched ? 1 : 0, force_exceptions, &engine_redirect);
    EngineString owned(engine_redirect);
    if (owned.value && redirect.empty()) {
      redirect = owned.value;
    }
    matched |= (flags & kAdblockMatched) != 0;
    exception |= (flags & kAdblockException) != 0;
    if (flags & kAdblockImportant) {
      important = true;
      break;
    }
  }
  decision.block = important || (matched && !exception);
  // A $redirect-rule stub only applies to a request something blocks.
  if (decision.block) {
    decision.redirect = std::move(redirect);
  }
  return decision;
}

bool AdblockService::ShouldBlock(const GURL& url,
                                 const GURL& initiator,
                                 const std::string& request_type) {
  return Check(url, initiator, request_type, EnabledLists()).block;
}

mojom::UrlCosmeticResourcesPtr AdblockService::GetCosmeticResources(
    const GURL& url,
    const EnabledLists& lists) {
  if (!url.SchemeIsHTTPOrHTTPS()) {
    return nullptr;
  }
  const EngineList engines = EnginesFor(lists);
  if (engines.empty()) {
    return nullptr;
  }
  const BoringLibrary* lib = GetBoringLibrary();
  if (!lib) {
    return nullptr;
  }

  auto result = mojom::UrlCosmeticResources::New();
  const char* spec = url.spec().c_str();

  // Multi-engine fast path (default users run main + cookies): cross FFI once,
  // merge & subtract cross-engine exceptions in Rust, and parse 1 JSON dict
  // straight into vectors with zero std::set allocations.
  if (engines.size() <= kMaxAdblockMultiEngines &&
      lib->adblock_url_cosmetic_resources_multi) {
    std::array<const void*, kMaxAdblockMultiEngines> handles{};
    for (size_t i = 0; i < engines.size(); ++i) {
      handles[i] = engines[i]->handle();
    }
    EngineString json(lib->adblock_url_cosmetic_resources_multi(
        handles.data(), engines.size(), spec));
    if (json.value) {
      std::optional<base::DictValue> dict =
          base::JSONReader::ReadDict(json.value, base::JSON_PARSE_RFC);
      if (dict) {
        MoveStrings(*dict, "hide_selectors", &result->hide_selectors);
        MoveStrings(*dict, "procedural_actions", &result->procedural_actions);
        MoveStrings(*dict, "exceptions", &result->exceptions);
        if (std::string* script = dict->FindString("injected_script");
            script && !script->empty()) {
          result->injected_script = std::move(*script);
          if (!result->injected_script.ends_with('\n')) {
            result->injected_script.push_back('\n');
          }
        }
        result->generichide = dict->FindBool("generichide").value_or(false);
      }
    }
    result->auto_reject_cookies = lists.cookie_notices;
    return result;
  }

  // Fallback when more than kMaxAdblockMultiEngines engines are active.
  // Sets, because the same rule is often in more than one list.
  std::set<std::string> hide_selectors;
  std::set<std::string> procedural_actions;
  std::set<std::string> exceptions;
  for (size_t i = 0; i < engines.size(); ++i) {
    EngineString json(
        lib->adblock_url_cosmetic_resources(engines[i]->handle(), spec));
    if (!json.value) {
      continue;
    }
    std::optional<base::DictValue> dict =
        base::JSONReader::ReadDict(json.value, base::JSON_PARSE_RFC);
    if (!dict) {
      continue;
    }
    AppendStrings(*dict, "hide_selectors", &hide_selectors);
    AppendStrings(*dict, "procedural_actions", &procedural_actions);
    AppendStrings(*dict, "exceptions", &exceptions);
    if (const std::string* script = dict->FindString("injected_script");
        script && !script->empty()) {
      result->injected_script += *script;
      result->injected_script += "\n";
    }
    // A $generichide exception in any list turns generic rules off for
    // the page, as it would in uBO.
    result->generichide |= dict->FindBool("generichide").value_or(false);
  }
  // Each engine already drops the selectors its own #@# rules except.
  // An exception in one list, most often a person's own rules, has to
  // answer the other lists' rules too.
  for (const std::string& exception : exceptions) {
    hide_selectors.erase(exception);
  }
  result->hide_selectors.assign(hide_selectors.begin(), hide_selectors.end());
  result->procedural_actions.assign(procedural_actions.begin(),
                                    procedural_actions.end());
  result->exceptions.assign(exceptions.begin(), exceptions.end());
  result->auto_reject_cookies = lists.cookie_notices;
  return result;
}

std::vector<std::string> AdblockService::GetHiddenClassIdSelectors(
    const std::vector<std::string>& classes,
    const std::vector<std::string>& ids,
    const std::vector<std::string>& exceptions,
    const EnabledLists& lists) {
  std::vector<std::string> selectors;
  if (classes.empty() && ids.empty()) {
    return selectors;
  }
  const EngineList engines = EnginesFor(lists);
  if (engines.empty()) {
    return selectors;
  }
  const BoringLibrary* lib = GetBoringLibrary();
  if (!lib) {
    return selectors;
  }

  const std::vector<const char*> class_ptrs = CStrings(classes);
  const std::vector<const char*> id_ptrs = CStrings(ids);
  const std::vector<const char*> exception_ptrs = CStrings(exceptions);

  // Zero-JSON packed fast path: Rust writes NUL-separated UTF-8 CSS selectors
  // into a flat buffer, eliminating both serde_json encoding and
  // base::JSONReader::ReadList on every DOM mutation batch.
  if (engines.size() <= kMaxAdblockMultiEngines &&
      lib->adblock_hidden_class_id_selectors_multi_packed) {
    std::array<const void*, kMaxAdblockMultiEngines> handles{};
    for (size_t i = 0; i < engines.size(); ++i) {
      handles[i] = engines[i]->handle();
    }
    size_t packed_len = 0;
    EngineBytes packed(lib->adblock_hidden_class_id_selectors_multi_packed(
                           handles.data(), engines.size(), class_ptrs.data(),
                           class_ptrs.size(), id_ptrs.data(), id_ptrs.size(),
                           exception_ptrs.data(), exception_ptrs.size(),
                           &packed_len),
                       packed_len);
    if (!packed.bytes || packed.len == 0) {
      return selectors;
    }
    // SAFETY: `packed.bytes` points to `packed.len` readable bytes allocated by
    // Rust until `packed` frees them via `adblock_bytes_free` at scope exit.
    const base::span<const uint8_t> payload =
        UNSAFE_BUFFERS(base::span<const uint8_t>(packed.bytes, packed.len));
    const std::string_view view = base::as_string_view(payload);
    size_t pos = 0;
    while (pos < view.size()) {
      const size_t nul = view.find('\0', pos);
      const size_t end = nul == std::string_view::npos ? view.size() : nul;
      if (end > pos) {
        selectors.emplace_back(view.substr(pos, end - pos));
      }
      if (nul == std::string_view::npos) {
        break;
      }
      pos = nul + 1;
    }
    return selectors;
  }

  // Fallback JSON multi-engine fast path (retained for ABI compatibility).
  if (engines.size() <= kMaxAdblockMultiEngines &&
      lib->adblock_hidden_class_id_selectors_multi) {
    std::array<const void*, kMaxAdblockMultiEngines> handles{};
    for (size_t i = 0; i < engines.size(); ++i) {
      handles[i] = engines[i]->handle();
    }
    EngineString json(lib->adblock_hidden_class_id_selectors_multi(
        handles.data(), engines.size(), class_ptrs.data(), class_ptrs.size(),
        id_ptrs.data(), id_ptrs.size(), exception_ptrs.data(),
        exception_ptrs.size()));
    if (!json.value) {
      return selectors;
    }
    std::optional<base::ListValue> list =
        base::JSONReader::ReadList(json.value, base::JSON_PARSE_RFC);
    if (!list) {
      return selectors;
    }
    selectors.reserve(list->size());
    for (base::Value& item : *list) {
      if (item.is_string()) {
        selectors.push_back(std::move(item.GetString()));
      }
    }
    return selectors;
  }

  std::set<std::string> merged;
  for (size_t i = 0; i < engines.size(); ++i) {
    EngineString json(lib->adblock_hidden_class_id_selectors(
        engines[i]->handle(), class_ptrs.data(), class_ptrs.size(),
        id_ptrs.data(), id_ptrs.size(), exception_ptrs.data(),
        exception_ptrs.size()));
    if (!json.value) {
      continue;
    }
    std::optional<base::ListValue> list =
        base::JSONReader::ReadList(json.value, base::JSON_PARSE_RFC);
    if (!list) {
      continue;
    }
    for (const base::Value& item : *list) {
      if (const std::string* s = item.GetIfString()) {
        merged.insert(*s);
      }
    }
  }
  selectors.assign(merged.begin(), merged.end());
  return selectors;
}

// static
const char* AdblockService::RequestTypeFromDestination(
    network::mojom::RequestDestination destination,
    const GURL& url) {
  using network::mojom::RequestDestination;
  switch (destination) {
    case RequestDestination::kScript:
    case RequestDestination::kWorker:
    case RequestDestination::kSharedWorker:
    case RequestDestination::kServiceWorker:
      return "script";
    case RequestDestination::kImage:
      return "image";
    case RequestDestination::kStyle:
    case RequestDestination::kXslt:
      return "stylesheet";
    case RequestDestination::kDocument:
      return "document";
    case RequestDestination::kFrame:
    case RequestDestination::kIframe:
    case RequestDestination::kFencedframe:
    case RequestDestination::kEmbed:
    case RequestDestination::kObject:
      return "subdocument";
    case RequestDestination::kFont:
      return "font";
    case RequestDestination::kAudio:
    case RequestDestination::kVideo:
    case RequestDestination::kTrack:
      return "media";
    case RequestDestination::kReport:
      return "ping";
    case RequestDestination::kEmpty:
      if (url.SchemeIsWSOrWSS()) {
        return "websocket";
      }
      return "xmlhttprequest";
    case RequestDestination::kJson:
      return "xmlhttprequest";
    default:
      return "other";
  }
}

}  // namespace boring
