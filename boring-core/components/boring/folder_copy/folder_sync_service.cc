// Copyright 2026 boring. BSD style license.

#include "components/boring/folder_copy/folder_sync_service.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(BORING_FOLDER_SYNC_STANDALONE)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include "base/auto_reset.h"
#include "base/containers/span.h"
#include "base/files/file.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/location.h"
#include "base/memory/ptr_util.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/uuid.h"
#include "chrome/browser/bookmarks/bookmark_model_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "components/bookmarks/browser/bookmark_model.h"
#include "components/bookmarks/browser/bookmark_node.h"
#include "components/bookmarks/common/bookmark_metrics.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_copy_settings.h"
#include "components/prefs/pref_service.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_task_traits.h"
#include "content/public/browser/browser_thread.h"
#include "crypto/hash.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/rand.h"
#include "url/gurl.h"
#endif

namespace boring::folder_copy {

namespace {

constexpr uint32_t kLocalStateVersion = 1;
constexpr size_t kMaxLocalStateBytes = kMaxSyncPayloadBytes + 16 * 1024;

void CleanseString(std::string* s) {
  if (!s) {
    return;
  }
  if (!s->empty()) {
#if defined(BORING_FOLDER_SYNC_STANDALONE)
    ::SecureZeroMemory(s->data(), s->size());
#else
    OPENSSL_cleanse(s->data(), s->size());
#endif
  }
  s->clear();
  s->shrink_to_fit();
}

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) {
      return true;
    }
  }
  return false;
}

std::string BytesToHexLower(std::span<const uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0fu]);
    out.push_back(kHex[b & 0x0fu]);
  }
  return out;
}

bool FillRandom(std::span<uint8_t> out) {
  if (out.empty()) {
    return true;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  return BCRYPT_SUCCESS(::BCryptGenRandom(
      nullptr, out.data(), static_cast<ULONG>(out.size()),
      BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
  return RAND_bytes(out.data(), out.size()) == 1;
#endif
}

std::string GeneratePersistentDeviceId() {
  std::array<uint8_t, 16> raw{};
  if (!FillRandom(raw)) {
    // Monotonic fallback if the OS RNG fails unexpectedly.
    const auto now = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    for (size_t i = 0; i < 8; ++i) {
      raw[i] = static_cast<uint8_t>((now >> (i * 8)) & 0xffu);
      raw[8 + i] = static_cast<uint8_t>(((now ^ 0x9e3779b97f4a7c15ULL) >> (i * 8)) &
                                        0xffu);
    }
  }
  return "dev-" + BytesToHexLower(raw);
}

std::string ComputeSha256Hex(std::span<const uint8_t> data) {
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (!BCRYPT_SUCCESS(::BCryptOpenAlgorithmProvider(
          &alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
    return std::string();
  }
  BCRYPT_HASH_HANDLE hash = nullptr;
  NTSTATUS status = ::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0);
  if (BCRYPT_SUCCESS(status) && !data.empty()) {
    size_t offset = 0;
    while (offset < data.size()) {
      const size_t chunk =
          std::min<size_t>(data.size() - offset, 16u * 1024u * 1024u);
      status = ::BCryptHashData(
          hash, const_cast<PUCHAR>(data.data() + offset),
          static_cast<ULONG>(chunk), 0);
      if (!BCRYPT_SUCCESS(status)) {
        break;
      }
      offset += chunk;
    }
  }
  std::array<uint8_t, 32> digest{};
  if (BCRYPT_SUCCESS(status)) {
    status = ::BCryptFinishHash(hash, digest.data(),
                                static_cast<ULONG>(digest.size()), 0);
  }
  if (hash) {
    ::BCryptDestroyHash(hash);
  }
  ::BCryptCloseAlgorithmProvider(alg, 0);
  if (!BCRYPT_SUCCESS(status)) {
    return std::string();
  }
  return BytesToHexLower(digest);
#else
  const std::array<uint8_t, crypto::hash::kSha256Size> digest =
      crypto::hash::Sha256(base::span<const uint8_t>(data));
  return base::HexEncodeLower(digest);
#endif
}

std::string JoinPathUtf8(std::string_view dir, std::string_view leaf) {
  if (dir.empty()) {
    return std::string();
  }
  std::string out(dir);
  if (out.back() != '/' && out.back() != '\\') {
#if defined(_WIN32)
    out.push_back('\\');
#else
    out.push_back('/');
#endif
  }
  out.append(leaf);
  return out;
}

#if defined(BORING_FOLDER_SYNC_STANDALONE)
std::optional<std::wstring> Utf8ToWideLocal(std::string_view utf8) {
  if (utf8.empty()) {
    return std::nullopt;
  }
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
      nullptr, 0);
  if (needed <= 0) {
    return std::nullopt;
  }
  std::wstring out(static_cast<size_t>(needed), L'\0');
  const int written = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
      out.data(), needed);
  if (written != needed) {
    return std::nullopt;
  }
  return out;
}
#endif

bool DirectoryExistsUtf8(std::string_view dir_utf8) {
  if (dir_utf8.empty() || dir_utf8.find('\0') != std::string_view::npos) {
    return false;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  std::optional<std::wstring> wide = Utf8ToWideLocal(dir_utf8);
  if (!wide) {
    return false;
  }
  const DWORD attrs = ::GetFileAttributesW(wide->c_str());
  return attrs != INVALID_FILE_ATTRIBUTES &&
         (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
  return base::DirectoryExists(base::FilePath::FromUTF8Unsafe(dir_utf8));
#endif
}

bool StatFileUtf8(std::string_view path_utf8,
                  bool* exists_out,
                  uint64_t* size_out,
                  uint64_t* mtime_ticks_out) {
  if (!exists_out || !size_out || !mtime_ticks_out || path_utf8.empty() ||
      path_utf8.find('\0') != std::string_view::npos) {
    return false;
  }
  *exists_out = false;
  *size_out = 0;
  *mtime_ticks_out = 0;

#if defined(BORING_FOLDER_SYNC_STANDALONE)
  std::optional<std::wstring> wide = Utf8ToWideLocal(path_utf8);
  if (!wide) {
    return false;
  }
  WIN32_FILE_ATTRIBUTE_DATA data{};
  if (!::GetFileAttributesExW(wide->c_str(), GetFileExInfoStandard, &data)) {
    const DWORD err = ::GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
      *exists_out = false;
      return true;
    }
    return false;
  }
  if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    return false;
  }
  *exists_out = true;
  *size_out = (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
              static_cast<uint64_t>(data.nFileSizeLow);
  *mtime_ticks_out =
      (static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) |
      static_cast<uint64_t>(data.ftLastWriteTime.dwLowDateTime);
  return true;
#else
  const base::FilePath fp = base::FilePath::FromUTF8Unsafe(path_utf8);
  if (!base::PathExists(fp)) {
    *exists_out = false;
    return true;
  }
  base::File::Info info;
  if (!base::GetFileInfo(fp, &info) || info.is_directory || info.size < 0) {
    return false;
  }
  *exists_out = true;
  *size_out = static_cast<uint64_t>(info.size);
  const int64_t us = info.last_modified.ToDeltaSinceWindowsEpoch().InMicroseconds();
  *mtime_ticks_out = us > 0 ? static_cast<uint64_t>(us) : 0;
  return true;
#endif
}

template <typename MapT>
size_t CountChangedEntries(const MapT& before, const MapT& after) {
  size_t changed = 0;
  for (const auto& [k, v] : after) {
    auto it = before.find(k);
    if (it == before.end() || !(it->second == v)) {
      ++changed;
    }
  }
  for (const auto& [k, _] : before) {
    if (after.find(k) == after.end()) {
      ++changed;
    }
  }
  return changed;
}

size_t CountDocumentChanges(const SyncDocument& before,
                            const SyncDocument& after) {
  return CountChangedEntries(before.bookmarks, after.bookmarks) +
         CountChangedEntries(before.settings, after.settings) +
         CountChangedEntries(before.custom_rules, after.custom_rules) +
         CountChangedEntries(before.device_tabs, after.device_tabs);
}

void AppendEscapedJsonString(std::string_view s, std::string* out) {
  out->push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out->append("\\\"");
        break;
      case '\\':
        out->append("\\\\");
        break;
      case '\b':
        out->append("\\b");
        break;
      case '\f':
        out->append("\\f");
        break;
      case '\n':
        out->append("\\n");
        break;
      case '\r':
        out->append("\\r");
        break;
      case '\t':
        out->append("\\t");
        break;
      default:
        if (c < 0x20) {
          char buf[7];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out->append(buf);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
}

bool ParseSimpleJsonString(std::string_view input,
                           size_t* pos,
                           std::string* out) {
  out->clear();
  if (*pos >= input.size() || input[*pos] != '"') {
    return false;
  }
  ++(*pos);
  while (*pos < input.size()) {
    const char c = input[(*pos)++];
    if (c == '"') {
      return true;
    }
    if (c == '\\') {
      if (*pos >= input.size()) {
        return false;
      }
      const char esc = input[(*pos)++];
      switch (esc) {
        case '"':
        case '\\':
        case '/':
          out->push_back(esc);
          break;
        case 'b':
          out->push_back('\b');
          break;
        case 'f':
          out->push_back('\f');
          break;
        case 'n':
          out->push_back('\n');
          break;
        case 'r':
          out->push_back('\r');
          break;
        case 't':
          out->push_back('\t');
          break;
        default:
          return false;
      }
    } else {
      out->push_back(c);
    }
  }
  return false;
}

void SkipWs(std::string_view input, size_t* pos) {
  while (*pos < input.size() &&
         (input[*pos] == ' ' || input[*pos] == '\t' || input[*pos] == '\r' ||
          input[*pos] == '\n')) {
    ++(*pos);
  }
}

bool ParseInt64Token(std::string_view input, size_t* pos, int64_t* out) {
  const size_t start = *pos;
  if (*pos < input.size() && input[*pos] == '-') {
    ++(*pos);
  }
  while (*pos < input.size() && input[*pos] >= '0' && input[*pos] <= '9') {
    ++(*pos);
  }
  if (*pos == start) {
    return false;
  }
  const std::string_view tok = input.substr(start, *pos - start);
  int64_t v = 0;
  auto res = std::from_chars(tok.data(), tok.data() + tok.size(), v);
  if (res.ec != std::errc{} || res.ptr != tok.data() + tok.size()) {
    return false;
  }
  *out = v;
  return true;
}

bool ParseUint64Token(std::string_view input, size_t* pos, uint64_t* out) {
  const size_t start = *pos;
  while (*pos < input.size() && input[*pos] >= '0' && input[*pos] <= '9') {
    ++(*pos);
  }
  if (*pos == start) {
    return false;
  }
  const std::string_view tok = input.substr(start, *pos - start);
  uint64_t v = 0;
  auto res = std::from_chars(tok.data(), tok.data() + tok.size(), v);
  if (res.ec != std::errc{} || res.ptr != tok.data() + tok.size()) {
    return false;
  }
  *out = v;
  return true;
}

// Finds the balanced end of a JSON object starting at |*pos| ('{'), advancing
// |*pos| past the closing '}' and returning the object slice.
bool ExtractBalancedJsonObject(std::string_view input,
                               size_t* pos,
                               std::string_view* out_slice) {
  if (*pos >= input.size() || input[*pos] != '{') {
    return false;
  }
  const size_t start = *pos;
  size_t depth = 0;
  bool in_string = false;
  while (*pos < input.size()) {
    const char c = input[(*pos)++];
    if (in_string) {
      if (c == '\\') {
        if (*pos >= input.size()) {
          return false;
        }
        ++(*pos);
      } else if (c == '"') {
        in_string = false;
      }
      continue;
    }
    if (c == '"') {
      in_string = true;
    } else if (c == '{') {
      ++depth;
    } else if (c == '}') {
      if (depth == 0) {
        return false;
      }
      --depth;
      if (depth == 0) {
        *out_slice = input.substr(start, *pos - start);
        return true;
      }
    }
  }
  return false;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
  }
  return diff == 0;
}

bool IsValidDeviceId(std::string_view id) {
  return !id.empty() && id.size() <= 128 && !HasControlChars(id);
}

#if !defined(BORING_FOLDER_SYNC_STANDALONE)

constexpr char kSyncServiceUserDataKey[] = "boring-folder-sync-service";
constexpr base::TimeDelta kSyncDebounce = base::Seconds(3);
constexpr base::TimeDelta kSyncPollInterval = base::Seconds(30);
constexpr size_t kMaxCustomRulesPrefBytes = 32 * 1024;
constexpr size_t kMaxFolderDepth = 16;

std::string TrimRuleLine(std::string_view line) {
  return std::string(base::TrimWhitespaceASCII(line, base::TRIM_ALL));
}

std::string StableRuleId(std::string_view normalized_rule) {
  const std::array<uint8_t, crypto::hash::kSha256Size> digest =
      crypto::hash::Sha256(normalized_rule);
  const std::string hex = base::HexEncodeLower(digest);
  return "rule-" + hex.substr(0, 16);
}

std::string FolderPathForParent(const bookmarks::BookmarkNode* parent) {
  if (!parent) {
    return "other";
  }
  std::vector<std::string> segments;
  const bookmarks::BookmarkNode* cur = parent;
  std::string root_tag = "other";
  size_t guard = 0;
  while (cur && guard++ < kMaxFolderDepth + 4) {
    if (cur->type() == bookmarks::BookmarkNode::BOOKMARK_BAR) {
      root_tag = "bar";
      break;
    }
    if (cur->type() == bookmarks::BookmarkNode::OTHER_NODE) {
      root_tag = "other";
      break;
    }
    if (cur->type() == bookmarks::BookmarkNode::MOBILE) {
      root_tag = "mobile";
      break;
    }
    if (cur->is_root()) {
      break;
    }
    std::string title = base::UTF16ToUTF8(cur->GetTitle());
    std::replace(title.begin(), title.end(), '/', '-');
    if (!title.empty()) {
      segments.push_back(std::move(title));
    }
    cur = cur->parent();
  }
  std::reverse(segments.begin(), segments.end());
  std::string path = root_tag;
  for (const std::string& seg : segments) {
    path.push_back('/');
    path.append(seg);
  }
  return path;
}

const bookmarks::BookmarkNode* ResolveOrCreateFolderPath(
    bookmarks::BookmarkModel* model,
    std::string_view folder_path) {
  const bookmarks::BookmarkNode* root = model->other_node();
  size_t pos = 0;
  auto next_segment = [&]() -> std::string_view {
    while (pos < folder_path.size() && folder_path[pos] == '/') {
      ++pos;
    }
    const size_t start = pos;
    while (pos < folder_path.size() && folder_path[pos] != '/') {
      ++pos;
    }
    return folder_path.substr(start, pos - start);
  };

  const std::string_view first = next_segment();
  if (first == "bar" && model->bookmark_bar_node()) {
    root = model->bookmark_bar_node();
  } else if (first == "mobile" && model->mobile_node()) {
    root = model->mobile_node();
  } else if (first == "other" && model->other_node()) {
    root = model->other_node();
  } else {
    // Unknown root label: reset pos so it becomes a subfolder under other_node.
    pos = 0;
  }

  const bookmarks::BookmarkNode* cur = root;
  size_t depth = 0;
  while (cur && pos < folder_path.size() && depth < kMaxFolderDepth) {
    const std::string_view seg = next_segment();
    if (seg.empty()) {
      continue;
    }
    const std::u16string seg16 = base::UTF8ToUTF16(seg);
    const bookmarks::BookmarkNode* found = nullptr;
    for (const auto& child : cur->children()) {
      if (child->is_folder() && child->GetTitle() == seg16) {
        found = child.get();
        break;
      }
    }
    if (!found) {
      found = model->AddFolder(cur, cur->children().size(), seg16);
    }
    cur = found;
    ++depth;
  }
  return cur;
}

#endif  // !defined(BORING_FOLDER_SYNC_STANDALONE)

}  // namespace

const char* SyncStateToString(SyncState state) {
  switch (state) {
    case SyncState::kDisabled:
      return "disabled";
    case SyncState::kLocked:
      return "locked";
    case SyncState::kSynced:
      return "synced";
    case SyncState::kMergedRemoteChanges:
      return "merged_remote_changes";
    case SyncState::kBlockedAccidentalWipe:
      return "blocked_accidental_wipe";
    case SyncState::kWrongPassphrase:
      return "wrong_passphrase";
    case SyncState::kRecoveredFromBackup:
      return "recovered_from_backup";
    case SyncState::kIoError:
      return "io_error";
  }
  return "io_error";
}

// --- FolderSyncEngine -------------------------------------------------------

FolderSyncEngine::FolderSyncEngine(FolderSyncOptions options)
    : options_(std::move(options)) {
  if (!options_.local_state_path_utf8.empty()) {
    LoadLocalState(options_.local_state_path_utf8);
  }
  if (!IsValidDeviceId(audit_.device_id)) {
    audit_.device_id = GeneratePersistentDeviceId();
  }
  if (local_doc_.origin_device_id.empty()) {
    local_doc_.origin_device_id = audit_.device_id;
  }
  last_status_ = MakeStatus(
      SyncState::kDisabled,
      "Folder sync is turned off. Pick a sync folder to begin.");
}

FolderSyncEngine::~FolderSyncEngine() {
  CleanseString(&passphrase_);
}

void FolderSyncEngine::SetSyncFolder(std::string_view folder_path_utf8) {
  if (folder_path_utf8.find('\0') != std::string_view::npos) {
    return;
  }
  sync_folder_.assign(folder_path_utf8);
  if (sync_folder_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kDisabled,
        "Folder sync is turned off. Pick a sync folder to begin.");
  } else if (passphrase_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kLocked,
        "Folder sync is locked. Enter your sync passphrase to unlock.");
  } else {
    last_status_ = MakeStatus(
        SyncState::kSynced,
        "Sync folder selected and ready to sync.");
  }
}

void FolderSyncEngine::SetDeviceIdForTesting(std::string_view device_id) {
  if (IsValidDeviceId(device_id)) {
    audit_.device_id.assign(device_id);
    if (local_doc_.origin_device_id.empty()) {
      local_doc_.origin_device_id = audit_.device_id;
    }
  }
}

bool FolderSyncEngine::SetPassphrase(std::string_view passphrase) {
  if (passphrase.empty() || passphrase.size() > kMaxPassphraseBytes) {
    return false;
  }
  CleanseString(&passphrase_);
  passphrase_.assign(passphrase);
  if (sync_folder_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kDisabled,
        "Folder sync is turned off. Pick a sync folder to begin.");
  } else {
    last_status_ = MakeStatus(
        SyncState::kSynced,
        "Sync passphrase unlocked. Ready to sync.");
  }
  return true;
}

void FolderSyncEngine::Lock() {
  CleanseString(&passphrase_);
  if (sync_folder_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kDisabled,
        "Folder sync is turned off. Pick a sync folder to begin.");
  } else {
    last_status_ = MakeStatus(
        SyncState::kLocked,
        "Folder sync is locked. Enter your sync passphrase to unlock.");
  }
}

int64_t FolderSyncEngine::NowMs() const {
  if (options_.clock_ms) {
    return options_.clock_ms();
  }
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

ItemRevision FolderSyncEngine::NextItemRevision(
    const ItemRevision* existing_rev) {
  int64_t effective_ts = NowMs();
  if (existing_rev && effective_ts < existing_rev->timestamp_ms) {
    effective_ts = existing_rev->timestamp_ms;
  }
  if (existing_rev && effective_ts == existing_rev->timestamp_ms) {
    uint64_t& dev_counter = local_doc_.device_revisions[audit_.device_id];
    if (dev_counter < existing_rev->counter) {
      dev_counter = existing_rev->counter;
    }
  }
  return NextRevision(&local_doc_, audit_.device_id, effective_ts);
}

bool FolderSyncEngine::UpsertBookmark(std::string_view id,
                                      std::string_view url,
                                      std::string_view title,
                                      std::string_view folder_path,
                                      int64_t position) {
  if (id.empty() || id.size() > 256 || HasControlChars(id) ||
      !IsAllowedSyncBookmarkUrl(url) || title.size() > kMaxSyncStringBytes ||
      folder_path.size() > 1024 || HasControlChars(folder_path)) {
    return false;
  }
  const std::string key(id);
  const auto existing = local_doc_.bookmarks.find(key);
  const ItemRevision* prev_rev =
      existing != local_doc_.bookmarks.end() ? &existing->second.rev : nullptr;
  SyncBookmark b;
  b.id = key;
  b.url = std::string(url);
  b.title = std::string(title);
  b.folder_path = std::string(folder_path);
  b.position = position;
  b.deleted = false;
  b.rev = NextItemRevision(prev_rev);
  local_doc_.bookmarks[key] = std::move(b);
  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::DeleteBookmark(std::string_view id) {
  if (id.empty() || id.size() > 256 || HasControlChars(id)) {
    return false;
  }
  const std::string key(id);
  const auto existing = local_doc_.bookmarks.find(key);
  const ItemRevision* prev_rev =
      existing != local_doc_.bookmarks.end() ? &existing->second.rev : nullptr;
  SyncBookmark tombstone;
  tombstone.id = key;
  tombstone.deleted = true;
  tombstone.rev = NextItemRevision(prev_rev);
  local_doc_.bookmarks[key] = std::move(tombstone);
  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::UpsertSetting(std::string_view key,
                                     std::string_view value_json) {
  if (key.empty() || key.size() > 256 || HasControlChars(key) ||
      IsBlockedSensitiveSettingKey(key) ||
      value_json.size() > kMaxSyncStringBytes) {
    return false;
  }
  const std::string k(key);
  const auto existing = local_doc_.settings.find(k);
  const ItemRevision* prev_rev =
      existing != local_doc_.settings.end() ? &existing->second.rev : nullptr;
  SyncSetting s;
  s.key = k;
  s.value_json = std::string(value_json);
  s.deleted = false;
  s.rev = NextItemRevision(prev_rev);
  local_doc_.settings[k] = std::move(s);
  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::DeleteSetting(std::string_view key) {
  if (key.empty() || key.size() > 256 || HasControlChars(key) ||
      IsBlockedSensitiveSettingKey(key)) {
    return false;
  }
  const std::string k(key);
  const auto existing = local_doc_.settings.find(k);
  const ItemRevision* prev_rev =
      existing != local_doc_.settings.end() ? &existing->second.rev : nullptr;
  SyncSetting tombstone;
  tombstone.key = k;
  tombstone.deleted = true;
  tombstone.rev = NextItemRevision(prev_rev);
  local_doc_.settings[k] = std::move(tombstone);
  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::UpsertCustomRule(std::string_view id,
                                        std::string_view rule_text) {
  if (id.empty() || id.size() > 1024 || HasControlChars(id) ||
      rule_text.empty() || rule_text.size() > 4096 ||
      HasControlChars(rule_text)) {
    return false;
  }
  const std::string k(id);
  const auto existing = local_doc_.custom_rules.find(k);
  const ItemRevision* prev_rev =
      existing != local_doc_.custom_rules.end() ? &existing->second.rev
                                                : nullptr;
  SyncCustomRule r;
  r.id = k;
  r.rule_text = std::string(rule_text);
  r.deleted = false;
  r.rev = NextItemRevision(prev_rev);
  local_doc_.custom_rules[k] = std::move(r);
  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::DeleteCustomRule(std::string_view id) {
  if (id.empty() || id.size() > 1024 || HasControlChars(id)) {
    return false;
  }
  const std::string k(id);
  const auto existing = local_doc_.custom_rules.find(k);
  const ItemRevision* prev_rev =
      existing != local_doc_.custom_rules.end() ? &existing->second.rev
                                                : nullptr;
  SyncCustomRule tombstone;
  tombstone.id = k;
  tombstone.deleted = true;
  tombstone.rev = NextItemRevision(prev_rev);
  local_doc_.custom_rules[k] = std::move(tombstone);
  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::SetLocalOpenTabs(const std::vector<SyncOpenTab>& tabs,
                                        std::string_view device_label) {
  if (!IsValidDeviceId(audit_.device_id)) {
    return false;
  }
  const std::string& dev_id = audit_.device_id;
  const auto existing = local_doc_.device_tabs.find(dev_id);
  const ItemRevision* prev_rev =
      existing != local_doc_.device_tabs.end() ? &existing->second.rev
                                               : nullptr;

  std::string clean_label =
      SanitizeSyncedTabText(device_label, kMaxDeviceLabelBytes);
  if (clean_label.empty() && existing != local_doc_.device_tabs.end() &&
      !existing->second.deleted && !existing->second.device_label.empty()) {
    clean_label = existing->second.device_label;
  }

  DeviceTabSet entry;
  entry.device_id = dev_id;
  entry.device_label = std::move(clean_label);
  entry.tabs = SanitizeSyncOpenTabs(tabs);
  entry.deleted = false;
  entry.rev = NextItemRevision(prev_rev);
  entry.updated_at_ms = entry.rev.timestamp_ms;
  local_doc_.device_tabs[dev_id] = std::move(entry);

  // Enforce kMaxSyncedDevices while always keeping this device's own tab set.
  while (local_doc_.device_tabs.size() > kMaxSyncedDevices) {
    auto oldest = local_doc_.device_tabs.end();
    for (auto it = local_doc_.device_tabs.begin();
         it != local_doc_.device_tabs.end(); ++it) {
      if (it->first == dev_id) {
        continue;
      }
      if (oldest == local_doc_.device_tabs.end()) {
        oldest = it;
        continue;
      }
      const int64_t ts_it =
          std::max(it->second.updated_at_ms, it->second.rev.timestamp_ms);
      const int64_t ts_old = std::max(oldest->second.updated_at_ms,
                                      oldest->second.rev.timestamp_ms);
      if (ts_it < ts_old ||
          (ts_it == ts_old &&
           CompareRevision(it->second.rev, oldest->second.rev) < 0) ||
          (ts_it == ts_old &&
           CompareRevision(it->second.rev, oldest->second.rev) == 0 &&
           it->first < oldest->first)) {
        oldest = it;
      }
    }
    if (oldest == local_doc_.device_tabs.end()) {
      break;
    }
    local_doc_.device_tabs.erase(oldest);
  }

  PersistLocalStateIfConfigured();
  return true;
}

bool FolderSyncEngine::ClearLocalOpenTabs() {
  if (!IsValidDeviceId(audit_.device_id)) {
    return false;
  }
  const std::string& dev_id = audit_.device_id;
  const auto existing = local_doc_.device_tabs.find(dev_id);
  const ItemRevision* prev_rev =
      existing != local_doc_.device_tabs.end() ? &existing->second.rev
                                               : nullptr;
  DeviceTabSet tombstone;
  tombstone.device_id = dev_id;
  tombstone.deleted = true;
  tombstone.rev = NextItemRevision(prev_rev);
  tombstone.updated_at_ms = tombstone.rev.timestamp_ms;
  local_doc_.device_tabs[dev_id] = std::move(tombstone);
  PersistLocalStateIfConfigured();
  return true;
}

std::vector<DeviceTabSet> FolderSyncEngine::GetRemoteDeviceTabs() const {
  std::vector<DeviceTabSet> remote;
  for (const auto& [dev_id, entry] : local_doc_.device_tabs) {
    if (dev_id == audit_.device_id || entry.deleted || entry.tabs.empty()) {
      continue;
    }
    remote.push_back(entry);
  }
  std::sort(remote.begin(), remote.end(),
            [](const DeviceTabSet& a, const DeviceTabSet& b) {
              if (a.updated_at_ms != b.updated_at_ms) {
                return a.updated_at_ms > b.updated_at_ms;
              }
              return a.device_id < b.device_id;
            });
  return remote;
}

size_t FolderSyncEngine::PruneExpiredDeviceTabSets(int64_t cutoff_timestamp_ms,
                                                   bool preserve_local_device) {
  const std::string_view preserve =
      preserve_local_device ? std::string_view(audit_.device_id)
                            : std::string_view();
  const size_t removed =
      PruneExpiredDeviceTabs(&local_doc_, cutoff_timestamp_ms, preserve);
  if (removed > 0) {
    PersistLocalStateIfConfigured();
  }
  return removed;
}

void FolderSyncEngine::SetLocalDocument(SyncDocument doc) {
  local_doc_ = std::move(doc);
  if (local_doc_.origin_device_id.empty()) {
    local_doc_.origin_device_id = audit_.device_id;
  }
  PersistLocalStateIfConfigured();
}

size_t FolderSyncEngine::PruneOldTombstones(int64_t cutoff_timestamp_ms) {
  const size_t removed = PruneTombstones(&local_doc_, cutoff_timestamp_ms);
  if (removed > 0) {
    PersistLocalStateIfConfigured();
  }
  return removed;
}

std::string FolderSyncEngine::VaultFilePath() const {
  return JoinPathUtf8(sync_folder_, kSyncVaultFileName);
}

std::string FolderSyncEngine::BackupFilePath() const {
  return JoinPathUtf8(sync_folder_, kSyncVaultBackupFileName);
}

void FolderSyncEngine::SetBeforeWriteHookForTesting(
    std::function<void(size_t attempt)> hook) {
  before_write_hook_ = std::move(hook);
}

bool FolderSyncEngine::ReadVaultWithFingerprint(
    const std::string& path_utf8,
    FileFingerprint* out_fp,
    std::vector<uint8_t>* out_bytes) const {
  out_fp->exists = false;
  out_fp->size = 0;
  out_fp->mtime_ticks = 0;
  out_fp->sha256_hex.clear();
  out_bytes->clear();

  for (int stability_try = 0; stability_try < 3; ++stability_try) {
    bool exists1 = false;
    uint64_t size1 = 0;
    uint64_t mtime1 = 0;
    if (!StatFileUtf8(path_utf8, &exists1, &size1, &mtime1)) {
      return false;
    }
    if (!exists1) {
      out_fp->exists = false;
      return true;
    }
    if (size1 > kMaxEnvelopeBytes) {
      // Oversized file: record fingerprint without loading unbounded bytes so
      // the caller can treat primary as corrupt and attempt .bak recovery.
      out_fp->exists = true;
      out_fp->size = size1;
      out_fp->mtime_ticks = mtime1;
      out_fp->sha256_hex = "oversized";
      out_bytes->clear();
      return true;
    }

    std::vector<uint8_t> bytes;
    if (!ReadFileBoundedUtf8(path_utf8, kMaxEnvelopeBytes, &bytes)) {
      // File may have been replaced or removed mid-read; retry once.
      continue;
    }

    bool exists2 = false;
    uint64_t size2 = 0;
    uint64_t mtime2 = 0;
    if (!StatFileUtf8(path_utf8, &exists2, &size2, &mtime2)) {
      return false;
    }
    if (!exists2 || size2 != size1 || mtime2 != mtime1 ||
        bytes.size() != size1) {
      continue;
    }

    const std::string hash = ComputeSha256Hex(bytes);
    if (hash.empty()) {
      return false;
    }
    out_fp->exists = true;
    out_fp->size = size1;
    out_fp->mtime_ticks = mtime1;
    out_fp->sha256_hex = hash;
    *out_bytes = std::move(bytes);
    return true;
  }
  return false;
}

bool FolderSyncEngine::InspectFingerprint(const std::string& path_utf8,
                                          FileFingerprint* out_fp) const {
  std::vector<uint8_t> scratch;
  return ReadVaultWithFingerprint(path_utf8, out_fp, &scratch);
}

FolderSyncEngine::RemoteReadOutcome FolderSyncEngine::ReadAndMergeRemote(
    std::string_view passphrase,
    bool force_allow_wipe) const {
  RemoteReadOutcome out;
  const std::string vault_path = VaultFilePath();
  const std::string bak_path = BackupFilePath();

  if (!ReadVaultWithFingerprint(vault_path, &out.pre_fp,
                                &out.pre_primary_bytes)) {
    out.error_state = SyncState::kIoError;
    out.error_message = "Could not read the sync vault file from the folder.";
    return out;
  }

  MergeOptions merge_opts = options_.merge_options;
  merge_opts.force_allow_wipe = force_allow_wipe;
  const int64_t now_ms = NowMs();
  if (merge_opts.device_tabs_expiry_cutoff_ms <= 0 &&
      options_.device_tabs_expiry_ms > 0 &&
      now_ms > options_.device_tabs_expiry_ms) {
    merge_opts.device_tabs_expiry_cutoff_ms =
        now_ms - options_.device_tabs_expiry_ms;
  }

  auto try_recover_from_backup =
      [&](const SyncDocument& base_doc,
          std::optional<CryptoError> primary_crypto_err) -> RemoteReadOutcome {
    RemoteReadOutcome bak_out;
    bak_out.pre_fp = out.pre_fp;
    FileFingerprint bak_fp;
    std::vector<uint8_t> bak_bytes;
    const bool bak_read_ok =
        ReadVaultWithFingerprint(bak_path, &bak_fp, &bak_bytes);
    if (!bak_read_ok || !bak_fp.exists || bak_fp.size > kMaxEnvelopeBytes) {
      if (primary_crypto_err == CryptoError::kAuthFailed) {
        bak_out.error_state = SyncState::kWrongPassphrase;
        bak_out.error_message =
            "That passphrase did not unlock the sync vault. Your vault file "
            "was not changed.";
      } else {
        bak_out.error_state = SyncState::kIoError;
        bak_out.error_message =
            "The sync vault file is damaged and no readable backup was found.";
      }
      return bak_out;
    }

    DecryptResult bak_dec =
        DecryptSnapshot(bak_bytes, passphrase, kSyncVaultContextAad);
    if (!bak_dec.ok()) {
      if (bak_dec.error == CryptoError::kUnsupportedVersion) {
        bak_out.error_state = SyncState::kIoError;
        bak_out.error_message =
            "The backup vault uses a newer format version. Update the browser "
            "before syncing.";
      } else if (primary_crypto_err == CryptoError::kAuthFailed ||
                 bak_dec.error == CryptoError::kAuthFailed) {
        bak_out.error_state = SyncState::kWrongPassphrase;
        bak_out.error_message =
            "That passphrase did not unlock the sync vault. Your vault file "
            "was not changed.";
      } else {
        bak_out.error_state = SyncState::kIoError;
        bak_out.error_message =
            "Both the main vault and backup vault could not be read.";
      }
      return bak_out;
    }

    RecoveryResult rec =
        RecoverAndMergePayload(base_doc, bak_dec.plaintext, merge_opts);
    CleanseString(&bak_dec.plaintext);
    if (rec.merge_status == MergeStatus::kBlockedAccidentalWipe) {
      bak_out.error_state = SyncState::kBlockedAccidentalWipe;
      bak_out.error_message =
          "Sync paused because the backup vault would remove most of your "
          "bookmarks or rules. Confirm if you want to allow this.";
      bak_out.merge_stats = rec.merge_stats;
      return bak_out;
    }
    if (rec.parse_status == ParseStatus::kUnsupportedVersion) {
      bak_out.error_state = SyncState::kIoError;
      bak_out.error_message =
          "The backup vault was created by a newer browser version.";
      return bak_out;
    }
    if (rec.status == RecoveryStatus::kFallbackToLocal) {
      bak_out.error_state = SyncState::kIoError;
      bak_out.error_message =
          "The backup vault payload could not be recovered.";
      return bak_out;
    }

    bak_out.ok = true;
    bak_out.has_remote = true;
    bak_out.pre_primary_valid = false;
    bak_out.recovered_from_backup = true;
    bak_out.need_write = true;
    bak_out.merged_doc = std::move(rec.snapshot);
    bak_out.merge_stats = rec.merge_stats;
    bak_out.merged_items = CountDocumentChanges(local_doc_, bak_out.merged_doc);
    bak_out.remote_changed_local = bak_out.merged_items > 0;
    return bak_out;
  };

  if (!out.pre_fp.exists) {
    // If primary vault disappeared while a rolling backup remains, recover
    // automatically instead of silently dropping remote history.
    bool bak_exists = false;
    uint64_t bak_size = 0;
    uint64_t bak_mtime = 0;
    if (StatFileUtf8(bak_path, &bak_exists, &bak_size, &bak_mtime) &&
        bak_exists) {
      return try_recover_from_backup(local_doc_, std::nullopt);
    }
    out.ok = true;
    out.has_remote = false;
    out.pre_primary_valid = false;
    out.recovered_from_backup = false;
    out.need_write = true;
    out.remote_changed_local = false;
    out.merged_doc = local_doc_;
    out.merge_stats.local_live_bookmarks = CountLiveBookmarks(local_doc_);
    out.merge_stats.merged_live_bookmarks = out.merge_stats.local_live_bookmarks;
    out.merge_stats.local_live_settings = CountLiveSettings(local_doc_);
    out.merge_stats.merged_live_settings = out.merge_stats.local_live_settings;
    out.merge_stats.local_live_rules = CountLiveCustomRules(local_doc_);
    out.merge_stats.merged_live_rules = out.merge_stats.local_live_rules;
    out.merge_stats.local_live_device_tab_sets =
        CountLiveDeviceTabSets(local_doc_);
    out.merge_stats.merged_live_device_tab_sets =
        out.merge_stats.local_live_device_tab_sets;
    return out;
  }

  // Primary file exists. Oversized primary is treated as corrupt.
  if (out.pre_fp.size > kMaxEnvelopeBytes) {
    return try_recover_from_backup(local_doc_, CryptoError::kTooLarge);
  }

  DecryptResult dec =
      DecryptSnapshot(out.pre_primary_bytes, passphrase, kSyncVaultContextAad);
  if (!dec.ok()) {
    if (dec.error == CryptoError::kUnsupportedVersion) {
      out.error_state = SyncState::kIoError;
      out.error_message =
          "The sync vault uses a newer format version. Update the browser "
          "before syncing.";
      return out;
    }
    return try_recover_from_backup(local_doc_, dec.error);
  }

  // Primary vault decrypted cleanly. Parse and merge via RecoverAndMergePayload.
  ParseResult strict_parse = ParseSnapshot(dec.plaintext);
  RecoveryResult rec =
      RecoverAndMergePayload(local_doc_, dec.plaintext, merge_opts);
  CleanseString(&dec.plaintext);

  if (rec.merge_status == MergeStatus::kBlockedAccidentalWipe) {
    out.error_state = SyncState::kBlockedAccidentalWipe;
    out.error_message =
        "Sync paused because the folder would remove most of your bookmarks "
        "or rules. Confirm if you want to allow this.";
    out.merge_stats = rec.merge_stats;
    return out;
  }

  if (rec.parse_status == ParseStatus::kUnsupportedVersion) {
    out.error_state = SyncState::kIoError;
    out.error_message =
        "The sync vault was created by a newer browser version.";
    return out;
  }

  if (rec.status == RecoveryStatus::kFallbackToLocal) {
    // Primary decrypted to empty or totally unrecoverable JSON; try .bak.
    return try_recover_from_backup(local_doc_, std::nullopt);
  }

  if (rec.status == RecoveryStatus::kRecoveredPartial &&
      rec.parse_status != ParseStatus::kOk) {
    // Primary payload was truncated/corrupt JSON: salvage primary entries onto
    // local and also fold in .bak if readable so zero history is lost.
    RemoteReadOutcome combined =
        try_recover_from_backup(rec.snapshot, std::nullopt);
    if (combined.ok) {
      combined.merge_stats.conflicts_resolved +=
          rec.merge_stats.conflicts_resolved;
      combined.merge_stats.tombstones_applied +=
          rec.merge_stats.tombstones_applied;
      return combined;
    }
    if (combined.error_state == SyncState::kBlockedAccidentalWipe) {
      return combined;
    }
    // No readable .bak, but primary yielded salvaged records.
    out.ok = true;
    out.has_remote = true;
    out.pre_primary_valid = false;
    out.recovered_from_backup = true;
    out.need_write = true;
    out.merged_doc = std::move(rec.snapshot);
    out.merge_stats = rec.merge_stats;
    out.merged_items = CountDocumentChanges(local_doc_, out.merged_doc);
    out.remote_changed_local = out.merged_items > 0;
    return out;
  }

  out.ok = true;
  out.has_remote = true;
  out.pre_primary_valid = true;
  out.recovered_from_backup = false;
  out.remote_snapshot = std::move(strict_parse.snapshot);
  out.merged_doc = std::move(rec.snapshot);
  out.merge_stats = rec.merge_stats;
  out.merged_items = CountDocumentChanges(local_doc_, out.merged_doc);
  out.remote_changed_local = out.merged_items > 0;

  const std::string merged_json = SerializeSnapshot(out.merged_doc);
  const std::string remote_json = SerializeSnapshot(out.remote_snapshot);
  out.need_write = (merged_json != remote_json) ||
                   (strict_parse.skipped_invalid_items > 0) ||
                   (out.merge_stats.expired_device_tab_sets_pruned > 0);
  return out;
}

SyncStatus FolderSyncEngine::MakeStatus(SyncState state,
                                        std::string message) const {
  SyncStatus s;
  s.state = state;
  s.message = std::move(message);
  s.local_live_bookmarks = CountLiveBookmarks(local_doc_);
  s.merged_live_bookmarks = s.local_live_bookmarks;
  s.local_live_settings = CountLiveSettings(local_doc_);
  s.merged_live_settings = s.local_live_settings;
  s.local_live_rules = CountLiveCustomRules(local_doc_);
  s.merged_live_rules = s.local_live_rules;
  s.local_live_device_tab_sets = CountLiveDeviceTabSets(local_doc_);
  s.merged_live_device_tab_sets = s.local_live_device_tab_sets;
  for (const auto& [dev_id, entry] : local_doc_.device_tabs) {
    if (dev_id != audit_.device_id && !entry.deleted && !entry.tabs.empty()) {
      ++s.remote_device_count;
      s.remote_open_tab_count += entry.tabs.size();
    }
  }
  s.audit = audit_;
  return s;
}

SyncStatus FolderSyncEngine::SyncNow(bool force_allow_wipe) {
  if (sync_folder_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kDisabled,
        "Folder sync is turned off. Pick a sync folder to begin.");
    return last_status_;
  }
  if (passphrase_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kLocked,
        "Folder sync is locked. Enter your sync passphrase to unlock.");
    return last_status_;
  }
  if (!DirectoryExistsUtf8(sync_folder_)) {
    last_status_ = MakeStatus(
        SyncState::kIoError,
        "The sync folder could not be found.");
    return last_status_;
  }

  const std::string vault_path = VaultFilePath();
  const std::string bak_path = BackupFilePath();
  size_t concurrent_retries = 0;

  for (size_t attempt = 0; attempt <= options_.max_conflict_retries;
       ++attempt) {
    RemoteReadOutcome read = ReadAndMergeRemote(passphrase_, force_allow_wipe);
    if (!read.ok) {
      SyncStatus err = MakeStatus(read.error_state, read.error_message);
      err.concurrent_retries = concurrent_retries;
      err.wipe_guard_triggered = read.merge_stats.wipe_guard_triggered;
      err.local_live_bookmarks = read.merge_stats.local_live_bookmarks;
      err.merged_live_bookmarks = read.merge_stats.merged_live_bookmarks;
      err.local_live_settings = read.merge_stats.local_live_settings;
      err.merged_live_settings = read.merge_stats.merged_live_settings;
      err.local_live_rules = read.merge_stats.local_live_rules;
      err.merged_live_rules = read.merge_stats.merged_live_rules;
      err.local_live_device_tab_sets =
          read.merge_stats.local_live_device_tab_sets;
      err.merged_live_device_tab_sets =
          read.merge_stats.merged_live_device_tab_sets;
      last_status_ = err;
      return last_status_;
    }

    const int64_t now_ms = NowMs();

    if (!read.need_write) {
      local_doc_ = std::move(read.merged_doc);
      audit_.last_sync_time_ms = now_ms;
      audit_.last_remote_hash = read.pre_fp.sha256_hex;
      ++audit_.sync_count;
      audit_.last_conflicts_resolved = read.merge_stats.conflicts_resolved;
      audit_.total_conflicts_resolved += read.merge_stats.conflicts_resolved;
      audit_.last_tombstones_applied = read.merge_stats.tombstones_applied;
      audit_.total_tombstones_applied += read.merge_stats.tombstones_applied;
      audit_.last_merged_items = read.merged_items;
      audit_.concurrent_retry_count += concurrent_retries;
      PersistLocalStateIfConfigured();

      const SyncState state = read.remote_changed_local
                                  ? SyncState::kMergedRemoteChanges
                                  : SyncState::kSynced;
      SyncStatus ok = MakeStatus(
          state,
          read.remote_changed_local
              ? "Merged updates from your sync folder."
              : "Bookmarks, settings, and filter rules are up to date.");
      ok.remote_changed_local = read.remote_changed_local;
      ok.wrote_remote_vault = false;
      ok.recovered_from_backup = false;
      ok.conflicts_resolved = read.merge_stats.conflicts_resolved;
      ok.tombstones_applied = read.merge_stats.tombstones_applied;
      ok.merged_items = read.merged_items;
      ok.concurrent_retries = concurrent_retries;
      ok.local_live_bookmarks = read.merge_stats.local_live_bookmarks;
      ok.merged_live_bookmarks = read.merge_stats.merged_live_bookmarks;
      ok.local_live_settings = read.merge_stats.local_live_settings;
      ok.merged_live_settings = read.merge_stats.merged_live_settings;
      ok.local_live_rules = read.merge_stats.local_live_rules;
      ok.merged_live_rules = read.merge_stats.merged_live_rules;
      ok.local_live_device_tab_sets =
          read.merge_stats.local_live_device_tab_sets;
      ok.merged_live_device_tab_sets =
          read.merge_stats.merged_live_device_tab_sets;
      last_status_ = ok;
      return last_status_;
    }

    // Prepare encrypted envelope off the critical check window.
    read.merged_doc.origin_device_id = audit_.device_id;
    read.merged_doc.updated_at_ms =
        std::max(read.merged_doc.updated_at_ms, now_ms);
    std::string payload = SerializeSnapshot(read.merged_doc);
    EncryptResult encrypted = EncryptSnapshot(
        payload, passphrase_, options_.encrypt_options, kSyncVaultContextAad);
    CleanseString(&payload);
    if (!encrypted.ok()) {
      last_status_ =
          MakeStatus(SyncState::kIoError, "Could not encrypt the sync vault.");
      last_status_.concurrent_retries = concurrent_retries;
      return last_status_;
    }

    if (before_write_hook_) {
      before_write_hook_(attempt);
    }

    // Lock-free optimistic concurrency check: verify mtime, size, and SHA-256
    // have not changed since we read the remote vault.
    FileFingerprint current_fp;
    if (!InspectFingerprint(vault_path, &current_fp)) {
      last_status_ = MakeStatus(
          SyncState::kIoError,
          "Could not verify the sync vault before saving.");
      last_status_.concurrent_retries = concurrent_retries;
      return last_status_;
    }
    if (current_fp != read.pre_fp) {
      ++concurrent_retries;
      continue;
    }

    // Rolling backup: atomically preserve the previous valid primary vault as
    // boring-sync.vault.bak before every overwrite. Never overwrite a good
    // backup with corrupted primary bytes.
    if (read.pre_fp.exists && read.pre_primary_valid &&
        !read.recovered_from_backup) {
      if (!WriteFileAtomicallyUtf8(bak_path, read.pre_primary_bytes)) {
        last_status_ = MakeStatus(
            SyncState::kIoError,
            "Could not save the backup vault before updating the folder.");
        last_status_.concurrent_retries = concurrent_retries;
        return last_status_;
      }
    }

    if (!WriteFileAtomicallyUtf8(vault_path, encrypted.envelope)) {
      last_status_ = MakeStatus(
          SyncState::kIoError,
          "Could not write the encrypted vault to the sync folder.");
      last_status_.concurrent_retries = concurrent_retries;
      return last_status_;
    }

    const std::string new_hash = ComputeSha256Hex(encrypted.envelope);

    local_doc_ = std::move(read.merged_doc);
    audit_.last_sync_time_ms = now_ms;
    audit_.last_remote_hash = new_hash;
    ++audit_.sync_count;
    audit_.last_conflicts_resolved = read.merge_stats.conflicts_resolved;
    audit_.total_conflicts_resolved += read.merge_stats.conflicts_resolved;
    audit_.last_tombstones_applied = read.merge_stats.tombstones_applied;
    audit_.total_tombstones_applied += read.merge_stats.tombstones_applied;
    audit_.last_merged_items = read.merged_items;
    if (read.recovered_from_backup) {
      ++audit_.backup_recovery_count;
    }
    audit_.concurrent_retry_count += concurrent_retries;
    PersistLocalStateIfConfigured();

    SyncState final_state = SyncState::kSynced;
    std::string final_msg =
        "Bookmarks, settings, and filter rules are up to date.";
    if (read.recovered_from_backup) {
      final_state = SyncState::kRecoveredFromBackup;
      final_msg =
          "Recovered from the backup vault after the main vault could not be "
          "read.";
    } else if (read.remote_changed_local) {
      final_state = SyncState::kMergedRemoteChanges;
      final_msg = "Merged updates from your sync folder.";
    }

    SyncStatus ok = MakeStatus(final_state, std::move(final_msg));
    ok.remote_changed_local = read.remote_changed_local;
    ok.wrote_remote_vault = true;
    ok.recovered_from_backup = read.recovered_from_backup;
    ok.conflicts_resolved = read.merge_stats.conflicts_resolved;
    ok.tombstones_applied = read.merge_stats.tombstones_applied;
    ok.merged_items = read.merged_items;
    ok.concurrent_retries = concurrent_retries;
    ok.local_live_bookmarks = read.merge_stats.local_live_bookmarks;
    ok.merged_live_bookmarks = read.merge_stats.merged_live_bookmarks;
    ok.local_live_settings = read.merge_stats.local_live_settings;
    ok.merged_live_settings = read.merge_stats.merged_live_settings;
    ok.local_live_rules = read.merge_stats.local_live_rules;
    ok.merged_live_rules = read.merge_stats.merged_live_rules;
    ok.local_live_device_tab_sets =
        read.merge_stats.local_live_device_tab_sets;
    ok.merged_live_device_tab_sets =
        read.merge_stats.merged_live_device_tab_sets;
    last_status_ = ok;
    return last_status_;
  }

  audit_.concurrent_retry_count += concurrent_retries;
  last_status_ = MakeStatus(
      SyncState::kIoError,
      "The sync folder changed repeatedly while saving. Try syncing again.");
  last_status_.concurrent_retries = concurrent_retries;
  return last_status_;
}

SyncStatus FolderSyncEngine::RotatePassphrase(std::string_view new_passphrase) {
  if (sync_folder_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kDisabled,
        "Folder sync is turned off. Pick a sync folder to begin.");
    return last_status_;
  }
  if (passphrase_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kLocked,
        "Folder sync is locked. Enter your sync passphrase to unlock.");
    return last_status_;
  }
  std::string current_copy = passphrase_;
  SyncStatus status = RotatePassphrase(current_copy, new_passphrase);
  CleanseString(&current_copy);
  return status;
}

SyncStatus FolderSyncEngine::RotatePassphrase(
    std::string_view current_passphrase,
    std::string_view new_passphrase) {
  if (sync_folder_.empty()) {
    last_status_ = MakeStatus(
        SyncState::kDisabled,
        "Folder sync is turned off. Pick a sync folder to begin.");
    return last_status_;
  }
  if (current_passphrase.empty()) {
    last_status_ = MakeStatus(
        SyncState::kLocked,
        "Folder sync is locked. Enter your current sync passphrase first.");
    return last_status_;
  }
  if (new_passphrase.empty() || new_passphrase.size() > kMaxPassphraseBytes) {
    last_status_ = MakeStatus(
        SyncState::kIoError,
        "The new sync passphrase cannot be empty or exceed the maximum length.");
    return last_status_;
  }
  if (!passphrase_.empty() &&
      !ConstantTimeEquals(current_passphrase, passphrase_)) {
    last_status_ = MakeStatus(
        SyncState::kWrongPassphrase,
        "That passphrase did not unlock the sync vault. Your vault file was "
        "not changed.");
    return last_status_;
  }
  if (!DirectoryExistsUtf8(sync_folder_)) {
    last_status_ = MakeStatus(
        SyncState::kIoError,
        "The sync folder could not be found.");
    return last_status_;
  }

  const std::string vault_path = VaultFilePath();
  const std::string bak_path = BackupFilePath();
  size_t concurrent_retries = 0;

  for (size_t attempt = 0; attempt <= options_.max_conflict_retries;
       ++attempt) {
    RemoteReadOutcome read =
        ReadAndMergeRemote(current_passphrase, /*force_allow_wipe=*/false);
    if (!read.ok) {
      SyncStatus err = MakeStatus(read.error_state, read.error_message);
      err.concurrent_retries = concurrent_retries;
      err.wipe_guard_triggered = read.merge_stats.wipe_guard_triggered;
      last_status_ = err;
      return last_status_;
    }

    const int64_t now_ms = NowMs();

    // Prepare fresh backup envelope encrypted under the new passphrase (with
    // its own fresh random salt and nonce) so the rolling backup remains
    // recoverable under the new passphrase and zero ciphertext under the old
    // passphrase lingers in the shared folder.
    std::optional<std::vector<uint8_t>> new_bak_envelope;
    if (read.pre_fp.exists || read.has_remote) {
      const SyncDocument& pre_rotation_doc =
          read.pre_primary_valid ? read.remote_snapshot : read.merged_doc;
      std::string bak_payload = SerializeSnapshot(pre_rotation_doc);
      EncryptResult bak_enc =
          EncryptSnapshot(bak_payload, new_passphrase, options_.encrypt_options,
                          kSyncVaultContextAad);
      CleanseString(&bak_payload);
      if (!bak_enc.ok()) {
        last_status_ = MakeStatus(
            SyncState::kIoError,
            "Could not encrypt the backup vault with the new passphrase.");
        last_status_.concurrent_retries = concurrent_retries;
        return last_status_;
      }
      new_bak_envelope = std::move(bak_enc.envelope);
    }

    read.merged_doc.origin_device_id = audit_.device_id;
    read.merged_doc.updated_at_ms =
        std::max(read.merged_doc.updated_at_ms, now_ms);
    ++read.merged_doc.snapshot_revision;

    std::string primary_payload = SerializeSnapshot(read.merged_doc);
    EncryptResult primary_enc =
        EncryptSnapshot(primary_payload, new_passphrase,
                        options_.encrypt_options, kSyncVaultContextAad);
    CleanseString(&primary_payload);
    if (!primary_enc.ok()) {
      last_status_ = MakeStatus(
          SyncState::kIoError,
          "Could not encrypt the sync vault with the new passphrase.");
      last_status_.concurrent_retries = concurrent_retries;
      return last_status_;
    }

    if (before_write_hook_) {
      before_write_hook_(attempt);
    }

    FileFingerprint current_fp;
    if (!InspectFingerprint(vault_path, &current_fp)) {
      last_status_ = MakeStatus(
          SyncState::kIoError,
          "Could not verify the sync vault before rotating the passphrase.");
      last_status_.concurrent_retries = concurrent_retries;
      return last_status_;
    }
    if (current_fp != read.pre_fp) {
      ++concurrent_retries;
      continue;
    }

    if (new_bak_envelope) {
      if (!WriteFileAtomicallyUtf8(bak_path, *new_bak_envelope)) {
        last_status_ = MakeStatus(
            SyncState::kIoError,
            "Could not write the backup vault during passphrase rotation.");
        last_status_.concurrent_retries = concurrent_retries;
        return last_status_;
      }
    }

    if (!WriteFileAtomicallyUtf8(vault_path, primary_enc.envelope)) {
      last_status_ = MakeStatus(
          SyncState::kIoError,
          "Could not write the rotated sync vault to the folder.");
      last_status_.concurrent_retries = concurrent_retries;
      return last_status_;
    }

    const std::string new_hash = ComputeSha256Hex(primary_enc.envelope);

    CleanseString(&passphrase_);
    passphrase_.assign(new_passphrase);
    local_doc_ = std::move(read.merged_doc);
    audit_.last_sync_time_ms = now_ms;
    audit_.last_remote_hash = new_hash;
    ++audit_.sync_count;
    audit_.last_conflicts_resolved = read.merge_stats.conflicts_resolved;
    audit_.total_conflicts_resolved += read.merge_stats.conflicts_resolved;
    audit_.last_tombstones_applied = read.merge_stats.tombstones_applied;
    audit_.total_tombstones_applied += read.merge_stats.tombstones_applied;
    audit_.last_merged_items = read.merged_items;
    audit_.concurrent_retry_count += concurrent_retries;
    PersistLocalStateIfConfigured();

    SyncStatus ok = MakeStatus(
        SyncState::kSynced,
        "Sync passphrase updated and vault re-encrypted.");
    ok.remote_changed_local = read.remote_changed_local;
    ok.wrote_remote_vault = true;
    ok.recovered_from_backup = read.recovered_from_backup;
    ok.conflicts_resolved = read.merge_stats.conflicts_resolved;
    ok.tombstones_applied = read.merge_stats.tombstones_applied;
    ok.merged_items = read.merged_items;
    ok.concurrent_retries = concurrent_retries;
    last_status_ = ok;
    return last_status_;
  }

  audit_.concurrent_retry_count += concurrent_retries;
  last_status_ = MakeStatus(
      SyncState::kIoError,
      "The sync folder changed repeatedly during passphrase rotation. Try "
      "again.");
  last_status_.concurrent_retries = concurrent_retries;
  return last_status_;
}

void FolderSyncEngine::SetLocalStatePath(std::string_view state_path_utf8) {
  if (state_path_utf8.find('\0') != std::string_view::npos) {
    return;
  }
  options_.local_state_path_utf8.assign(state_path_utf8);
}

bool FolderSyncEngine::SaveLocalState(std::string_view state_path_utf8) const {
  if (state_path_utf8.empty()) {
    return false;
  }
  // Never includes passphrase or any secret material.
  std::string out;
  out.reserve(512);
  out.append("{\"state_version\":");
  out.append(std::to_string(kLocalStateVersion));
  out.append(",\"device_id\":");
  AppendEscapedJsonString(audit_.device_id, &out);
  out.append(",\"last_sync_time_ms\":");
  out.append(std::to_string(audit_.last_sync_time_ms));
  out.append(",\"last_remote_hash\":");
  AppendEscapedJsonString(audit_.last_remote_hash, &out);
  out.append(",\"sync_count\":");
  out.append(std::to_string(audit_.sync_count));
  out.append(",\"total_conflicts_resolved\":");
  out.append(std::to_string(audit_.total_conflicts_resolved));
  out.append(",\"total_tombstones_applied\":");
  out.append(std::to_string(audit_.total_tombstones_applied));
  out.append(",\"backup_recovery_count\":");
  out.append(std::to_string(audit_.backup_recovery_count));
  out.append(",\"concurrent_retry_count\":");
  out.append(std::to_string(audit_.concurrent_retry_count));
  out.append(",\"document\":");
  out.append(SerializeSnapshot(local_doc_));
  out.push_back('}');

  const std::span<const uint8_t> bytes(
      reinterpret_cast<const uint8_t*>(out.data()), out.size());
  return WriteFileAtomicallyUtf8(state_path_utf8, bytes);
}

bool FolderSyncEngine::LoadLocalState(std::string_view state_path_utf8) {
  if (state_path_utf8.empty()) {
    return false;
  }
  std::vector<uint8_t> raw;
  if (!ReadFileBoundedUtf8(state_path_utf8, kMaxLocalStateBytes, &raw) ||
      raw.empty()) {
    return false;
  }
  const std::string_view text(reinterpret_cast<const char*>(raw.data()),
                              raw.size());
  size_t pos = 0;
  SkipWs(text, &pos);
  if (pos >= text.size() || text[pos] != '{') {
    return false;
  }
  ++pos;

  uint64_t state_version = 0;
  SyncAuditMetadata loaded_audit;
  SyncDocument loaded_doc;
  bool saw_version = false;
  bool saw_doc = false;

  while (pos < text.size()) {
    SkipWs(text, &pos);
    if (pos < text.size() && text[pos] == '}') {
      ++pos;
      break;
    }
    std::string key;
    if (!ParseSimpleJsonString(text, &pos, &key)) {
      return false;
    }
    SkipWs(text, &pos);
    if (pos >= text.size() || text[pos] != ':') {
      return false;
    }
    ++pos;
    SkipWs(text, &pos);

    if (key == "state_version") {
      if (!ParseUint64Token(text, &pos, &state_version)) {
        return false;
      }
      saw_version = true;
    } else if (key == "device_id") {
      if (!ParseSimpleJsonString(text, &pos, &loaded_audit.device_id)) {
        return false;
      }
    } else if (key == "last_sync_time_ms") {
      if (!ParseInt64Token(text, &pos, &loaded_audit.last_sync_time_ms)) {
        return false;
      }
    } else if (key == "last_remote_hash") {
      if (!ParseSimpleJsonString(text, &pos, &loaded_audit.last_remote_hash)) {
        return false;
      }
    } else if (key == "sync_count") {
      if (!ParseUint64Token(text, &pos, &loaded_audit.sync_count)) {
        return false;
      }
    } else if (key == "total_conflicts_resolved") {
      uint64_t v = 0;
      if (!ParseUint64Token(text, &pos, &v)) {
        return false;
      }
      loaded_audit.total_conflicts_resolved = static_cast<size_t>(v);
    } else if (key == "total_tombstones_applied") {
      uint64_t v = 0;
      if (!ParseUint64Token(text, &pos, &v)) {
        return false;
      }
      loaded_audit.total_tombstones_applied = static_cast<size_t>(v);
    } else if (key == "backup_recovery_count") {
      uint64_t v = 0;
      if (!ParseUint64Token(text, &pos, &v)) {
        return false;
      }
      loaded_audit.backup_recovery_count = static_cast<size_t>(v);
    } else if (key == "concurrent_retry_count") {
      uint64_t v = 0;
      if (!ParseUint64Token(text, &pos, &v)) {
        return false;
      }
      loaded_audit.concurrent_retry_count = static_cast<size_t>(v);
    } else if (key == "document") {
      std::string_view doc_slice;
      if (!ExtractBalancedJsonObject(text, &pos, &doc_slice)) {
        return false;
      }
      ParseResult parsed = ParseSnapshot(doc_slice);
      if (!parsed.ok()) {
        return false;
      }
      loaded_doc = std::move(parsed.snapshot);
      saw_doc = true;
    } else {
      return false;
    }

    SkipWs(text, &pos);
    if (pos < text.size() && text[pos] == ',') {
      ++pos;
      continue;
    }
    if (pos < text.size() && text[pos] == '}') {
      ++pos;
      break;
    }
    return false;
  }

  if (!saw_version || state_version != kLocalStateVersion || !saw_doc ||
      !IsValidDeviceId(loaded_audit.device_id)) {
    return false;
  }

  audit_ = std::move(loaded_audit);
  local_doc_ = std::move(loaded_doc);
  return true;
}

void FolderSyncEngine::PersistLocalStateIfConfigured() const {
  if (!options_.local_state_path_utf8.empty()) {
    SaveLocalState(options_.local_state_path_utf8);
  }
}

#if !defined(BORING_FOLDER_SYNC_STANDALONE)

// --- FolderSyncService (Chromium BrowserContext / BookmarkModel / Prefs) ----

FolderSyncService::ScopedSecretString::ScopedSecretString(std::string_view v)
    : value(v) {}

FolderSyncService::ScopedSecretString::ScopedSecretString(
    ScopedSecretString&& other) noexcept
    : value(std::move(other.value)) {
  CleanseString(&other.value);
}

FolderSyncService::ScopedSecretString&
FolderSyncService::ScopedSecretString::operator=(
    ScopedSecretString&& other) noexcept {
  if (this != &other) {
    CleanseString(&value);
    value = std::move(other.value);
    CleanseString(&other.value);
  }
  return *this;
}

FolderSyncService::ScopedSecretString::~ScopedSecretString() {
  CleanseString(&value);
}

namespace {

constexpr char kSyncStartScheduledKey[] = "boring-folder-sync-start-scheduled";

struct SyncStartScheduledSentinel : public base::SupportsUserData::Data {};

bool IsFolderSyncEnabledInPrefs(const PrefService* prefs) {
  return prefs &&
         prefs->FindPreference(boring::prefs::kBoringFolderSyncEnabled) &&
         prefs->GetBoolean(boring::prefs::kBoringFolderSyncEnabled);
}

}  // namespace

// static
void FolderSyncService::Start(Profile* profile) {
  if (!profile || profile->IsOffTheRecord() || !profile->GetPrefs() ||
      profile->GetUserData(kSyncServiceUserDataKey) ||
      profile->GetUserData(kSyncStartScheduledKey)) {
    return;
  }
  // Never force BookmarkModelFactory, pref observers, or background local
  // state disk I/O during startup when encrypted folder sync is disabled.
  if (!IsFolderSyncEnabledInPrefs(profile->GetPrefs())) {
    return;
  }
  profile->SetUserData(kSyncStartScheduledKey,
                       std::make_unique<SyncStartScheduledSentinel>());
  content::GetUIThreadTaskRunner({base::TaskPriority::BEST_EFFORT})
      ->PostTask(FROM_HERE,
                 base::BindOnce(
                     [](base::WeakPtr<Profile> weak_profile) {
                       if (!weak_profile || weak_profile->IsOffTheRecord() ||
                           !weak_profile->GetPrefs()) {
                         return;
                       }
                       weak_profile->RemoveUserData(kSyncStartScheduledKey);
                       if (weak_profile->GetUserData(kSyncServiceUserDataKey) ||
                           !IsFolderSyncEnabledInPrefs(
                               weak_profile->GetPrefs())) {
                         return;
                       }
                       FolderSyncService::Get(weak_profile.get());
                     },
                     profile->GetWeakPtr()));
}

// static
FolderSyncService* FolderSyncService::Get(Profile* profile) {
  if (!profile || profile->IsOffTheRecord() || !profile->GetPrefs()) {
    return nullptr;
  }
  if (auto* existing = GetForBrowserContext(profile)) {
    return existing;
  }
  // Lazily create on explicit caller demand (e.g. Protection Sync UI) even
  // when eager startup was skipped or is still queued on BEST_EFFORT.
  bookmarks::BookmarkModel* model =
      BookmarkModelFactory::GetForBrowserContext(profile);
  auto service = base::WrapUnique(
      new FolderSyncService(profile, profile->GetPrefs(), model));
  FolderSyncService* raw = service.get();
  profile->SetUserData(kSyncServiceUserDataKey, std::move(service));
  profile->RemoveUserData(kSyncStartScheduledKey);
  raw->Init();
  return raw;
}

// static
FolderSyncService* FolderSyncService::GetForBrowserContext(
    content::BrowserContext* browser_context) {
  return browser_context
             ? static_cast<FolderSyncService*>(
                   browser_context->GetUserData(kSyncServiceUserDataKey))
             : nullptr;
}

FolderSyncService::FolderSyncService(content::BrowserContext* browser_context,
                                     PrefService* prefs,
                                     bookmarks::BookmarkModel* bookmark_model)
    : browser_context_(browser_context),
      prefs_(prefs),
      bookmark_model_(bookmark_model),
      io_task_runner_(base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
           base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN})),
      engine_(nullptr, base::OnTaskRunnerDeleter(io_task_runner_)) {
  // Create engine without blocking file I/O on the UI thread; load persisted
  // device_id and tombstones asynchronously in Init() on io_task_runner_.
  engine_.reset(new FolderSyncEngine(FolderSyncOptions{}));
  last_status_.state = SyncState::kDisabled;
  last_status_.message =
      "Folder sync is turned off. Pick a sync folder to begin.";
}

FolderSyncService::~FolderSyncService() {
  debounce_timer_.Stop();
  poll_timer_.Stop();
}

void FolderSyncService::Init() {
  if (browser_context_ && !browser_context_->GetPath().empty()) {
    const std::string state_path =
        browser_context_->GetPath()
            .AppendASCII(kSyncLocalStateFileName)
            .AsUTF8Unsafe();
    io_task_runner_->PostTaskAndReplyWithResult(
        FROM_HERE,
        base::BindOnce(
            [](FolderSyncEngine* engine, std::string path) {
              engine->SetLocalStatePath(path);
              engine->LoadLocalState(path);
              LocalStateLoadReply reply;
              reply.audit = engine->audit();
              reply.remote_device_tabs = engine->GetRemoteDeviceTabs();
              return reply;
            },
            base::Unretained(engine_.get()), state_path),
        base::BindOnce(&FolderSyncService::OnLocalStateLoaded,
                       weak_factory_.GetWeakPtr()));
  }
  if (prefs_) {
    if (prefs_->FindPreference(boring::prefs::kBoringFolderSyncAutoSync)) {
      auto_sync_enabled_ =
          prefs_->GetBoolean(boring::prefs::kBoringFolderSyncAutoSync);
    }
    pref_registrar_.Init(prefs_);
    if (prefs_->FindPreference(boring::prefs::kBoringFolderSyncAutoSync)) {
      pref_registrar_.Add(
          boring::prefs::kBoringFolderSyncAutoSync,
          base::BindRepeating(&FolderSyncService::OnAutoSyncPrefChanged,
                              base::Unretained(this)));
    }
    for (const std::string& name : SettingNames()) {
      pref_registrar_.Add(
          name, base::BindRepeating(&FolderSyncService::OnLocalPrefChanged,
                                    base::Unretained(this)));
    }
  }
  if (bookmark_model_) {
    bookmark_observation_.Observe(bookmark_model_);
  }
}

void FolderSyncService::OnLocalStateLoaded(LocalStateLoadReply loaded) {
  bool changed = false;
  if (last_status_.audit.sync_count == 0) {
    last_status_.audit = std::move(loaded.audit);
    changed = true;
  }
  if (unlocked_ && !sync_dir_.empty() && remote_device_tabs_.empty() &&
      !loaded.remote_device_tabs.empty()) {
    remote_device_tabs_ = std::move(loaded.remote_device_tabs);
    changed = true;
  }
  if (changed) {
    Notify();
  }
}

void FolderSyncService::ReloadStateFromDiskAfterExternalMerge() {
  if (!browser_context_ || browser_context_->GetPath().empty() ||
      !io_task_runner_ || !engine_) {
    return;
  }
  const std::string state_path =
      browser_context_->GetPath()
          .AppendASCII(kSyncLocalStateFileName)
          .AsUTF8Unsafe();
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(
          [](FolderSyncEngine* engine, std::string path) {
            engine->SetLocalStatePath(path);
            engine->LoadLocalState(path);
            LocalStateLoadReply reply;
            reply.audit = engine->audit();
            reply.remote_device_tabs = engine->GetRemoteDeviceTabs();
            return reply;
          },
          base::Unretained(engine_.get()), state_path),
      base::BindOnce(&FolderSyncService::OnExternalStateReloaded,
                     weak_factory_.GetWeakPtr()));
}

void FolderSyncService::OnExternalStateReloaded(LocalStateLoadReply loaded) {
  last_status_.audit = std::move(loaded.audit);
  if (unlocked_ && !sync_dir_.empty()) {
    remote_device_tabs_ = std::move(loaded.remote_device_tabs);
  }
  Notify();
}

base::DictValue FolderSyncService::UiState() const {
  base::DictValue state;
  state.Set("available", true);
  state.Set("dir", sync_dir_.AsUTF8Unsafe());
  state.Set("enabled", !sync_dir_.empty());
  state.Set("autoSync", auto_sync_enabled_);
  state.Set("unlocked", unlocked_);
  state.Set("syncing", syncing_);
  state.Set("state", SyncStateToString(last_status_.state));
  state.Set("message", last_status_.message);
  state.Set("deviceId", last_status_.audit.device_id);
  state.Set("lastSyncTimeMs",
            static_cast<double>(last_status_.audit.last_sync_time_ms));
  state.Set("lastRemoteHash", last_status_.audit.last_remote_hash);
  state.Set("syncCount", static_cast<double>(last_status_.audit.sync_count));
  state.Set("conflictsResolved",
            static_cast<int>(last_status_.conflicts_resolved));
  state.Set("tombstonesApplied",
            static_cast<int>(last_status_.tombstones_applied));
  state.Set("mergedItems", static_cast<int>(last_status_.merged_items));
  state.Set("wipeGuardTriggered", last_status_.wipe_guard_triggered);
  state.Set("recoveredFromBackup", last_status_.recovered_from_backup);
  size_t remote_devices = 0;
  size_t remote_tabs = 0;
  if (unlocked_ && !sync_dir_.empty()) {
    remote_devices = remote_device_tabs_.size();
    for (const DeviceTabSet& dev : remote_device_tabs_) {
      remote_tabs += dev.tabs.size();
    }
  }
  state.Set("remoteDeviceCount", static_cast<int>(remote_devices));
  state.Set("remoteTabCount", static_cast<int>(remote_tabs));
  return state;
}

base::CallbackListSubscription FolderSyncService::Subscribe(
    base::RepeatingClosure callback) {
  return changed_.Add(std::move(callback));
}

base::FilePath FolderSyncService::SyncDir() const {
  return sync_dir_;
}

void FolderSyncService::SetSyncDir(const base::FilePath& dir) {
  debounce_timer_.Stop();
  poll_timer_.Stop();
  sync_again_ = false;
  sync_again_force_wipe_ = false;
  sync_dir_ = dir;

  const std::string utf8 = dir.AsUTF8Unsafe();
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](FolderSyncEngine* engine, std::string path) {
            engine->SetSyncFolder(path);
          },
          base::Unretained(engine_.get()), utf8));

  if (sync_dir_.empty()) {
    remote_device_tabs_.clear();
    last_status_.state = SyncState::kDisabled;
    last_status_.message =
        "Folder sync is turned off. Pick a sync folder to begin.";
  } else if (!unlocked_) {
    remote_device_tabs_.clear();
    last_status_.state = SyncState::kLocked;
    last_status_.message =
        "Folder sync is locked. Enter your sync passphrase to unlock.";
  } else {
    last_status_.state = SyncState::kSynced;
    last_status_.message = "Sync folder selected and ready to sync.";
    if (auto_sync_enabled_) {
      poll_timer_.Start(FROM_HERE, kSyncPollInterval,
                        base::BindRepeating(&FolderSyncService::OnPollTimer,
                                            base::Unretained(this)));
      ScheduleSync(kSyncDebounce);
    }
  }
  Notify();
}

void FolderSyncService::SetAutoSyncEnabled(bool enabled) {
  if (auto_sync_enabled_ == enabled) {
    return;
  }
  auto_sync_enabled_ = enabled;
  if (!auto_sync_enabled_) {
    debounce_timer_.Stop();
    poll_timer_.Stop();
    sync_again_ = false;
    sync_again_force_wipe_ = false;
  } else if (!sync_dir_.empty() && unlocked_ && !poll_timer_.IsRunning()) {
    poll_timer_.Start(FROM_HERE, kSyncPollInterval,
                      base::BindRepeating(&FolderSyncService::OnPollTimer,
                                          base::Unretained(this)));
  }
  Notify();
}

bool FolderSyncService::SetPassphrase(std::string_view passphrase) {
  if (passphrase.empty() || passphrase.size() > kMaxPassphraseBytes) {
    return false;
  }
  unlocked_ = true;
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](FolderSyncEngine* engine, ScopedSecretString secret) {
            engine->SetPassphrase(secret.value);
          },
          base::Unretained(engine_.get()), ScopedSecretString(passphrase)));

  if (!sync_dir_.empty()) {
    last_status_.state = SyncState::kSynced;
    last_status_.message = "Sync passphrase unlocked. Ready to sync.";
    if (auto_sync_enabled_ && !poll_timer_.IsRunning()) {
      poll_timer_.Start(FROM_HERE, kSyncPollInterval,
                        base::BindRepeating(&FolderSyncService::OnPollTimer,
                                            base::Unretained(this)));
    }
  }
  Notify();
  return true;
}

void FolderSyncService::Lock() {
  unlocked_ = false;
  sync_again_ = false;
  sync_again_force_wipe_ = false;
  remote_device_tabs_.clear();
  debounce_timer_.Stop();
  poll_timer_.Stop();
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&FolderSyncEngine::Lock, base::Unretained(engine_.get())));
  last_status_.state =
      sync_dir_.empty() ? SyncState::kDisabled : SyncState::kLocked;
  last_status_.message =
      sync_dir_.empty()
          ? "Folder sync is turned off. Pick a sync folder to begin."
          : "Folder sync is locked. Enter your sync passphrase to unlock.";
  Notify();
}

void FolderSyncService::RotatePassphrase(
    std::string_view new_passphrase,
    base::OnceCallback<void(SyncStatus)> callback) {
  if (sync_dir_.empty()) {
    SyncStatus s = last_status_;
    s.state = SyncState::kDisabled;
    s.message = "Folder sync is turned off. Pick a sync folder to begin.";
    last_status_ = s;
    Notify();
    if (callback) {
      std::move(callback).Run(s);
    }
    return;
  }
  if (!unlocked_) {
    SyncStatus s = last_status_;
    s.state = SyncState::kLocked;
    s.message =
        "Folder sync is locked. Enter your sync passphrase to unlock.";
    last_status_ = s;
    Notify();
    if (callback) {
      std::move(callback).Run(s);
    }
    return;
  }
  if (new_passphrase.empty() || new_passphrase.size() > kMaxPassphraseBytes) {
    SyncStatus s = last_status_;
    s.state = SyncState::kIoError;
    s.message =
        "The new sync passphrase cannot be empty or exceed the maximum length.";
    last_status_ = s;
    Notify();
    if (callback) {
      std::move(callback).Run(s);
    }
    return;
  }

  if (syncing_) {
    SyncStatus s = last_status_;
    s.state = SyncState::kIoError;
    s.message = "Another sync is currently in progress. Try again in a moment.";
    if (callback) {
      std::move(callback).Run(s);
    }
    return;
  }

  syncing_ = true;
  Notify();

  const base::FilePath requested_dir = sync_dir_;
  LocalBrowserSnapshot local = CaptureLocalBrowserSnapshot();
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&FolderSyncService::RunRotateOnIoSequence,
                     base::Unretained(engine_.get()), std::move(local),
                     ScopedSecretString(new_passphrase)),
      base::BindOnce(&FolderSyncService::OnRotatePassphraseDone,
                     weak_factory_.GetWeakPtr(), requested_dir,
                     std::move(callback)));
}

void FolderSyncService::SyncNow(bool force_allow_wipe,
                                base::OnceCallback<void(SyncStatus)> callback) {
  if (sync_dir_.empty()) {
    SyncStatus s = last_status_;
    s.state = SyncState::kDisabled;
    s.message = "Folder sync is turned off. Pick a sync folder to begin.";
    last_status_ = s;
    Notify();
    if (callback) {
      std::move(callback).Run(s);
    }
    return;
  }
  if (!unlocked_) {
    SyncStatus s = last_status_;
    s.state = SyncState::kLocked;
    s.message =
        "Folder sync is locked. Enter your sync passphrase to unlock.";
    last_status_ = s;
    Notify();
    if (callback) {
      std::move(callback).Run(s);
    }
    return;
  }
  if (syncing_) {
    sync_again_ = true;
    sync_again_force_wipe_ = sync_again_force_wipe_ || force_allow_wipe;
    if (callback) {
      std::move(callback).Run(last_status_);
    }
    return;
  }

  syncing_ = true;
  Notify();

  const base::FilePath requested_dir = sync_dir_;
  LocalBrowserSnapshot local = CaptureLocalBrowserSnapshot();
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&FolderSyncService::RunSyncOnIoSequence,
                     base::Unretained(engine_.get()), std::move(local),
                     force_allow_wipe),
      base::BindOnce(&FolderSyncService::OnSyncCycleDone,
                     weak_factory_.GetWeakPtr(), requested_dir,
                     std::move(callback)));
}

void FolderSyncService::SetLocalOpenTabs(std::vector<SyncOpenTab> tabs,
                                         std::string_view device_label) {
  if (browser_context_ && browser_context_->IsOffTheRecord()) {
    return;
  }
  std::vector<SyncOpenTab> clean_tabs = SanitizeSyncOpenTabs(tabs);
  std::string clean_label =
      SanitizeSyncedTabText(device_label, kMaxDeviceLabelBytes);
  if (clean_label.empty() && !local_device_label_.empty()) {
    clean_label = local_device_label_;
  }
  if (has_local_open_tabs_ && clean_tabs == local_open_tabs_ &&
      clean_label == local_device_label_) {
    return;
  }
  has_local_open_tabs_ = true;
  local_open_tabs_ = std::move(clean_tabs);
  local_device_label_ = std::move(clean_label);

  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](FolderSyncEngine* engine, std::vector<SyncOpenTab> sanitized_tabs,
             std::string label) {
            engine->SetLocalOpenTabs(sanitized_tabs, label);
          },
          base::Unretained(engine_.get()), local_open_tabs_,
          local_device_label_));
  ScheduleSync(kSyncDebounce);
}

void FolderSyncService::ClearLocalOpenTabs() {
  if (browser_context_ && browser_context_->IsOffTheRecord()) {
    return;
  }
  has_local_open_tabs_ = false;
  local_open_tabs_.clear();
  io_task_runner_->PostTask(
      FROM_HERE, base::BindOnce(
                     [](FolderSyncEngine* engine) {
                       engine->ClearLocalOpenTabs();
                     },
                     base::Unretained(engine_.get())));
  ScheduleSync(kSyncDebounce);
}

std::vector<DeviceTabSet> FolderSyncService::GetRemoteDeviceTabs() const {
  if (!unlocked_ || sync_dir_.empty()) {
    return {};
  }
  return remote_device_tabs_;
}

void FolderSyncService::Notify() {
  changed_.Notify();
}

void FolderSyncService::ScheduleSync(base::TimeDelta delay) {
  if (!auto_sync_enabled_ || sync_dir_.empty() || !unlocked_ ||
      applying_remote_changes_) {
    return;
  }
  debounce_timer_.Start(
      FROM_HERE, delay,
      base::BindOnce(&FolderSyncService::SyncNow, base::Unretained(this),
                     /*force_allow_wipe=*/false,
                     base::OnceCallback<void(SyncStatus)>()));
}

void FolderSyncService::OnAutoSyncPrefChanged() {
  if (prefs_ &&
      prefs_->FindPreference(boring::prefs::kBoringFolderSyncAutoSync)) {
    SetAutoSyncEnabled(
        prefs_->GetBoolean(boring::prefs::kBoringFolderSyncAutoSync));
  }
}

void FolderSyncService::OnLocalPrefChanged() {
  if (applying_remote_changes_) {
    return;
  }
  ScheduleSync(kSyncDebounce);
}

void FolderSyncService::OnPollTimer() {
  if (auto_sync_enabled_ && !sync_dir_.empty() && unlocked_ && !syncing_) {
    SyncNow(/*force_allow_wipe=*/false);
  }
}

void FolderSyncService::BookmarkModelChanged() {
  if (applying_remote_changes_) {
    return;
  }
  ScheduleSync(kSyncDebounce);
}

void FolderSyncService::BookmarkModelBeingDeleted() {
  bookmark_observation_.Reset();
  bookmark_model_ = nullptr;
}

FolderSyncService::LocalBrowserSnapshot
FolderSyncService::CaptureLocalBrowserSnapshot() const {
  LocalBrowserSnapshot snap;

  if (bookmark_model_ && bookmark_model_->loaded()) {
    snap.bookmarks_loaded = true;
    auto collect_tree = [&](auto&& self,
                            const bookmarks::BookmarkNode* folder) -> void {
      if (!folder) {
        return;
      }
      int64_t pos = 0;
      for (const auto& child : folder->children()) {
        if (child->is_url()) {
          if (child->url().is_valid() && child->url().SchemeIsHTTPOrHTTPS()) {
            LocalBookmarkRecord rec;
            rec.id = child->uuid().AsLowercaseString();
            rec.url = child->url().spec();
            rec.title = base::UTF16ToUTF8(child->GetTitle());
            rec.folder_path = FolderPathForParent(folder);
            rec.position = pos;
            snap.bookmarks.push_back(std::move(rec));
          }
          ++pos;
        } else if (child->is_folder()) {
          self(self, child.get());
        }
      }
    };
    collect_tree(collect_tree, bookmark_model_->bookmark_bar_node());
    collect_tree(collect_tree, bookmark_model_->other_node());
    collect_tree(collect_tree, bookmark_model_->mobile_node());
  }

  if (prefs_) {
    for (const std::string& name : SettingNames()) {
      if (name == boring::prefs::kBoringCustomRules) {
        const std::string& text = prefs_->GetString(name);
        size_t start = 0;
        while (start <= text.size()) {
          size_t end = text.find('\n', start);
          if (end == std::string::npos) {
            end = text.size();
          }
          std::string line = TrimRuleLine(
              std::string_view(text).substr(start, end - start));
          if (!line.empty() && line.size() <= 4096) {
            const std::string rid = StableRuleId(line);
            snap.custom_rules[rid] = std::move(line);
          }
          if (end == text.size()) {
            break;
          }
          start = end + 1;
        }
        continue;
      }
      if (IsBlockedSensitiveSettingKey(name)) {
        continue;
      }
      const base::Value* val = prefs_->GetUserPrefValue(name);
      if (val) {
        std::optional<std::string> json = base::WriteJson(*val);
        if (json) {
          snap.settings_json[name] = std::move(*json);
        }
      }
    }
  }

  return snap;
}

// static
void FolderSyncService::ReconcileLocalSnapshotIntoEngine(
    const LocalBrowserSnapshot& local,
    FolderSyncEngine* engine) {
  const SyncDocument& cur = engine->local_document();

  if (local.bookmarks_loaded) {
    std::set<std::string> live_ids;
    for (const LocalBookmarkRecord& rec : local.bookmarks) {
      live_ids.insert(rec.id);
      auto it = cur.bookmarks.find(rec.id);
      const bool needs_upsert =
          it == cur.bookmarks.end() || it->second.deleted ||
          it->second.url != rec.url || it->second.title != rec.title ||
          it->second.folder_path != rec.folder_path ||
          it->second.position != rec.position;
      if (needs_upsert) {
        engine->UpsertBookmark(rec.id, rec.url, rec.title, rec.folder_path,
                               rec.position);
      }
    }
    std::vector<std::string> removed_ids;
    for (const auto& [id, item] : cur.bookmarks) {
      if (!item.deleted && live_ids.find(id) == live_ids.end()) {
        removed_ids.push_back(id);
      }
    }
    for (const std::string& id : removed_ids) {
      engine->DeleteBookmark(id);
    }
  }

  // Non-sensitive allowlisted settings.
  for (const auto& [key, json_val] : local.settings_json) {
    auto it = cur.settings.find(key);
    const bool needs_upsert = it == cur.settings.end() || it->second.deleted ||
                              it->second.value_json != json_val;
    if (needs_upsert) {
      engine->UpsertSetting(key, json_val);
    }
  }
  {
    std::vector<std::string> removed_keys;
    for (const auto& [key, item] : cur.settings) {
      if (!item.deleted &&
          local.settings_json.find(key) == local.settings_json.end()) {
        removed_keys.push_back(key);
      }
    }
    for (const std::string& key : removed_keys) {
      engine->DeleteSetting(key);
    }
  }

  // Custom adblock rules.
  for (const auto& [rid, text] : local.custom_rules) {
    auto it = cur.custom_rules.find(rid);
    const bool needs_upsert = it == cur.custom_rules.end() ||
                              it->second.deleted ||
                              it->second.rule_text != text;
    if (needs_upsert) {
      engine->UpsertCustomRule(rid, text);
    }
  }
  {
    std::vector<std::string> removed_rules;
    for (const auto& [rid, item] : cur.custom_rules) {
      if (!item.deleted &&
          local.custom_rules.find(rid) == local.custom_rules.end()) {
        removed_rules.push_back(rid);
      }
    }
    for (const std::string& rid : removed_rules) {
      engine->DeleteCustomRule(rid);
    }
  }
}

// static
FolderSyncService::SyncCycleReply FolderSyncService::RunSyncOnIoSequence(
    FolderSyncEngine* engine,
    LocalBrowserSnapshot local,
    bool force_allow_wipe) {
  ReconcileLocalSnapshotIntoEngine(local, engine);
  SyncCycleReply reply;
  reply.status = engine->SyncNow(force_allow_wipe);
  reply.merged_document = engine->local_document();
  reply.remote_device_tabs = engine->GetRemoteDeviceTabs();
  return reply;
}

// static
FolderSyncService::SyncCycleReply FolderSyncService::RunRotateOnIoSequence(
    FolderSyncEngine* engine,
    LocalBrowserSnapshot local,
    ScopedSecretString new_passphrase) {
  ReconcileLocalSnapshotIntoEngine(local, engine);
  SyncCycleReply reply;
  reply.status = engine->RotatePassphrase(new_passphrase.value);
  reply.merged_document = engine->local_document();
  reply.remote_device_tabs = engine->GetRemoteDeviceTabs();
  return reply;
}

void FolderSyncService::ApplyMergedDocumentToBrowser(
    const SyncDocument& merged) {
  base::AutoReset<bool> guard(&applying_remote_changes_, true);

  if (bookmark_model_ && bookmark_model_->loaded()) {
    bookmark_model_->BeginExtensiveChanges();
    for (const auto& [id, b] : merged.bookmarks) {
      const base::Uuid uuid = base::Uuid::ParseCaseInsensitive(b.id);
      const bookmarks::BookmarkNode* existing =
          uuid.is_valid()
              ? bookmark_model_->GetNodeByUuid(
                    uuid, bookmarks::BookmarkModel::NodeTypeForUuidLookup::
                              kLocalOrSyncableNodes)
              : nullptr;

      if (b.deleted) {
        if (existing && !bookmark_model_->is_permanent_node(existing)) {
          bookmark_model_->Remove(
              existing, bookmarks::metrics::BookmarkEditSource::kOther,
              FROM_HERE);
        }
        continue;
      }

      const GURL url(b.url);
      if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
        continue;
      }
      const bookmarks::BookmarkNode* target_folder =
          ResolveOrCreateFolderPath(bookmark_model_, b.folder_path);
      if (!target_folder) {
        continue;
      }
      const std::u16string title16 = base::UTF8ToUTF16(b.title);
      if (existing && existing->is_url() &&
          !bookmark_model_->is_permanent_node(existing)) {
        if (existing->GetTitle() != title16) {
          bookmark_model_->SetTitle(
              existing, title16,
              bookmarks::metrics::BookmarkEditSource::kOther);
        }
        if (existing->url() != url) {
          bookmark_model_->SetURL(
              existing, url, bookmarks::metrics::BookmarkEditSource::kOther);
        }
        if (existing->parent() != target_folder) {
          const size_t idx =
              b.position >= 0
                  ? std::min<size_t>(static_cast<size_t>(b.position),
                                     target_folder->children().size())
                  : target_folder->children().size();
          bookmark_model_->Move(existing, target_folder, idx);
        }
      } else if (!existing) {
        const size_t idx =
            b.position >= 0
                ? std::min<size_t>(static_cast<size_t>(b.position),
                                   target_folder->children().size())
                : target_folder->children().size();
        bookmark_model_->AddURL(
            target_folder, idx, title16, url, nullptr, std::nullopt,
            uuid.is_valid() ? std::optional<base::Uuid>(uuid) : std::nullopt,
            /*added_by_user=*/false);
      }
    }
    bookmark_model_->EndExtensiveChanges();
  }

  if (prefs_) {
    const std::vector<std::string> allowed_vec = SettingNames();
    const std::set<std::string> allowed(allowed_vec.begin(), allowed_vec.end());

    base::DictValue settings_dict;
    for (const auto& [key, s] : merged.settings) {
      if (key == boring::prefs::kBoringCustomRules ||
          allowed.find(key) == allowed.end() ||
          IsBlockedSensitiveSettingKey(key)) {
        continue;
      }
      if (s.deleted) {
        const PrefService::Preference* pref = prefs_->FindPreference(key);
        if (pref && pref->IsUserModifiable() &&
            prefs_->GetUserPrefValue(key)) {
          prefs_->ClearPref(key);
        }
        continue;
      }
      std::optional<base::Value> parsed =
          base::JSONReader::Read(s.value_json, base::JSON_PARSE_RFC);
      if (parsed) {
        settings_dict.Set(key, std::move(*parsed));
      }
    }

    // Validate through folder_copy_settings' strict schema before applying.
    if (!settings_dict.empty()) {
      base::DictValue envelope;
      envelope.Set("version", 1);
      envelope.Set("settings", std::move(settings_dict));
      std::optional<std::string> encoded = base::WriteJson(envelope);
      if (encoded) {
        std::optional<base::DictValue> validated = ParseSettingsFile(*encoded);
        if (validated) {
          ApplySettings(prefs_, *validated);
        }
      }
    }

    // Reassemble live custom adblock rules deterministically.
    std::vector<std::string> live_rules;
    for (const auto& [rid, r] : merged.custom_rules) {
      if (!r.deleted && !r.rule_text.empty() && !HasControlChars(r.rule_text)) {
        live_rules.push_back(r.rule_text);
      }
    }
    std::sort(live_rules.begin(), live_rules.end());
    std::string joined;
    for (const std::string& line : live_rules) {
      if (!joined.empty() &&
          joined.size() + 1 + line.size() > kMaxCustomRulesPrefBytes) {
        break;
      }
      if (!joined.empty()) {
        joined.push_back('\n');
      }
      joined.append(line);
    }
    const PrefService::Preference* rules_pref =
        prefs_->FindPreference(boring::prefs::kBoringCustomRules);
    if (rules_pref && rules_pref->IsUserModifiable() &&
        prefs_->GetString(boring::prefs::kBoringCustomRules) != joined) {
      prefs_->SetString(boring::prefs::kBoringCustomRules, joined);
    }
  }
}

void FolderSyncService::OnSyncCycleDone(
    const base::FilePath& requested_dir,
    base::OnceCallback<void(SyncStatus)> callback,
    SyncCycleReply reply) {
  syncing_ = false;
  if (requested_dir != sync_dir_ || !unlocked_) {
    if (callback) {
      std::move(callback).Run(last_status_);
    }
    return;
  }
  last_status_ = reply.status;
  if (reply.status.ok()) {
    remote_device_tabs_ = std::move(reply.remote_device_tabs);
    if (reply.status.remote_changed_local) {
      ApplyMergedDocumentToBrowser(reply.merged_document);
    }
  }
  Notify();
  if (callback) {
    std::move(callback).Run(last_status_);
  }
  if (sync_again_) {
    const bool force_wipe = sync_again_force_wipe_;
    sync_again_ = false;
    sync_again_force_wipe_ = false;
    if (force_wipe) {
      SyncNow(/*force_allow_wipe=*/true);
    } else if (auto_sync_enabled_) {
      ScheduleSync(kSyncDebounce);
    }
  }
}

void FolderSyncService::OnRotatePassphraseDone(
    const base::FilePath& requested_dir,
    base::OnceCallback<void(SyncStatus)> callback,
    SyncCycleReply reply) {
  syncing_ = false;
  if (requested_dir != sync_dir_ || !unlocked_) {
    if (callback) {
      std::move(callback).Run(last_status_);
    }
    return;
  }
  last_status_ = reply.status;
  if (reply.status.ok()) {
    remote_device_tabs_ = std::move(reply.remote_device_tabs);
    if (reply.status.remote_changed_local) {
      ApplyMergedDocumentToBrowser(reply.merged_document);
    }
  }
  Notify();
  if (callback) {
    std::move(callback).Run(last_status_);
  }
}

#endif  // !defined(BORING_FOLDER_SYNC_STANDALONE)

}  // namespace boring::folder_copy
