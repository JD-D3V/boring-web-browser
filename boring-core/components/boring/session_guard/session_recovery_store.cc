// Copyright 2026 boring. BSD style license.

#include "components/boring/session_guard/session_recovery_store.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace boring::session_guard {

namespace {

constexpr size_t kMaxCrashJsonDepth = 8;
constexpr size_t kZeroChunkBytes = 4096;

CrashLoopConfig NormalizeConfig(CrashLoopConfig cfg) {
  if (cfg.crash_threshold == 0) {
    cfg.crash_threshold = 1;
  }
  if (cfg.crash_window_ms <= 0) {
    cfg.crash_window_ms = kDefaultCrashWindowMs;
  }
  return cfg;
}

bool IsTimestampInWindow(int64_t ts_ms, int64_t now_ms, int64_t window_ms) {
  if (ts_ms > now_ms) {
    // Reject future timestamps caused by clock rollback or corruption.
    return false;
  }
  // Safe signed difference without overflow: since ts_ms <= now_ms, compute in
  // unsigned 64-bit arithmetic.
  const uint64_t delta =
      static_cast<uint64_t>(now_ms) - static_cast<uint64_t>(ts_ms);
  return delta <= static_cast<uint64_t>(window_ms);
}

// --- Lightweight JSON reader for crash state ------------------------------

struct SimpleJson {
  enum class Type { kNull, kBool, kInt, kUint, kString, kArray, kObject };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  uint64_t uint_val = 0;
  std::string str_val;
  std::vector<SimpleJson> array_val;
  std::map<std::string, SimpleJson> obj_val;

  const SimpleJson* Find(std::string_view key) const {
    if (type != Type::kObject) {
      return nullptr;
    }
    const auto it = obj_val.find(std::string(key));
    return it == obj_val.end() ? nullptr : &it->second;
  }

  std::optional<int64_t> AsInt64() const {
    if (type == Type::kInt) {
      return int_val;
    }
    if (type == Type::kUint &&
        uint_val <=
            static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return static_cast<int64_t>(uint_val);
    }
    return std::nullopt;
  }

  std::optional<uint64_t> AsUint64() const {
    if (type == Type::kUint) {
      return uint_val;
    }
    if (type == Type::kInt && int_val >= 0) {
      return static_cast<uint64_t>(int_val);
    }
    return std::nullopt;
  }
};

class CrashJsonReader {
 public:
  explicit CrashJsonReader(std::string_view input) : input_(input) {}

  bool Parse(SimpleJson* out) {
    SkipWs();
    if (!ParseValue(out, 0)) {
      return false;
    }
    SkipWs();
    return pos_ == input_.size();
  }

 private:
  void SkipWs() {
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool ParseValue(SimpleJson* out, size_t depth) {
    if (depth > kMaxCrashJsonDepth || pos_ >= input_.size()) {
      return false;
    }
    const char c = input_[pos_];
    if (c == '{') {
      return ParseObject(out, depth + 1);
    }
    if (c == '[') {
      return ParseArray(out, depth + 1);
    }
    if (c == '"') {
      out->type = SimpleJson::Type::kString;
      return ParseString(&out->str_val);
    }
    if (c == 't') {
      if (input_.substr(pos_, 4) != "true") {
        return false;
      }
      pos_ += 4;
      out->type = SimpleJson::Type::kBool;
      out->bool_val = true;
      return true;
    }
    if (c == 'f') {
      if (input_.substr(pos_, 5) != "false") {
        return false;
      }
      pos_ += 5;
      out->type = SimpleJson::Type::kBool;
      out->bool_val = false;
      return true;
    }
    if (c == 'n') {
      if (input_.substr(pos_, 4) != "null") {
        return false;
      }
      pos_ += 4;
      out->type = SimpleJson::Type::kNull;
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(out);
    }
    return false;
  }

  bool ParseString(std::string* out) {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return false;
    }
    ++pos_;
    out->clear();
    while (pos_ < input_.size()) {
      const unsigned char c = static_cast<unsigned char>(input_[pos_++]);
      if (c == '"') {
        return true;
      }
      if (c < 0x20) {
        return false;
      }
      if (c != '\\') {
        out->push_back(static_cast<char>(c));
        continue;
      }
      if (pos_ >= input_.size()) {
        return false;
      }
      const char esc = input_[pos_++];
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
        case 'u': {
          if (pos_ + 4 > input_.size()) {
            return false;
          }
          for (size_t i = 0; i < 4; ++i) {
            const char h = input_[pos_++];
            const bool is_hex = (h >= '0' && h <= '9') ||
                                (h >= 'a' && h <= 'f') ||
                                (h >= 'A' && h <= 'F');
            if (!is_hex) {
              return false;
            }
          }
          out->push_back('?');
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseNumber(SimpleJson* out) {
    const size_t start = pos_;
    bool negative = false;
    if (input_[pos_] == '-') {
      negative = true;
      ++pos_;
    }
    if (pos_ >= input_.size()) {
      return false;
    }
    if (input_[pos_] == '0') {
      ++pos_;
    } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
    } else {
      return false;
    }
    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < input_.size() &&
          (input_[pos_] == '+' || input_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (is_float) {
      out->type = SimpleJson::Type::kNull;
      return true;
    }

    const std::string_view num = input_.substr(start, pos_ - start);
    if (negative) {
      int64_t val = 0;
      const auto res =
          std::from_chars(num.data(), num.data() + num.size(), val);
      if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
        return false;
      }
      out->type = SimpleJson::Type::kInt;
      out->int_val = val;
      return true;
    }
    uint64_t val = 0;
    const auto res = std::from_chars(num.data(), num.data() + num.size(), val);
    if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
      return false;
    }
    out->type = SimpleJson::Type::kUint;
    out->uint_val = val;
    return true;
  }

  bool ParseArray(SimpleJson* out, size_t depth) {
    ++pos_;
    out->type = SimpleJson::Type::kArray;
    out->array_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == ']') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      SimpleJson elem;
      if (!ParseValue(&elem, depth)) {
        return false;
      }
      out->array_val.push_back(std::move(elem));
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return true;
      }
      if (input_[pos_] != ',') {
        return false;
      }
      ++pos_;
      SkipWs();
    }
    return false;
  }

  bool ParseObject(SimpleJson* out, size_t depth) {
    ++pos_;
    out->type = SimpleJson::Type::kObject;
    out->obj_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      std::string key;
      if (!ParseString(&key)) {
        return false;
      }
      SkipWs();
      if (pos_ >= input_.size() || input_[pos_] != ':') {
        return false;
      }
      ++pos_;
      SkipWs();
      SimpleJson val;
      if (!ParseValue(&val, depth)) {
        return false;
      }
      out->obj_val[std::move(key)] = std::move(val);
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return true;
      }
      if (input_[pos_] != ',') {
        return false;
      }
      ++pos_;
      SkipWs();
    }
    return false;
  }

  std::string_view input_;
  size_t pos_ = 0;
};

// --- Filesystem & atomic durability helpers -------------------------------

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
}

std::string PathToUtf8(const std::filesystem::path& path) {
  const std::u8string u8 = path.u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

std::string ToLowerAsciiString(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(c);
    }
  }
  return out;
}

uint64_t NextTempCounter() {
  static std::atomic<uint64_t> counter{0};
  return counter.fetch_add(1, std::memory_order_relaxed);
}

enum class ReadFileStatus {
  kOk = 0,
  kNotFound,
  kTooLarge,
  kIoError,
};

ReadFileStatus ReadBoundedFile(const std::filesystem::path& path,
                               size_t max_bytes,
                               std::string* out_data) {
  out_data->clear();
  std::error_code ec;
  const std::filesystem::file_status st =
      std::filesystem::symlink_status(path, ec);
  if (st.type() == std::filesystem::file_type::not_found) {
    return ReadFileStatus::kNotFound;
  }
  if (ec) {
    return ReadFileStatus::kIoError;
  }
  if (!std::filesystem::is_regular_file(st)) {
    return ReadFileStatus::kIoError;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    return ReadFileStatus::kIoError;
  }
  if (size > max_bytes) {
    return ReadFileStatus::kTooLarge;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return ReadFileStatus::kIoError;
  }
  std::string buf(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(buf.data(), static_cast<std::streamsize>(size));
    if (!in) {
      return ReadFileStatus::kIoError;
    }
  }
  *out_data = std::move(buf);
  return ReadFileStatus::kOk;
}

bool WriteFileAtomically(const std::filesystem::path& target,
                         std::string_view data) {
  std::error_code ec;
  const std::filesystem::path parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }

#if defined(_WIN32)
  const unsigned long pid = GetCurrentProcessId();
  const std::filesystem::path tmp =
      parent / (target.filename().native() + L".tmp." + std::to_wstring(pid) +
                L"." + std::to_wstring(NextTempCounter()));

  HANDLE handle = CreateFileW(
      tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }

  bool write_ok = true;
  size_t offset = 0;
  while (offset < data.size()) {
    const size_t remaining = data.size() - offset;
    const DWORD chunk =
        static_cast<DWORD>(std::min<size_t>(remaining, 1024U * 1024U));
    DWORD written = 0;
    if (!WriteFile(handle, data.data() + offset, chunk, &written, nullptr) ||
        written != chunk) {
      write_ok = false;
      break;
    }
    offset += written;
  }

  if (write_ok && !FlushFileBuffers(handle)) {
    write_ok = false;
  }
  CloseHandle(handle);

  if (!write_ok) {
    DeleteFileW(tmp.c_str());
    return false;
  }

  // Clear read-only attribute on target if present so atomic replace succeeds.
  const DWORD target_attrs = GetFileAttributesW(target.c_str());
  if (target_attrs != INVALID_FILE_ATTRIBUTES &&
      (target_attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    SetFileAttributesW(target.c_str(), target_attrs & ~FILE_ATTRIBUTE_READONLY);
  }

  const BOOL moved = MoveFileExW(
      tmp.c_str(), target.c_str(),
      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
  if (!moved) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  return true;
#else
  const unsigned long pid = static_cast<unsigned long>(getpid());
  const std::filesystem::path tmp =
      parent / (target.filename().native() + ".tmp." + std::to_string(pid) +
                "." + std::to_string(NextTempCounter()));

  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    return false;
  }
  bool write_ok = true;
  size_t offset = 0;
  while (offset < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (n <= 0) {
      write_ok = false;
      break;
    }
    offset += static_cast<size_t>(n);
  }
  if (write_ok && ::fsync(fd) != 0) {
    write_ok = false;
  }
  ::close(fd);

  if (!write_ok) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  std::filesystem::rename(tmp, target, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  return true;
#endif
}

bool QuarantineCorruptFile(const std::filesystem::path& source,
                           std::string* out_backup_path) {
  std::error_code ec;
  const std::filesystem::path backup =
      source.parent_path() /
      (source.filename().native() +
#if defined(_WIN32)
       L".corrupt.bak");
#else
       ".corrupt.bak");
#endif
  std::filesystem::copy_file(
      source, backup, std::filesystem::copy_options::overwrite_existing, ec);
  if (ec) {
    return false;
  }
  if (out_backup_path) {
    *out_backup_path = PathToUtf8(backup);
  }
  return true;
}

bool IsSessionGuardArtifactName(std::string_view filename_utf8) {
  const std::string low = ToLowerAsciiString(filename_utf8);
  return low.starts_with("boring_session_backup.") ||
         low.starts_with("boring_session_crash");
}

// Overwrites a regular file in-place with zeros, flushes, truncates to 0, and
// deletes it. For symlinks, removes only the link entry without following it.
bool SecureOverwriteAndDelete(const std::filesystem::path& target,
                              bool* overwritten_out) {
  if (overwritten_out) {
    *overwritten_out = false;
  }
  std::error_code ec;
  const std::filesystem::file_status st =
      std::filesystem::symlink_status(target, ec);
  if (st.type() == std::filesystem::file_type::not_found) {
    return true;
  }
  if (ec) {
    return false;
  }

  if (std::filesystem::is_symlink(st)) {
    // Never follow symlinks to overwrite external targets; unlink link only.
    std::filesystem::remove(target, ec);
    if (ec) {
      return false;
    }
    std::error_code check_ec;
    const std::filesystem::file_status after =
        std::filesystem::symlink_status(target, check_ec);
    return after.type() == std::filesystem::file_type::not_found;
  }

  if (!std::filesystem::is_regular_file(st)) {
    return false;
  }

  const uintmax_t size = std::filesystem::file_size(target, ec);
  if (ec) {
    return false;
  }

#if defined(_WIN32)
  const DWORD attrs = GetFileAttributesW(target.c_str());
  if (attrs != INVALID_FILE_ATTRIBUTES &&
      (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    SetFileAttributesW(target.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
  }

  HANDLE handle = CreateFileW(
      target.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }

  std::array<char, kZeroChunkBytes> zeros{};
  bool overwrite_ok = true;
  uintmax_t remaining = size;
  while (remaining > 0) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<uintmax_t>(remaining, static_cast<uintmax_t>(zeros.size())));
    DWORD written = 0;
    if (!WriteFile(handle, zeros.data(), chunk, &written, nullptr) ||
        written != chunk) {
      overwrite_ok = false;
      break;
    }
    remaining -= written;
  }
  if (overwrite_ok) {
    FlushFileBuffers(handle);
    LARGE_INTEGER zero_pos{};
    if (SetFilePointerEx(handle, zero_pos, nullptr, FILE_BEGIN)) {
      SetEndOfFile(handle);
      FlushFileBuffers(handle);
    }
  }
  CloseHandle(handle);

  if (!overwrite_ok) {
    return false;
  }
  if (overwritten_out) {
    *overwritten_out = true;
  }

  if (!DeleteFileW(target.c_str())) {
    return false;
  }
  return GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES;
#else
  const int fd = ::open(target.c_str(), O_WRONLY);
  if (fd < 0) {
    return false;
  }
  std::array<char, kZeroChunkBytes> zeros{};
  bool overwrite_ok = true;
  uintmax_t remaining = size;
  while (remaining > 0) {
    const size_t chunk = static_cast<size_t>(
        std::min<uintmax_t>(remaining, static_cast<uintmax_t>(zeros.size())));
    const ssize_t n = ::write(fd, zeros.data(), chunk);
    if (n <= 0) {
      overwrite_ok = false;
      break;
    }
    remaining -= static_cast<uintmax_t>(n);
  }
  if (overwrite_ok) {
    (void)::fsync(fd);
    (void)::ftruncate(fd, 0);
    (void)::fsync(fd);
  }
  ::close(fd);
  if (!overwrite_ok) {
    return false;
  }
  if (overwritten_out) {
    *overwritten_out = true;
  }
  std::filesystem::remove(target, ec);
  return !ec && !std::filesystem::exists(target, ec);
#endif
}

}  // namespace

// --- CrashLoopTracker -----------------------------------------------------

CrashLoopTracker::CrashLoopTracker(CrashLoopConfig config)
    : config_(NormalizeConfig(config)) {}

CrashLoopTracker::~CrashLoopTracker() = default;

void CrashLoopTracker::SetConfig(CrashLoopConfig config) {
  config_ = NormalizeConfig(config);
}

void CrashLoopTracker::PruneWindow(int64_t now_ms) {
  std::vector<int64_t> kept;
  kept.reserve(recent_unclean_timestamps_ms_.size());
  for (int64_t ts : recent_unclean_timestamps_ms_) {
    if (IsTimestampInWindow(ts, now_ms, config_.crash_window_ms)) {
      kept.push_back(ts);
    }
  }
  std::sort(kept.begin(), kept.end());
  if (kept.size() > kMaxStoredCrashTimestamps) {
    kept.erase(
        kept.begin(),
        kept.begin() +
            static_cast<std::ptrdiff_t>(kept.size() - kMaxStoredCrashTimestamps));
  }
  recent_unclean_timestamps_ms_ = std::move(kept);
}

StartupDecision CrashLoopTracker::RecordStartup(int64_t now_ms,
                                                bool has_recoverable_session) {
  const bool was_unclean = session_active_;
  PruneWindow(now_ms);
  if (was_unclean) {
    recent_unclean_timestamps_ms_.push_back(now_ms);
    if (recent_unclean_timestamps_ms_.size() > kMaxStoredCrashTimestamps) {
      recent_unclean_timestamps_ms_.erase(recent_unclean_timestamps_ms_.begin());
    }
  }

  session_active_ = true;
  last_startup_ms_ = now_ms;

  StartupDecision decision;
  decision.previous_exit_was_unclean = was_unclean;
  decision.recent_crash_count = recent_unclean_timestamps_ms_.size();
  decision.crash_loop_detected =
      was_unclean && decision.recent_crash_count >= config_.crash_threshold;
  decision.action =
      EvaluateAction(now_ms, was_unclean, has_recoverable_session);
  return decision;
}

StartupDecision CrashLoopTracker::RecordUncleanStartup(
    int64_t now_ms,
    bool has_recoverable_session) {
  session_active_ = true;
  return RecordStartup(now_ms, has_recoverable_session);
}

void CrashLoopTracker::RecordCleanShutdown(int64_t now_ms) {
  session_active_ = false;
  last_clean_shutdown_ms_ = now_ms;
  recent_unclean_timestamps_ms_.clear();
}

void CrashLoopTracker::MarkSessionStable(int64_t now_ms) {
  (void)now_ms;
  recent_unclean_timestamps_ms_.clear();
}

void CrashLoopTracker::Reset() {
  session_active_ = false;
  last_startup_ms_ = 0;
  last_clean_shutdown_ms_ = 0;
  recent_unclean_timestamps_ms_.clear();
}

size_t CrashLoopTracker::RecentCrashCount(int64_t now_ms) const {
  size_t count = 0;
  for (int64_t ts : recent_unclean_timestamps_ms_) {
    if (IsTimestampInWindow(ts, now_ms, config_.crash_window_ms)) {
      ++count;
    }
  }
  return count;
}

bool CrashLoopTracker::IsCrashLoop(int64_t now_ms) const {
  return RecentCrashCount(now_ms) >= config_.crash_threshold;
}

RecoveryAction CrashLoopTracker::EvaluateAction(
    int64_t now_ms,
    bool previous_exit_was_unclean,
    bool has_recoverable_session) const {
  if (!previous_exit_was_unclean || !has_recoverable_session) {
    return RecoveryAction::kCleanStart;
  }
  if (RecentCrashCount(now_ms) >= config_.crash_threshold) {
    return RecoveryAction::kOfferSafeRestorePicker;
  }
  return RecoveryAction::kAutoRestore;
}

std::string CrashLoopTracker::SerializeState() const {
  std::string out;
  out.reserve(160 + recent_unclean_timestamps_ms_.size() * 20);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kCrashStateSchemaVersion));
  out.append(",\"session_active\":");
  out.append(session_active_ ? "true" : "false");
  out.append(",\"last_startup_ms\":");
  out.append(std::to_string(last_startup_ms_));
  out.append(",\"last_clean_shutdown_ms\":");
  out.append(std::to_string(last_clean_shutdown_ms_));
  out.append(",\"unclean_timestamps_ms\":[");

  std::vector<int64_t> sorted = recent_unclean_timestamps_ms_;
  std::sort(sorted.begin(), sorted.end());
  if (sorted.size() > kMaxStoredCrashTimestamps) {
    sorted.erase(
        sorted.begin(),
        sorted.begin() + static_cast<std::ptrdiff_t>(
                             sorted.size() - kMaxStoredCrashTimestamps));
  }
  for (size_t i = 0; i < sorted.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.append(std::to_string(sorted[i]));
  }
  out.append("]}\n");
  return out;
}

CrashStateParseResult CrashLoopTracker::ParseState(std::string_view json) {
  CrashStateParseResult result;
  if (json.empty() || json.size() > kMaxCrashStateBytes) {
    result.status = SnapshotParseStatus::kCorrupt;
    return result;
  }

  CrashJsonReader reader(json);
  SimpleJson root;
  if (!reader.Parse(&root) || root.type != SimpleJson::Type::kObject) {
    result.status = SnapshotParseStatus::kCorrupt;
    return result;
  }

  const SimpleJson* ver_val = root.Find("schema_version");
  const auto ver = ver_val ? ver_val->AsUint64() : std::nullopt;
  if (!ver.has_value() || *ver == 0) {
    result.status = SnapshotParseStatus::kCorrupt;
    return result;
  }
  result.parsed_schema_version = *ver;
  const bool newer_schema = *ver > kCrashStateSchemaVersion;

  if (const SimpleJson* active_val = root.Find("session_active");
      active_val && active_val->type == SimpleJson::Type::kBool) {
    result.session_active = active_val->bool_val;
  } else {
    ++result.repaired_entries;
  }

  if (const SimpleJson* start_val = root.Find("last_startup_ms");
      start_val && start_val->AsInt64().has_value()) {
    result.last_startup_ms = *start_val->AsInt64();
  } else {
    ++result.repaired_entries;
  }

  if (const SimpleJson* shut_val = root.Find("last_clean_shutdown_ms");
      shut_val && shut_val->AsInt64().has_value()) {
    result.last_clean_shutdown_ms = *shut_val->AsInt64();
  } else {
    ++result.repaired_entries;
  }

  if (const SimpleJson* arr = root.Find("unclean_timestamps_ms");
      arr && arr->type == SimpleJson::Type::kArray) {
    for (const SimpleJson& item : arr->array_val) {
      const auto ts = item.AsInt64();
      if (!ts.has_value()) {
        ++result.dropped_entries;
        continue;
      }
      result.recent_unclean_timestamps_ms.push_back(*ts);
    }
    std::sort(result.recent_unclean_timestamps_ms.begin(),
              result.recent_unclean_timestamps_ms.end());
    if (result.recent_unclean_timestamps_ms.size() > kMaxStoredCrashTimestamps) {
      const size_t excess = result.recent_unclean_timestamps_ms.size() -
                            kMaxStoredCrashTimestamps;
      result.recent_unclean_timestamps_ms.erase(
          result.recent_unclean_timestamps_ms.begin(),
          result.recent_unclean_timestamps_ms.begin() +
              static_cast<std::ptrdiff_t>(excess));
      result.dropped_entries += excess;
    }
  } else {
    ++result.repaired_entries;
  }

  if (newer_schema) {
    result.status = SnapshotParseStatus::kNewerSchemaVersion;
  } else if (result.repaired_entries > 0 || result.dropped_entries > 0) {
    result.status = SnapshotParseStatus::kRecoveredPartial;
  } else {
    result.status = SnapshotParseStatus::kOk;
  }
  return result;
}

void CrashLoopTracker::ApplyParsedState(const CrashStateParseResult& parsed) {
  session_active_ = parsed.session_active;
  last_startup_ms_ = parsed.last_startup_ms;
  last_clean_shutdown_ms_ = parsed.last_clean_shutdown_ms;
  recent_unclean_timestamps_ms_ = parsed.recent_unclean_timestamps_ms;
}

// --- Path builders --------------------------------------------------------

std::string PrimaryBackupPathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) /
                    Utf8ToPath(kPrimaryBackupFileName));
}

std::string PreviousBackupPathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) /
                    Utf8ToPath(kPreviousBackupFileName));
}

std::string CrashStatePathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) /
                    Utf8ToPath(kCrashStateFileName));
}

// --- Rolling atomic snapshot persistence ----------------------------------

RecoveryIoStatus SaveSessionSnapshotFile(std::string_view profile_dir_utf8,
                                         const SessionSnapshot& snapshot,
                                         bool can_safely_overwrite) {
  if (!can_safely_overwrite) {
    return RecoveryIoStatus::kNewerSchemaVersion;
  }
  if (profile_dir_utf8.empty()) {
    return RecoveryIoStatus::kIoError;
  }

  const std::filesystem::path profile_dir = Utf8ToPath(profile_dir_utf8);
  const std::filesystem::path primary_path =
      profile_dir / Utf8ToPath(kPrimaryBackupFileName);
  const std::filesystem::path prev_path =
      profile_dir / Utf8ToPath(kPreviousBackupFileName);

  const std::string new_payload = SerializeSessionSnapshot(snapshot);

  // Inspect existing primary before overwriting:
  //   1. Honor read-only kNewerSchemaVersion guard on disk.
  //   2. If existing primary is valid, atomically preserve it to `.prev.json`
  //      before replacing primary. Never clobber a valid `.prev.json` with a
  //      corrupt primary.
  std::string existing_primary;
  const ReadFileStatus read_status =
      ReadBoundedFile(primary_path, kMaxSnapshotBytes, &existing_primary);
  if (read_status == ReadFileStatus::kOk) {
    const SnapshotParseResult existing_parsed =
        ParseSessionSnapshot(existing_primary);
    if (existing_parsed.status == SnapshotParseStatus::kNewerSchemaVersion) {
      return RecoveryIoStatus::kNewerSchemaVersion;
    }
    if (existing_parsed.has_usable_snapshot()) {
      const std::string prev_payload =
          (existing_parsed.status == SnapshotParseStatus::kOk)
              ? existing_primary
              : SerializeSessionSnapshot(existing_parsed.snapshot);
      std::error_code ec;
      const bool prev_exists = std::filesystem::exists(prev_path, ec);
      if (prev_payload != new_payload || !prev_exists) {
        if (!WriteFileAtomically(prev_path, prev_payload)) {
          return RecoveryIoStatus::kIoError;
        }
      }
    }
  }

  if (!WriteFileAtomically(primary_path, new_payload)) {
    return RecoveryIoStatus::kIoError;
  }
  return RecoveryIoStatus::kOk;
}

RecoveryLoadResult LoadSessionSnapshotFile(std::string_view profile_dir_utf8,
                                           const RecoveryLoadOptions& options) {
  RecoveryLoadResult out;
  if (profile_dir_utf8.empty()) {
    out.status = RecoveryIoStatus::kIoError;
    return out;
  }

  const std::filesystem::path profile_dir = Utf8ToPath(profile_dir_utf8);
  const std::filesystem::path primary_path =
      profile_dir / Utf8ToPath(kPrimaryBackupFileName);
  const std::filesystem::path prev_path =
      profile_dir / Utf8ToPath(kPreviousBackupFileName);

  bool primary_existed = false;
  std::string primary_corrupt_backup;

  std::string primary_raw;
  const ReadFileStatus primary_read =
      ReadBoundedFile(primary_path, kMaxSnapshotBytes, &primary_raw);

  if (primary_read == ReadFileStatus::kOk) {
    primary_existed = true;
    SnapshotParseResult parsed = ParseSessionSnapshot(primary_raw);
    if (parsed.status == SnapshotParseStatus::kOk) {
      out.status = RecoveryIoStatus::kOk;
      out.source = RecoverySource::kPrimary;
      out.snapshot = std::move(parsed.snapshot);
      out.parsed_schema_version = parsed.parsed_schema_version;
      return out;
    }
    if (parsed.status == SnapshotParseStatus::kNewerSchemaVersion) {
      out.status = RecoveryIoStatus::kNewerSchemaVersion;
      out.source = RecoverySource::kPrimary;
      out.snapshot = std::move(parsed.snapshot);
      out.parsed_schema_version = parsed.parsed_schema_version;
      out.repaired_entries = parsed.repaired_entries;
      out.dropped_entries = parsed.dropped_entries;
      return out;
    }
    if (parsed.status == SnapshotParseStatus::kRecoveredPartial &&
        !parsed.snapshot.IsEmpty()) {
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(primary_path, &out.corrupt_backup_path);
      }
      out.status = RecoveryIoStatus::kRecoveredPartial;
      out.source = RecoverySource::kPrimary;
      out.snapshot = std::move(parsed.snapshot);
      out.parsed_schema_version = parsed.parsed_schema_version;
      out.repaired_entries = parsed.repaired_entries;
      out.dropped_entries = parsed.dropped_entries;
      return out;
    }
    // Primary was corrupt or lost all tabs due to corruption: quarantine it
    // and fall back to boring_session_backup.prev.json.
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(primary_path, &primary_corrupt_backup);
    }
  } else if (primary_read == ReadFileStatus::kTooLarge) {
    primary_existed = true;
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(primary_path, &primary_corrupt_backup);
    }
  } else if (primary_read == ReadFileStatus::kIoError) {
    std::error_code ec;
    const std::filesystem::file_status st =
        std::filesystem::symlink_status(primary_path, ec);
    primary_existed = st.type() != std::filesystem::file_type::not_found;
  }

  // Fallback: inspect boring_session_backup.prev.json.
  std::string prev_raw;
  const ReadFileStatus prev_read =
      ReadBoundedFile(prev_path, kMaxSnapshotBytes, &prev_raw);

  if (prev_read == ReadFileStatus::kNotFound) {
    out.corrupt_backup_path = std::move(primary_corrupt_backup);
    out.status = primary_existed ? RecoveryIoStatus::kCorrupt
                                 : RecoveryIoStatus::kNotFound;
    out.source = RecoverySource::kNone;
    return out;
  }

  if (prev_read == ReadFileStatus::kOk) {
    SnapshotParseResult prev_parsed = ParseSessionSnapshot(prev_raw);
    if (prev_parsed.status == SnapshotParseStatus::kOk) {
      out.status = RecoveryIoStatus::kRecoveredFromPrevious;
      out.source = RecoverySource::kPreviousBackup;
      out.snapshot = std::move(prev_parsed.snapshot);
      out.parsed_schema_version = prev_parsed.parsed_schema_version;
      out.used_previous_backup = true;
      out.corrupt_backup_path = std::move(primary_corrupt_backup);
      return out;
    }
    if (prev_parsed.status == SnapshotParseStatus::kNewerSchemaVersion) {
      out.status = RecoveryIoStatus::kNewerSchemaVersion;
      out.source = RecoverySource::kPreviousBackup;
      out.snapshot = std::move(prev_parsed.snapshot);
      out.parsed_schema_version = prev_parsed.parsed_schema_version;
      out.repaired_entries = prev_parsed.repaired_entries;
      out.dropped_entries = prev_parsed.dropped_entries;
      out.used_previous_backup = true;
      out.corrupt_backup_path = std::move(primary_corrupt_backup);
      return out;
    }
    if (prev_parsed.status == SnapshotParseStatus::kRecoveredPartial) {
      std::string prev_quarantine;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(prev_path, &prev_quarantine);
      }
      out.status = RecoveryIoStatus::kRecoveredPartialFromPrevious;
      out.source = RecoverySource::kPreviousBackup;
      out.snapshot = std::move(prev_parsed.snapshot);
      out.parsed_schema_version = prev_parsed.parsed_schema_version;
      out.repaired_entries = prev_parsed.repaired_entries;
      out.dropped_entries = prev_parsed.dropped_entries;
      out.used_previous_backup = true;
      out.corrupt_backup_path = !primary_corrupt_backup.empty()
                                    ? std::move(primary_corrupt_backup)
                                    : std::move(prev_quarantine);
      return out;
    }
  }

  // Both primary (if present) and previous backup are corrupt or unreadable.
  std::string prev_quarantine;
  if (options.quarantine_corrupt_file &&
      (prev_read == ReadFileStatus::kOk ||
       prev_read == ReadFileStatus::kTooLarge)) {
    QuarantineCorruptFile(prev_path, &prev_quarantine);
  }
  out.corrupt_backup_path = !primary_corrupt_backup.empty()
                                ? std::move(primary_corrupt_backup)
                                : std::move(prev_quarantine);
  out.status = RecoveryIoStatus::kCorrupt;
  out.source = RecoverySource::kNone;
  return out;
}

// --- Crash state file persistence -----------------------------------------

RecoveryIoStatus SaveCrashStateFile(std::string_view profile_dir_utf8,
                                    const CrashLoopTracker& tracker,
                                    bool can_safely_overwrite) {
  if (!can_safely_overwrite) {
    return RecoveryIoStatus::kNewerSchemaVersion;
  }
  if (profile_dir_utf8.empty()) {
    return RecoveryIoStatus::kIoError;
  }

  const std::filesystem::path state_path =
      Utf8ToPath(profile_dir_utf8) / Utf8ToPath(kCrashStateFileName);

  std::string existing;
  if (ReadBoundedFile(state_path, kMaxCrashStateBytes, &existing) ==
      ReadFileStatus::kOk) {
    const CrashStateParseResult parsed = CrashLoopTracker::ParseState(existing);
    if (parsed.status == SnapshotParseStatus::kNewerSchemaVersion) {
      return RecoveryIoStatus::kNewerSchemaVersion;
    }
  }

  return WriteFileAtomically(state_path, tracker.SerializeState())
             ? RecoveryIoStatus::kOk
             : RecoveryIoStatus::kIoError;
}

RecoveryIoStatus LoadCrashStateFile(std::string_view profile_dir_utf8,
                                    CrashLoopTracker* tracker,
                                    const RecoveryLoadOptions& options,
                                    bool* can_safely_overwrite_out) {
  if (can_safely_overwrite_out) {
    *can_safely_overwrite_out = true;
  }
  if (profile_dir_utf8.empty() || !tracker) {
    return RecoveryIoStatus::kIoError;
  }

  const std::filesystem::path state_path =
      Utf8ToPath(profile_dir_utf8) / Utf8ToPath(kCrashStateFileName);
  std::string raw;
  const ReadFileStatus read_status =
      ReadBoundedFile(state_path, kMaxCrashStateBytes, &raw);
  if (read_status == ReadFileStatus::kNotFound) {
    tracker->Reset();
    return RecoveryIoStatus::kNotFound;
  }
  if (read_status == ReadFileStatus::kIoError) {
    tracker->Reset();
    return RecoveryIoStatus::kIoError;
  }
  if (read_status == ReadFileStatus::kTooLarge) {
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(state_path, nullptr);
    }
    tracker->Reset();
    return RecoveryIoStatus::kCorrupt;
  }

  const CrashStateParseResult parsed = CrashLoopTracker::ParseState(raw);
  if (parsed.status == SnapshotParseStatus::kNewerSchemaVersion) {
    if (can_safely_overwrite_out) {
      *can_safely_overwrite_out = false;
    }
    tracker->ApplyParsedState(parsed);
    return RecoveryIoStatus::kNewerSchemaVersion;
  }
  if (parsed.status == SnapshotParseStatus::kCorrupt) {
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(state_path, nullptr);
    }
    tracker->Reset();
    return RecoveryIoStatus::kCorrupt;
  }

  tracker->ApplyParsedState(parsed);
  if (parsed.status == SnapshotParseStatus::kRecoveredPartial) {
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(state_path, nullptr);
    }
    return RecoveryIoStatus::kRecoveredPartial;
  }
  return RecoveryIoStatus::kOk;
}

// --- Forget-This-Session privacy purge ------------------------------------

PurgeResult PurgeForForgetSession(std::string_view profile_dir_utf8) {
  PurgeResult result;
  if (profile_dir_utf8.empty()) {
    result.ok = false;
    return result;
  }

  const std::filesystem::path profile_dir = Utf8ToPath(profile_dir_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(profile_dir, ec)) {
    result.ok = !ec;
    return result;
  }
  if (!std::filesystem::is_directory(profile_dir, ec)) {
    result.ok = false;
    return result;
  }

  // Collect canonical targets plus any orphaned session_guard .corrupt.bak /
  // .tmp.* / crash-marker files inside the profile directory.
  std::set<std::string> seen_lower;
  std::vector<std::filesystem::path> targets;

  auto add_target = [&](const std::filesystem::path& p) {
    const std::string key = ToLowerAsciiString(PathToUtf8(p.filename()));
    if (seen_lower.insert(key).second) {
      targets.push_back(p);
    }
  };

  constexpr std::string_view kCanonicalFiles[] = {
      "boring_session_backup.json",
      "boring_session_backup.prev.json",
      "boring_session_backup.json.corrupt.bak",
      "boring_session_backup.prev.json.corrupt.bak",
      "boring_session_crash_state.json",
      "boring_session_crash_state.json.corrupt.bak",
  };
  for (std::string_view name : kCanonicalFiles) {
    add_target(profile_dir / Utf8ToPath(name));
  }

  for (const auto& entry : std::filesystem::directory_iterator(
           profile_dir,
           std::filesystem::directory_options::skip_permission_denied, ec)) {
    std::error_code entry_ec;
    const std::filesystem::file_status entry_st =
        std::filesystem::symlink_status(entry.path(), entry_ec);
    if (entry_ec || (!std::filesystem::is_regular_file(entry_st) &&
                     !std::filesystem::is_symlink(entry_st))) {
      continue;
    }
    const std::string name_utf8 = PathToUtf8(entry.path().filename());
    if (IsSessionGuardArtifactName(name_utf8)) {
      add_target(entry.path());
    }
  }
  if (ec) {
    result.ok = false;
  }

  for (const std::filesystem::path& target : targets) {
    std::error_code st_ec;
    const std::filesystem::file_status st =
        std::filesystem::symlink_status(target, st_ec);
    if (st.type() == std::filesystem::file_type::not_found) {
      continue;
    }
    if (st_ec) {
      result.ok = false;
      result.failed_paths.push_back(PathToUtf8(target));
      continue;
    }

    bool overwritten = false;
    if (SecureOverwriteAndDelete(target, &overwritten)) {
      if (overwritten) {
        ++result.files_overwritten;
      }
      ++result.files_removed;
      result.removed_paths.push_back(PathToUtf8(target));
    } else {
      result.ok = false;
      result.failed_paths.push_back(PathToUtf8(target));
    }
  }

  std::sort(result.removed_paths.begin(), result.removed_paths.end());
  std::sort(result.failed_paths.begin(), result.failed_paths.end());
  return result;
}

// --- SessionRecoveryStore -------------------------------------------------

SessionRecoveryStore::SessionRecoveryStore(std::string profile_dir_utf8,
                                           CrashLoopConfig crash_config)
    : profile_dir_utf8_(std::move(profile_dir_utf8)),
      crash_tracker_(crash_config) {}

SessionRecoveryStore::~SessionRecoveryStore() = default;

StartupRecoveryResult SessionRecoveryStore::BeginSession(
    int64_t now_ms,
    const RecoveryLoadOptions& options) {
  StartupRecoveryResult out;

  bool can_overwrite_crash = true;
  out.crash_state_status = LoadCrashStateFile(
      profile_dir_utf8_, &crash_tracker_, options, &can_overwrite_crash);
  can_safely_overwrite_crash_state_ = can_overwrite_crash;
  out.can_safely_overwrite_crash_state = can_safely_overwrite_crash_state_;

  RecoveryLoadResult snap_res =
      LoadSessionSnapshotFile(profile_dir_utf8_, options);
  can_safely_overwrite_snapshot_ = snap_res.can_safely_overwrite();
  out.can_safely_overwrite_snapshot = can_safely_overwrite_snapshot_;
  out.snapshot_status = snap_res.status;
  out.snapshot_source = snap_res.source;
  out.used_previous_backup = snap_res.used_previous_backup;
  out.corrupt_backup_path = std::move(snap_res.corrupt_backup_path);

  const bool has_recoverable_tabs =
      snap_res.has_usable_snapshot() && !snap_res.snapshot.IsEmpty();

  out.decision = crash_tracker_.RecordStartup(now_ms, has_recoverable_tabs);
  if (out.decision.action != RecoveryAction::kCleanStart) {
    out.snapshot = std::move(snap_res.snapshot);
  }

  if (can_safely_overwrite_crash_state_) {
    const RecoveryIoStatus save_st = SaveCrashStateFile(
        profile_dir_utf8_, crash_tracker_, can_safely_overwrite_crash_state_);
    if (save_st != RecoveryIoStatus::kOk) {
      out.crash_state_status = save_st;
    }
  }
  return out;
}

RecoveryIoStatus SessionRecoveryStore::SaveSnapshot(
    const SessionSnapshot& snapshot) {
  const RecoveryIoStatus st = SaveSessionSnapshotFile(
      profile_dir_utf8_, snapshot, can_safely_overwrite_snapshot_);
  if (st == RecoveryIoStatus::kNewerSchemaVersion) {
    can_safely_overwrite_snapshot_ = false;
  }
  return st;
}

RecoveryLoadResult SessionRecoveryStore::LoadSnapshot(
    const RecoveryLoadOptions& options) const {
  return LoadSessionSnapshotFile(profile_dir_utf8_, options);
}

RecoveryIoStatus SessionRecoveryStore::RecordCleanShutdown(int64_t now_ms) {
  crash_tracker_.RecordCleanShutdown(now_ms);
  const RecoveryIoStatus st = SaveCrashStateFile(
      profile_dir_utf8_, crash_tracker_, can_safely_overwrite_crash_state_);
  if (st == RecoveryIoStatus::kNewerSchemaVersion) {
    can_safely_overwrite_crash_state_ = false;
  }
  return st;
}

RecoveryIoStatus SessionRecoveryStore::MarkSessionStable(int64_t now_ms) {
  crash_tracker_.MarkSessionStable(now_ms);
  const RecoveryIoStatus st = SaveCrashStateFile(
      profile_dir_utf8_, crash_tracker_, can_safely_overwrite_crash_state_);
  if (st == RecoveryIoStatus::kNewerSchemaVersion) {
    can_safely_overwrite_crash_state_ = false;
  }
  return st;
}

PurgeResult SessionRecoveryStore::PurgeForForgetSession() {
  PurgeResult res =
      boring::session_guard::PurgeForForgetSession(profile_dir_utf8_);
  crash_tracker_.Reset();
  if (res.ok) {
    can_safely_overwrite_snapshot_ = true;
    can_safely_overwrite_crash_state_ = true;
  }
  return res;
}

}  // namespace boring::session_guard
