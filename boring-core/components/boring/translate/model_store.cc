// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/model_store.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(BORING_TRANSLATE_STANDALONE)
#include <atomic>
#if defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#else
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "third_party/boringssl/src/include/openssl/sha2.h"
#endif

namespace boring::translate {

namespace {

constexpr size_t kMaxIndexJsonBytes = 2 * 1024 * 1024;
constexpr char kHexChars[] = "0123456789abcdef";

std::string BytesToHex(std::span<const uint8_t> bytes) {
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(kHexChars[(b >> 4) & 0x0Fu]);
    out.push_back(kHexChars[b & 0x0Fu]);
  }
  return out;
}

bool ContainsPathTraversalToken(std::string_view s) {
  return s.find("..") != std::string_view::npos ||
         s.find('/') != std::string_view::npos ||
         s.find('\\') != std::string_view::npos ||
         s.find(':') != std::string_view::npos;
}

StoreError MapManifestError(const ModelManifest& manifest, ManifestError err) {
  switch (err) {
    case ManifestError::kOk:
      return StoreError::kOk;
    case ManifestError::kInvalidRelativePath:
      return StoreError::kPathTraversal;
    case ManifestError::kInvalidChecksum:
      return StoreError::kChecksumInvalid;
    case ManifestError::kInvalidDownloadUrl:
      return StoreError::kInvalidDownloadUrl;
    case ManifestError::kInvalidLanguagePair:
      if (ContainsPathTraversalToken(manifest.pair_id) ||
          ContainsPathTraversalToken(manifest.from_lang) ||
          ContainsPathTraversalToken(manifest.to_lang)) {
        return StoreError::kPathTraversal;
      }
      return StoreError::kInvalidManifest;
    case ManifestError::kInvalidVersion:
      if (ContainsPathTraversalToken(manifest.version)) {
        return StoreError::kPathTraversal;
      }
      return StoreError::kInvalidManifest;
    default:
      return StoreError::kInvalidManifest;
  }
}

bool HasBackslash(std::string_view path) {
  return path.find('\\') != std::string_view::npos;
}

std::string JoinPath(std::string_view base, std::string_view child) {
  if (base.empty()) {
    return std::string(child);
  }
  const char sep = HasBackslash(base) ? '\\' : '/';
  std::string out(base);
  while (!out.empty() && (out.back() == '/' || out.back() == '\\')) {
    out.pop_back();
  }
  out.push_back(sep);
  for (char c : child) {
    out.push_back(c == '/' ? sep : c);
  }
  return out;
}

#if defined(BORING_TRANSLATE_STANDALONE)

std::string ParentDir(std::string_view path) {
  const size_t sep = path.find_last_of("/\\");
  if (sep == std::string_view::npos || sep == 0) {
    return {};
  }
  return std::string(path.substr(0, sep));
}

// Pure C++20 FIPS 180-4 SHA-256 implementation for standalone test builds.
std::array<uint8_t, 32> Sha256Pure(std::span<const uint8_t> data) {
  static constexpr std::array<uint32_t, 64> kK = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
      0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
      0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
      0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
      0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
      0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
      0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
      0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
      0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
      0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
      0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
      0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
  };

  auto rotr = [](uint32_t x, uint32_t n) -> uint32_t {
    return (x >> n) | (x << (32u - n));
  };

  std::array<uint32_t, 8> state = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };

  auto compress = [&](const uint8_t block[64]) {
    std::array<uint32_t, 64> w{};
    for (size_t i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
             (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
      const uint32_t s0 =
          rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 =
          rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];
    for (size_t i = 0; i < 64; ++i) {
      const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = h + S1 + ch + kK[i] + w[i];
      const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = S0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  };

  size_t offset = 0;
  while (data.size() - offset >= 64) {
    compress(data.data() + offset);
    offset += 64;
  }

  std::array<uint8_t, 128> tail{};
  const size_t rem = data.size() - offset;
  if (rem > 0) {
    std::copy_n(data.data() + offset, rem, tail.data());
  }
  tail[rem] = 0x80u;
  const size_t total_tail = (rem < 56) ? 64 : 128;
  const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
  for (size_t i = 0; i < 8; ++i) {
    tail[total_tail - 8 + i] =
        static_cast<uint8_t>((bit_len >> (56 - i * 8)) & 0xFFu);
  }
  compress(tail.data());
  if (total_tail == 128) {
    compress(tail.data() + 64);
  }

  std::array<uint8_t, 32> digest{};
  for (size_t i = 0; i < 8; ++i) {
    digest[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
    digest[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
    digest[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
    digest[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
  }
  return digest;
}

#if defined(_WIN32)
std::optional<std::wstring> Utf8ToWide(std::string_view utf8) {
  if (utf8.empty()) {
    return std::wstring();
  }
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
      static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) {
    return std::nullopt;
  }
  std::wstring out(static_cast<size_t>(needed), L'\0');
  const int written = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
      static_cast<int>(utf8.size()), out.data(), needed);
  if (written != needed) {
    return std::nullopt;
  }
  return out;
}

bool WriteAllHandle(HANDLE handle, std::span<const uint8_t> data) {
  size_t offset = 0;
  while (offset < data.size()) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(data.size() - offset, 1024u * 1024u));
    DWORD written = 0;
    if (!::WriteFile(handle, data.data() + offset, chunk, &written, nullptr) ||
        written == 0) {
      return false;
    }
    offset += written;
  }
  return true;
}

bool CreateDirRecursiveWide(const std::wstring& path) {
  if (path.empty()) {
    return false;
  }
  const DWORD attrs = ::GetFileAttributesW(path.c_str());
  if (attrs != INVALID_FILE_ATTRIBUTES) {
    return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
  }
  const size_t sep = path.find_last_of(L"\\/");
  if (sep != std::wstring::npos && sep > 0) {
    const std::wstring parent = path.substr(0, sep);
    // Avoid recursing on bare drive prefix like "C:".
    if (!(parent.size() == 2 && parent[1] == L':')) {
      if (!CreateDirRecursiveWide(parent)) {
        return false;
      }
    }
  }
  if (::CreateDirectoryW(path.c_str(), nullptr)) {
    return true;
  }
  const DWORD err = ::GetLastError();
  if (err == ERROR_ALREADY_EXISTS) {
    const DWORD check = ::GetFileAttributesW(path.c_str());
    return check != INVALID_FILE_ATTRIBUTES &&
           (check & FILE_ATTRIBUTE_DIRECTORY) != 0;
  }
  return false;
}

bool DeleteRecursiveWide(const std::wstring& path) {
  const DWORD attrs = ::GetFileAttributesW(path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    return true;
  }
  if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
    return ::DeleteFileW(path.c_str()) != 0;
  }
  // Never traverse reparse points / junctions.
  if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return ::RemoveDirectoryW(path.c_str()) != 0;
  }
  const std::wstring pattern = path + L"\\*";
  WIN32_FIND_DATAW fd{};
  HANDLE find = ::FindFirstFileW(pattern.c_str(), &fd);
  if (find != INVALID_HANDLE_VALUE) {
    do {
      const std::wstring_view name(fd.cFileName);
      if (name == L"." || name == L"..") {
        continue;
      }
      const std::wstring child = path + L"\\" + std::wstring(name);
      if (!DeleteRecursiveWide(child)) {
        ::FindClose(find);
        return false;
      }
    } while (::FindNextFileW(find, &fd));
    ::FindClose(find);
  }
  return ::RemoveDirectoryW(path.c_str()) != 0;
}
#endif  // defined(_WIN32)

bool CreateDirectoriesUtf8(std::string_view path_utf8) {
#if defined(_WIN32)
  auto wide = Utf8ToWide(path_utf8);
  if (!wide) return false;
  return CreateDirRecursiveWide(*wide);
#else
  std::string path(path_utf8);
  if (path.empty()) return false;
  struct stat st {};
  if (::stat(path.c_str(), &st) == 0) {
    return S_ISDIR(st.st_mode);
  }
  const std::string parent = ParentDir(path);
  if (!parent.empty() && !CreateDirectoriesUtf8(parent)) {
    return false;
  }
  return ::mkdir(path.c_str(), 0700) == 0 ||
         (::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode));
#endif
}

bool PathExistsUtf8(std::string_view path_utf8) {
#if defined(_WIN32)
  auto wide = Utf8ToWide(path_utf8);
  if (!wide) return false;
  return ::GetFileAttributesW(wide->c_str()) != INVALID_FILE_ATTRIBUTES;
#else
  struct stat st {};
  return ::stat(std::string(path_utf8).c_str(), &st) == 0;
#endif
}

bool DeleteFileUtf8(std::string_view path_utf8) {
#if defined(_WIN32)
  auto wide = Utf8ToWide(path_utf8);
  if (!wide) return false;
  if (::GetFileAttributesW(wide->c_str()) == INVALID_FILE_ATTRIBUTES) {
    return true;
  }
  return ::DeleteFileW(wide->c_str()) != 0;
#else
  const std::string p(path_utf8);
  return ::unlink(p.c_str()) == 0 || !PathExistsUtf8(path_utf8);
#endif
}

bool DeletePathRecursivelyUtf8(std::string_view path_utf8) {
#if defined(_WIN32)
  auto wide = Utf8ToWide(path_utf8);
  if (!wide) return false;
  return DeleteRecursiveWide(*wide);
#else
  const std::string p(path_utf8);
  struct stat st {};
  if (::lstat(p.c_str(), &st) != 0) {
    return true;
  }
  if (!S_ISDIR(st.st_mode)) {
    return ::unlink(p.c_str()) == 0;
  }
  DIR* dir = ::opendir(p.c_str());
  if (!dir) {
    return false;
  }
  while (struct dirent* ent = ::readdir(dir)) {
    const std::string_view name(ent->d_name);
    if (name == "." || name == "..") continue;
    if (!DeletePathRecursivelyUtf8(p + "/" + std::string(name))) {
      ::closedir(dir);
      return false;
    }
  }
  ::closedir(dir);
  return ::rmdir(p.c_str()) == 0;
#endif
}

bool WriteFileAtomicallyUtf8(std::string_view path_utf8,
                             std::span<const uint8_t> data) {
  if (path_utf8.empty()) {
    return false;
  }
  const std::string parent = ParentDir(path_utf8);
  if (!parent.empty() && !CreateDirectoriesUtf8(parent)) {
    return false;
  }
  static std::atomic<uint64_t> g_tmp_seq{0};
#if defined(_WIN32)
  auto wide = Utf8ToWide(path_utf8);
  if (!wide) {
    return false;
  }
  const DWORD pid = ::GetCurrentProcessId();
  std::wstring tmp_path;
  HANDLE handle = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 16; ++attempt) {
    const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    tmp_path = *wide + L".tmp." + std::to_wstring(pid) + L"." +
               std::to_wstring(seq);
    handle = ::CreateFileW(tmp_path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      break;
    }
    if (::GetLastError() != ERROR_FILE_EXISTS) {
      return false;
    }
  }
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  const bool wrote =
      WriteAllHandle(handle, data) && (::FlushFileBuffers(handle) != 0);
  ::CloseHandle(handle);
  if (!wrote) {
    ::DeleteFileW(tmp_path.c_str());
    return false;
  }
  if (!::MoveFileExW(tmp_path.c_str(), wide->c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ::DeleteFileW(tmp_path.c_str());
    return false;
  }
  return true;
#else
  const std::string target(path_utf8);
  const pid_t pid = ::getpid();
  const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string tmp =
      target + ".tmp." + std::to_string(pid) + "." + std::to_string(seq);
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    return false;
  }
  size_t offset = 0;
  bool ok = true;
  while (offset < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (n <= 0) {
      ok = false;
      break;
    }
    offset += static_cast<size_t>(n);
  }
  if (ok && ::fsync(fd) != 0) {
    ok = false;
  }
  ::close(fd);
  if (!ok || ::rename(tmp.c_str(), target.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return false;
  }
  return true;
#endif
}

bool ReadFileBoundedUtf8(std::string_view path_utf8,
                         size_t max_bytes,
                         std::vector<uint8_t>* out,
                         bool* too_large_out = nullptr) {
  if (too_large_out) {
    *too_large_out = false;
  }
  if (path_utf8.empty() || !out) {
    return false;
  }
  out->clear();
#if defined(_WIN32)
  auto wide = Utf8ToWide(path_utf8);
  if (!wide) {
    return false;
  }
  HANDLE handle = ::CreateFileW(
      wide->c_str(), GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  LARGE_INTEGER size{};
  if (!::GetFileSizeEx(handle, &size) || size.QuadPart < 0) {
    ::CloseHandle(handle);
    return false;
  }
  if (static_cast<uint64_t>(size.QuadPart) > max_bytes) {
    ::CloseHandle(handle);
    if (too_large_out) {
      *too_large_out = true;
    }
    return false;
  }
  const size_t total = static_cast<size_t>(size.QuadPart);
  out->resize(total);
  size_t offset = 0;
  while (offset < total) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(total - offset, 1024u * 1024u));
    DWORD read_now = 0;
    if (!::ReadFile(handle, out->data() + offset, chunk, &read_now, nullptr) ||
        read_now == 0) {
      ::CloseHandle(handle);
      out->clear();
      return false;
    }
    offset += read_now;
  }
  ::CloseHandle(handle);
  return true;
#else
  FILE* fp = std::fopen(std::string(path_utf8).c_str(), "rb");
  if (!fp) {
    return false;
  }
  std::array<uint8_t, 16384> buf{};
  while (true) {
    const size_t n = std::fread(buf.data(), 1, buf.size(), fp);
    if (n > 0) {
      if (out->size() + n > max_bytes) {
        std::fclose(fp);
        out->clear();
        if (too_large_out) {
          *too_large_out = true;
        }
        return false;
      }
      out->insert(out->end(), buf.begin(), buf.begin() + n);
    }
    if (n < buf.size()) {
      const bool err = std::ferror(fp) != 0;
      std::fclose(fp);
      if (err) {
        out->clear();
        return false;
      }
      return true;
    }
  }
#endif
}

#else  // Chromium build

bool CreateDirectoriesUtf8(std::string_view path_utf8) {
  return base::CreateDirectory(base::FilePath::FromUTF8Unsafe(path_utf8));
}

bool PathExistsUtf8(std::string_view path_utf8) {
  return base::PathExists(base::FilePath::FromUTF8Unsafe(path_utf8));
}

bool DeleteFileUtf8(std::string_view path_utf8) {
  return base::DeleteFile(base::FilePath::FromUTF8Unsafe(path_utf8));
}

bool DeletePathRecursivelyUtf8(std::string_view path_utf8) {
  return base::DeletePathRecursively(base::FilePath::FromUTF8Unsafe(path_utf8));
}

bool WriteFileAtomicallyUtf8(std::string_view path_utf8,
                             std::span<const uint8_t> data) {
  const base::FilePath path = base::FilePath::FromUTF8Unsafe(path_utf8);
  const base::FilePath dir = path.DirName();
  if (!dir.empty() && !base::CreateDirectory(dir)) {
    return false;
  }
  static constexpr uint8_t kEmpty = 0;
  const char* ptr = reinterpret_cast<const char*>(
      data.empty() ? &kEmpty : data.data());
  return base::ImportantFileWriter::WriteFileAtomically(
      path, std::string_view(ptr, data.size()));
}

bool ReadFileBoundedUtf8(std::string_view path_utf8,
                         size_t max_bytes,
                         std::vector<uint8_t>* out,
                         bool* too_large_out = nullptr) {
  if (too_large_out) {
    *too_large_out = false;
  }
  if (!out) {
    return false;
  }
  out->clear();
  const base::FilePath path = base::FilePath::FromUTF8Unsafe(path_utf8);
  const std::optional<int64_t> file_size = base::GetFileSize(path);
  if (!file_size.has_value() || *file_size < 0) {
    return false;
  }
  if (static_cast<uint64_t>(*file_size) > max_bytes) {
    if (too_large_out) {
      *too_large_out = true;
    }
    return false;
  }
  std::string raw;
  if (!base::ReadFileToStringWithMaxSize(path, &raw, max_bytes)) {
    return false;
  }
  out->assign(raw.begin(), raw.end());
  return true;
}

#endif  // defined(BORING_TRANSLATE_STANDALONE)

// Lightweight bounded JSON cursor for store_index.json.
class IndexJsonCursor {
 public:
  explicit IndexJsonCursor(std::string_view input) : input_(input) {}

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

  bool AtEnd() {
    SkipWs();
    return pos_ == input_.size();
  }

  bool Consume(char expected) {
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == expected) {
      ++pos_;
      return true;
    }
    return false;
  }

  bool ParseString(std::string* out) {
    if (!Consume('"')) return false;
    std::string res;
    while (pos_ < input_.size()) {
      const char c = input_[pos_++];
      if (c == '"') {
        *out = std::move(res);
        return true;
      }
      if (static_cast<unsigned char>(c) < 0x20u) return false;
      if (c != '\\') {
        res.push_back(c);
        continue;
      }
      if (pos_ >= input_.size()) return false;
      const char e = input_[pos_++];
      switch (e) {
        case '"':
          res.push_back('"');
          break;
        case '\\':
          res.push_back('\\');
          break;
        case '/':
          res.push_back('/');
          break;
        case 'n':
          res.push_back('\n');
          break;
        case 'r':
          res.push_back('\r');
          break;
        case 't':
          res.push_back('\t');
          break;
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseInt64(int64_t* out) {
    SkipWs();
    if (pos_ >= input_.size()) return false;
    bool neg = false;
    if (input_[pos_] == '-') {
      neg = true;
      ++pos_;
    }
    uint64_t uval = 0;
    if (!ParseUInt64(&uval)) return false;
    if (neg) {
      if (uval > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        return false;
      }
      *out = -static_cast<int64_t>(uval);
    } else {
      if (uval > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        return false;
      }
      *out = static_cast<int64_t>(uval);
    }
    return true;
  }

  bool ParseUInt64(uint64_t* out) {
    SkipWs();
    if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
      return false;
    }
    uint64_t val = 0;
    while (pos_ < input_.size() && input_[pos_] >= '0' &&
           input_[pos_] <= '9') {
      const uint64_t d = static_cast<uint64_t>(input_[pos_] - '0');
      if (val > (std::numeric_limits<uint64_t>::max() - d) / 10ULL) {
        return false;
      }
      val = val * 10ULL + d;
      ++pos_;
    }
    *out = val;
    return true;
  }

  // Captures a balanced JSON object slice verbatim so ParseManifestJson can
  // validate it with full strictness.
  bool CaptureObjectSlice(std::string_view* out_slice) {
    SkipWs();
    if (pos_ >= input_.size() || input_[pos_] != '{') {
      return false;
    }
    const size_t start = pos_;
    int depth = 0;
    bool in_str = false;
    bool escape = false;
    while (pos_ < input_.size()) {
      const char c = input_[pos_++];
      if (in_str) {
        if (escape) {
          escape = false;
        } else if (c == '\\') {
          escape = true;
        } else if (c == '"') {
          in_str = false;
        }
        continue;
      }
      if (c == '"') {
        in_str = true;
      } else if (c == '{') {
        ++depth;
        if (depth > 24) return false;
      } else if (c == '}') {
        --depth;
        if (depth == 0) {
          *out_slice = input_.substr(start, pos_ - start);
          return true;
        }
      }
    }
    return false;
  }

  bool SkipSimpleValue() {
    SkipWs();
    if (pos_ >= input_.size()) return false;
    const char c = input_[pos_];
    if (c == '"') {
      std::string dummy;
      return ParseString(&dummy);
    }
    if (c == '{') {
      std::string_view slice;
      return CaptureObjectSlice(&slice);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      int64_t dummy = 0;
      return ParseInt64(&dummy);
    }
    if (input_.substr(pos_).starts_with("true")) {
      pos_ += 4;
      return true;
    }
    if (input_.substr(pos_).starts_with("false")) {
      pos_ += 5;
      return true;
    }
    if (input_.substr(pos_).starts_with("null")) {
      pos_ += 4;
      return true;
    }
    return false;
  }

 private:
  std::string_view input_;
  size_t pos_ = 0;
};

}  // namespace

std::string GetModelStoreDirUtf8(std::string_view profile_dir_utf8) {
  return JoinPath(profile_dir_utf8, kModelStoreDirName);
}

#if !defined(BORING_TRANSLATE_STANDALONE)
base::FilePath GetModelStoreDir(const base::FilePath& profile_dir) {
  return profile_dir.AppendASCII(kModelStoreDirName);
}
#endif

std::string ComputeSha256Hex(std::span<const uint8_t> data) {
  std::array<uint8_t, 32> digest{};
#if defined(BORING_TRANSLATE_STANDALONE)
  digest = Sha256Pure(data);
#else
  static constexpr uint8_t kZero = 0;
  SHA256(data.empty() ? &kZero : data.data(), data.size(), digest.data());
#endif
  return BytesToHex(digest);
}

bool VerifySha256Hex(std::span<const uint8_t> data,
                     std::string_view expected_hex) {
  const std::string norm_expected = NormalizeSha256Hex(expected_hex);
  if (norm_expected.size() != 64) {
    return false;
  }
  const std::string actual = ComputeSha256Hex(data);
  if (actual.size() != 64) {
    return false;
  }
  // Constant-time comparison across all 64 hex bytes.
  uint8_t diff = 0;
  for (size_t i = 0; i < 64; ++i) {
    diff |= static_cast<uint8_t>(actual[i] ^ norm_expected[i]);
  }
  return diff == 0;
}

StoreError CheckDownloadGate(const ModelManifest& manifest,
                             const DownloadRequest& request,
                             uint64_t max_disk_budget_bytes) {
  // Architectural invariant: automatic/background downloads are forbidden.
  if (kAllowAutomaticModelDownloads ||
      request.trigger != DownloadTrigger::kExplicitUserRequest ||
      !request.user_gesture_confirmed) {
    return StoreError::kDownloadRequiresExplicitUserRequest;
  }
  const ManifestError merr = ValidateManifest(manifest);
  if (merr != ManifestError::kOk) {
    return MapManifestError(manifest, merr);
  }
  const std::string canonical_pair =
      MakePairId(manifest.from_lang, manifest.to_lang);
  if (request.pair_id != canonical_pair) {
    return StoreError::kInvalidManifest;
  }
  if (manifest.download_url.empty() ||
      !IsValidDownloadUrl(manifest.download_url)) {
    return StoreError::kInvalidDownloadUrl;
  }
  if (manifest.TotalSizeBytes() > max_disk_budget_bytes) {
    return StoreError::kExceedsDiskBudget;
  }
  return StoreError::kOk;
}

ModelStore::ModelStore(ModelStoreConfig config) : config_(std::move(config)) {}
ModelStore::~ModelStore() = default;

StoreStats ModelStore::stats() const {
  StoreStats s;
  s.total_bytes_used = TotalBytesUsed();
  s.installed_pair_count = installed_.size();
  s.download_gate_rejections = download_gate_rejections_;
  s.network_fetch_invocations = network_fetch_invocations_;
  return s;
}

std::optional<std::string> ModelStore::ResolvePairDir(
    std::string_view pair_id) const {
  if (config_.store_root_utf8.empty() || !IsValidPairId(pair_id)) {
    return std::nullopt;
  }
  return JoinPath(config_.store_root_utf8, pair_id);
}

std::optional<std::string> ModelStore::ResolveFilePath(
    std::string_view pair_id,
    std::string_view relative_path) const {
  if (config_.store_root_utf8.empty() || !IsValidPairId(pair_id) ||
      !IsSafeModelRelativePath(relative_path)) {
    return std::nullopt;
  }
  const std::string pair_dir = JoinPath(config_.store_root_utf8, pair_id);
  const std::string full = JoinPath(pair_dir, relative_path);
  // Defense-in-depth prefix containment check.
  if (full.size() <= pair_dir.size() || !full.starts_with(pair_dir)) {
    return std::nullopt;
  }
  const char boundary = full[pair_dir.size()];
  if (boundary != '/' && boundary != '\\') {
    return std::nullopt;
  }
  return full;
}

std::optional<std::string> ModelStore::ResolveInstalledFilePath(
    std::string_view pair_id,
    std::string_view relative_path) const {
  if (!HasInstalledModel(pair_id)) {
    return std::nullopt;
  }
  return ResolveFilePath(pair_id, relative_path);
}

StoreError ModelStore::SaveIndexToDisk() const {
  if (config_.store_root_utf8.empty()) {
    return StoreError::kInvalidConfig;
  }
  if (!CreateDirectoriesUtf8(config_.store_root_utf8)) {
    return StoreError::kIoError;
  }
  std::string json;
  json.reserve(128 + installed_.size() * 384);
  json.append("{\"schema_version\":1,\"next_use_seq\":");
  json.append(std::to_string(next_use_seq_));
  json.append(",\"records\":[");
  bool first = true;
  for (const auto& [pair_id, rec] : installed_) {
    (void)pair_id;
    if (!first) {
      json.push_back(',');
    }
    first = false;
    json.append("{\"installed_at_sec\":");
    json.append(std::to_string(rec.installed_at_sec));
    json.append(",\"last_used_at_sec\":");
    json.append(std::to_string(rec.last_used_at_sec));
    json.append(",\"use_sequence\":");
    json.append(std::to_string(rec.use_sequence));
    json.append(",\"manifest\":");
    json.append(SerializeManifestJson(rec.manifest));
    json.push_back('}');
  }
  json.append("]}");

  const std::string index_path =
      JoinPath(config_.store_root_utf8, kStoreIndexFileName);
  const std::span<const uint8_t> raw(
      reinterpret_cast<const uint8_t*>(json.data()), json.size());
  return WriteFileAtomicallyUtf8(index_path, raw) ? StoreError::kOk
                                                  : StoreError::kIoError;
}

StoreError ModelStore::LoadIndexFromDisk() {
  if (config_.store_root_utf8.empty()) {
    return StoreError::kInvalidConfig;
  }
  const std::string index_path =
      JoinPath(config_.store_root_utf8, kStoreIndexFileName);
  if (!PathExistsUtf8(index_path)) {
    installed_.clear();
    next_use_seq_ = 0;
    return StoreError::kOk;
  }

  std::vector<uint8_t> bytes;
  if (!ReadFileBoundedUtf8(index_path, kMaxIndexJsonBytes, &bytes)) {
    return StoreError::kIoError;
  }
  const std::string_view text(reinterpret_cast<const char*>(bytes.data()),
                              bytes.size());
  IndexJsonCursor cur(text);
  if (!cur.Consume('{')) {
    return StoreError::kInvalidManifest;
  }

  std::map<std::string, InstalledModelRecord> loaded;
  uint64_t loaded_seq = 0;
  bool saw_records = false;
  if (!cur.Consume('}')) {
    while (true) {
      std::string key;
      if (!cur.ParseString(&key) || !cur.Consume(':')) {
        return StoreError::kInvalidManifest;
      }
      if (key == "schema_version") {
        uint64_t ver = 0;
        if (!cur.ParseUInt64(&ver) || ver != 1) {
          return StoreError::kInvalidManifest;
        }
      } else if (key == "next_use_seq") {
        if (!cur.ParseUInt64(&loaded_seq)) {
          return StoreError::kInvalidManifest;
        }
      } else if (key == "records") {
        saw_records = true;
        if (!cur.Consume('[')) {
          return StoreError::kInvalidManifest;
        }
        if (!cur.Consume(']')) {
          while (true) {
            if (!cur.Consume('{')) {
              return StoreError::kInvalidManifest;
            }
            InstalledModelRecord rec;
            bool has_manifest = false;
            if (!cur.Consume('}')) {
              while (true) {
                std::string rkey;
                if (!cur.ParseString(&rkey) || !cur.Consume(':')) {
                  return StoreError::kInvalidManifest;
                }
                if (rkey == "installed_at_sec") {
                  if (!cur.ParseInt64(&rec.installed_at_sec)) {
                    return StoreError::kInvalidManifest;
                  }
                } else if (rkey == "last_used_at_sec") {
                  if (!cur.ParseInt64(&rec.last_used_at_sec)) {
                    return StoreError::kInvalidManifest;
                  }
                } else if (rkey == "use_sequence") {
                  if (!cur.ParseUInt64(&rec.use_sequence)) {
                    return StoreError::kInvalidManifest;
                  }
                } else if (rkey == "manifest") {
                  std::string_view mslice;
                  if (!cur.CaptureObjectSlice(&mslice)) {
                    return StoreError::kInvalidManifest;
                  }
                  const ManifestError merr =
                      ParseManifestJson(mslice, &rec.manifest);
                  if (merr != ManifestError::kOk) {
                    return MapManifestError(rec.manifest, merr);
                  }
                  has_manifest = true;
                } else {
                  if (!cur.SkipSimpleValue()) {
                    return StoreError::kInvalidManifest;
                  }
                }
                if (cur.Consume('}')) break;
                if (!cur.Consume(',')) return StoreError::kInvalidManifest;
              }
            }
            if (!has_manifest) {
              return StoreError::kInvalidManifest;
            }
            rec.total_bytes = rec.manifest.TotalSizeBytes();
            if (rec.use_sequence > loaded_seq) {
              loaded_seq = rec.use_sequence;
            }
            loaded[rec.manifest.pair_id] = std::move(rec);
            if (cur.Consume(']')) break;
            if (!cur.Consume(',')) return StoreError::kInvalidManifest;
          }
        }
      } else {
        if (!cur.SkipSimpleValue()) {
          return StoreError::kInvalidManifest;
        }
      }
      if (cur.Consume('}')) break;
      if (!cur.Consume(',')) return StoreError::kInvalidManifest;
    }
  }
  if (!cur.AtEnd() || !saw_records) {
    return StoreError::kInvalidManifest;
  }

  installed_ = std::move(loaded);
  next_use_seq_ = loaded_seq;
  return StoreError::kOk;
}

void ModelStore::EvictLruExcluding(std::string_view protected_pair_id,
                                   uint64_t target_budget_bytes,
                                   std::vector<std::string>* evicted_out) {
  auto compute_usage = [&]() -> uint64_t {
    uint64_t sum = 0;
    for (const auto& [id, rec] : installed_) {
      if (id == protected_pair_id) {
        continue;
      }
      sum += rec.total_bytes;
    }
    return sum;
  };

  while (compute_usage() > target_budget_bytes) {
    // Pick least recently used record (last_used_at_sec, use_sequence, pair_id).
    auto victim = installed_.end();
    for (auto it = installed_.begin(); it != installed_.end(); ++it) {
      if (it->first == protected_pair_id) {
        continue;
      }
      if (victim == installed_.end()) {
        victim = it;
        continue;
      }
      const auto& cur_rec = it->second;
      const auto& vic_rec = victim->second;
      if (cur_rec.last_used_at_sec < vic_rec.last_used_at_sec ||
          (cur_rec.last_used_at_sec == vic_rec.last_used_at_sec &&
           (cur_rec.use_sequence < vic_rec.use_sequence ||
            (cur_rec.use_sequence == vic_rec.use_sequence &&
             it->first < victim->first)))) {
        victim = it;
      }
    }
    if (victim == installed_.end()) {
      break;
    }
    const std::string victim_id = victim->first;
    if (auto pair_dir = ResolvePairDir(victim_id); pair_dir.has_value()) {
      DeletePathRecursivelyUtf8(*pair_dir);
    }
    installed_.erase(victim);
    if (evicted_out) {
      evicted_out->push_back(victim_id);
    }
  }
}

InstallResult ModelStore::InstallModelFiles(
    const ModelManifest& manifest,
    const std::vector<ModelFilePayload>& payloads,
    int64_t now_epoch_sec) {
  InstallResult result;
  if (config_.store_root_utf8.empty()) {
    result.error = StoreError::kInvalidConfig;
    return result;
  }

  // 1. Validate manifest strictly before touching disk.
  const ManifestError merr = ValidateManifest(manifest);
  if (merr != ManifestError::kOk) {
    result.error = MapManifestError(manifest, merr);
    return result;
  }

  ModelManifest canonical = manifest;
  canonical.pair_id = MakePairId(manifest.from_lang, manifest.to_lang);
  canonical.from_lang = canonical.pair_id.substr(0, 2);
  canonical.to_lang = canonical.pair_id.substr(3, 2);
  for (auto& spec : canonical.files) {
    spec.sha256_hex = NormalizeSha256Hex(spec.sha256_hex);
  }

  const uint64_t new_total_bytes = canonical.TotalSizeBytes();
  if (new_total_bytes > config_.max_disk_budget_bytes) {
    result.error = StoreError::kExceedsDiskBudget;
    return result;
  }

  // 2. Index and validate every payload path before verifying checksums.
  std::map<std::string, const ModelFilePayload*> payload_by_path;
  for (const auto& payload : payloads) {
    if (!IsSafeModelRelativePath(payload.relative_path)) {
      result.error = StoreError::kPathTraversal;
      return result;
    }
    if (!payload_by_path.emplace(payload.relative_path, &payload).second) {
      result.error = StoreError::kUnexpectedFile;
      return result;
    }
  }
  if (payload_by_path.size() > canonical.files.size()) {
    result.error = StoreError::kUnexpectedFile;
    return result;
  }

  // 3. Verify every manifest file is present, exact size, and valid SHA-256.
  for (const auto& spec : canonical.files) {
    auto it = payload_by_path.find(spec.relative_path);
    if (it == payload_by_path.end()) {
      result.error = StoreError::kMissingFile;
      return result;
    }
    const auto& data = it->second->bytes;
    if (data.size() != spec.size_bytes) {
      result.error = StoreError::kSizeMismatch;
      return result;
    }
    if (!VerifySha256Hex(data, spec.sha256_hex)) {
      result.error = StoreError::kChecksumMismatch;
      return result;
    }
  }

  // 4. All integrity checks passed! Now ensure root dir and enforce LRU cap.
  if (!CreateDirectoriesUtf8(config_.store_root_utf8)) {
    result.error = StoreError::kIoError;
    return result;
  }

  const uint64_t budget_for_others =
      config_.max_disk_budget_bytes - new_total_bytes;
  EvictLruExcluding(canonical.pair_id, budget_for_others,
                    &result.evicted_pairs);

  const bool had_existing = installed_.contains(canonical.pair_id);
  std::set<std::string> previous_files;
  if (had_existing) {
    for (const auto& old_spec : installed_[canonical.pair_id].manifest.files) {
      previous_files.insert(old_spec.relative_path);
    }
  }

  // 5. Atomically write each file via sibling temp file + atomic rename.
  std::set<std::string> new_files;
  for (const auto& spec : canonical.files) {
    auto full_path = ResolveFilePath(canonical.pair_id, spec.relative_path);
    if (!full_path.has_value()) {
      result.error = StoreError::kPathTraversal;
      return result;
    }
    const auto& data = payload_by_path[spec.relative_path]->bytes;
    if (!WriteFileAtomicallyUtf8(*full_path, data)) {
      if (!had_existing) {
        if (auto pair_dir = ResolvePairDir(canonical.pair_id);
            pair_dir.has_value()) {
          DeletePathRecursivelyUtf8(*pair_dir);
        }
      }
      result.error = StoreError::kIoError;
      return result;
    }
    new_files.insert(spec.relative_path);
  }

  // Remove obsolete files from a prior version of the same pair.
  for (const std::string& old_rel : previous_files) {
    if (!new_files.contains(old_rel)) {
      if (auto old_full = ResolveFilePath(canonical.pair_id, old_rel);
          old_full.has_value()) {
        DeleteFileUtf8(*old_full);
      }
    }
  }

  // 6. Commit updated record into store_index.json atomically.
  InstalledModelRecord rec;
  rec.manifest = std::move(canonical);
  rec.total_bytes = new_total_bytes;
  rec.installed_at_sec = now_epoch_sec;
  rec.last_used_at_sec = now_epoch_sec;
  rec.use_sequence = ++next_use_seq_;
  installed_[rec.manifest.pair_id] = std::move(rec);

  const StoreError save_err = SaveIndexToDisk();
  if (save_err != StoreError::kOk) {
    result.error = save_err;
    return result;
  }

  result.error = StoreError::kOk;
  return result;
}

InstallResult ModelStore::RequestModelDownload(const ModelManifest& manifest,
                                               const DownloadRequest& request,
                                               const FetchPayloadsFn& fetcher,
                                               int64_t now_epoch_sec) {
  InstallResult result;
  const StoreError gate_err =
      CheckDownloadGate(manifest, request, config_.max_disk_budget_bytes);
  if (gate_err != StoreError::kOk) {
    ++download_gate_rejections_;
    result.error = gate_err;
    return result;
  }
  if (!fetcher) {
    result.error = StoreError::kDownloadFailed;
    return result;
  }

  ++network_fetch_invocations_;
  std::vector<ModelFilePayload> payloads;
  if (!fetcher(manifest, &payloads)) {
    result.error = StoreError::kDownloadFailed;
    return result;
  }
  return InstallModelFiles(manifest, payloads, now_epoch_sec);
}

StoreError ModelStore::VerifyInstalledModel(std::string_view pair_id) const {
  if (!IsValidPairId(pair_id)) {
    return ContainsPathTraversalToken(pair_id) ? StoreError::kPathTraversal
                                               : StoreError::kNotFound;
  }
  auto it = installed_.find(std::string(pair_id));
  if (it == installed_.end()) {
    return StoreError::kNotFound;
  }
  const ModelManifest& manifest = it->second.manifest;
  for (const auto& spec : manifest.files) {
    auto full_path = ResolveFilePath(manifest.pair_id, spec.relative_path);
    if (!full_path.has_value()) {
      return StoreError::kPathTraversal;
    }
    if (!PathExistsUtf8(*full_path)) {
      return StoreError::kMissingFile;
    }
    std::vector<uint8_t> bytes;
    bool too_large = false;
    if (!ReadFileBoundedUtf8(*full_path, static_cast<size_t>(spec.size_bytes),
                             &bytes, &too_large)) {
      return too_large ? StoreError::kSizeMismatch : StoreError::kIoError;
    }
    if (bytes.size() != spec.size_bytes) {
      return StoreError::kSizeMismatch;
    }
    if (!VerifySha256Hex(bytes, spec.sha256_hex)) {
      return StoreError::kChecksumMismatch;
    }
  }
  return StoreError::kOk;
}

StoreError ModelStore::TouchModel(std::string_view pair_id,
                                  int64_t now_epoch_sec) {
  if (!IsValidPairId(pair_id)) {
    return StoreError::kNotFound;
  }
  auto it = installed_.find(std::string(pair_id));
  if (it == installed_.end()) {
    return StoreError::kNotFound;
  }
  it->second.last_used_at_sec = now_epoch_sec;
  it->second.use_sequence = ++next_use_seq_;
  return SaveIndexToDisk();
}

StoreError ModelStore::RemoveModel(std::string_view pair_id) {
  if (!IsValidPairId(pair_id)) {
    return ContainsPathTraversalToken(pair_id) ? StoreError::kPathTraversal
                                               : StoreError::kNotFound;
  }
  auto it = installed_.find(std::string(pair_id));
  if (it == installed_.end()) {
    return StoreError::kNotFound;
  }
  if (auto pair_dir = ResolvePairDir(pair_id); pair_dir.has_value()) {
    if (!DeletePathRecursivelyUtf8(*pair_dir)) {
      return StoreError::kIoError;
    }
  }
  installed_.erase(it);
  return SaveIndexToDisk();
}

std::vector<std::string> ModelStore::EvictToBudget(uint64_t budget_bytes) {
  std::vector<std::string> evicted;
  EvictLruExcluding({}, budget_bytes, &evicted);
  if (!evicted.empty()) {
    SaveIndexToDisk();
  }
  return evicted;
}

bool ModelStore::HasInstalledModel(std::string_view pair_id) const {
  if (!IsValidPairId(pair_id)) {
    return false;
  }
  return installed_.contains(std::string(pair_id));
}

std::optional<InstalledModelRecord> ModelStore::GetInstalledModel(
    std::string_view pair_id) const {
  if (!IsValidPairId(pair_id)) {
    return std::nullopt;
  }
  auto it = installed_.find(std::string(pair_id));
  if (it == installed_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::vector<InstalledModelRecord> ModelStore::ListInstalledModels() const {
  std::vector<InstalledModelRecord> out;
  out.reserve(installed_.size());
  for (const auto& [id, rec] : installed_) {
    (void)id;
    out.push_back(rec);
  }
  return out;
}

uint64_t ModelStore::TotalBytesUsed() const {
  uint64_t total = 0;
  for (const auto& [id, rec] : installed_) {
    (void)id;
    total += rec.total_bytes;
  }
  return total;
}

std::vector<std::string> ModelStore::GetMissingPairsForPlan(
    const TranslationPlan& plan) const {
  std::vector<std::string> missing;
  if (!plan.ok()) {
    return missing;
  }
  for (const auto& hop : plan.hops) {
    if (!HasInstalledModel(hop.pair_id)) {
      missing.push_back(hop.pair_id);
    }
  }
  return missing;
}

}  // namespace boring::translate
