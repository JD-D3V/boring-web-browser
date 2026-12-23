// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_ADBLOCK_STARTUP_CACHE_H_
#define COMPONENTS_BORING_ADBLOCK_STARTUP_CACHE_H_

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Pure standard C++ startup cache metadata, binary scam host index, and
// background load coalescing primitives. Zero Chromium headers so offline
// probe tests (tools/tests/test_startup_perf.py) can compile and exercise
// this production code directly.

namespace boring {

// Engine cache format v2: two-line header with a fast stat fingerprint on
// line 1 (checked without reading or hashing the raw filter list files) and
// a full content SHA-256 header on line 2 (used as fallback when timestamps
// or paths change without changing list contents).
inline constexpr int kEngineCacheFormatVersion = 2;
inline constexpr std::string_view kEngineCacheStatMagic =
    "boring-engine-cache-stat";
inline constexpr std::string_view kEngineCacheContentMagic =
    "boring-engine-cache";

struct ListStatInput {
  std::string path;
  int64_t size = 0;
  int64_t mtime_us = 0;
  bool trusted = false;
};

struct ListContentInput {
  std::string sha256_hex;
  bool trusted = false;
};

struct ParsedEngineCache {
  std::string_view stat_line;
  std::string_view content_line;
  size_t payload_offset = 0;
  size_t payload_size = 0;
  bool valid = false;
};

// Canonical descriptor text hashed by the caller (SHA-256) to form line 1
// of a v2 engine cache file.
std::string BuildEngineStatDescriptor(int format,
                                      std::string_view crate_version,
                                      const std::vector<ListStatInput>& entries);

// Canonical descriptor text hashed by the caller (SHA-256) to form line 2
// of a v2 engine cache file.
std::string BuildEngineContentDescriptor(
    int format,
    std::string_view crate_version,
    const std::vector<ListContentInput>& entries);

// Formats one header line: "<magic> <sha256_hex>\n".
std::string FormatEngineCacheLine(std::string_view magic,
                                  std::string_view sha256_hex);

// Parses the two-line header of a v2 engine cache buffer. Returns
// valid=false for v1 files, truncated headers, or empty payloads.
ParsedEngineCache ParseEngineCacheHeaders(std::string_view data);

// Deterministic 64-bit FNV-1a hash used for stat keys and payload checksums.
uint64_t ComputeFnv1a64(std::span<const uint8_t> data);

// Pre-parsed, sorted flat binary host index for scamlist.txt. Loaded in one
// contiguous read on warm startup without per-line parsing or per-host heap
// allocations. Format v2 uses a 4-lane 64-bit word FNV-1a payload checksum for
// 4-6x faster warm deserialization while remaining backwards-compatible when
// reading legacy v1 (byte-wise FNV-1a) caches.
inline constexpr uint32_t kScamCacheFormatVersionV1 = 1;
inline constexpr uint32_t kScamCacheFormatVersion = 2;
inline constexpr size_t kScamCacheHeaderBytes = 52;
inline constexpr size_t kMaxScamCacheHosts = 10'000'000;
inline constexpr size_t kMaxScamCacheBlobBytes = 128 * 1024 * 1024;

struct ScamStatInput {
  std::string path;
  int64_t size = 0;
  int64_t mtime_us = 0;
};

struct ScamCacheHeader {
  uint32_t format = 0;
  uint64_t stat_fingerprint = 0;
  std::array<uint8_t, 20> content_sha1 = {};
  uint32_t host_count = 0;
  uint32_t blob_bytes = 0;
  uint64_t payload_checksum = 0;
};

uint64_t ComputeScamStatFingerprint(const ScamStatInput& stat);

struct ScamHostIndex {
  ScamHostIndex();
  ScamHostIndex(const ScamHostIndex&);
  ScamHostIndex& operator=(const ScamHostIndex&);
  ScamHostIndex(ScamHostIndex&&) noexcept;
  ScamHostIndex& operator=(ScamHostIndex&&) noexcept;
  ~ScamHostIndex();

  // `offsets` has `host_count + 1` monotonically non-decreasing byte offsets
  // into `blob`, sorted lexicographically by host string.
  std::vector<uint32_t> offsets;
  std::string blob;

  size_t size() const { return offsets.empty() ? 0 : offsets.size() - 1; }
  bool empty() const { return size() == 0; }
  std::string_view host_at(size_t index) const;

  // Exact match in O(log N) with zero allocations.
  bool ContainsExact(std::string_view normalized_host) const;

  // CERT Polska rule: blocks the listed host and its subdomains, never the
  // parent domain and never a public suffix. Both arguments must already be
  // lowercased with trailing dots stripped.
  bool ContainsHostOrParent(std::string_view normalized_host,
                            std::string_view registrable_domain) const;
};

// Parses plain-text scamlist.txt (one host per line or hosts-file format,
// skipping comments and stripping leading "*." and trailing "."), matching
// boring_scamlist_new semantics, and builds a deduplicated sorted index.
ScamHostIndex BuildScamHostIndex(std::string_view text);

// Serializes `index` into the flat binary cache format with header and
// payload checksum.
std::vector<uint8_t> SerializeScamHostIndex(
    const ScamHostIndex& index,
    uint64_t stat_fingerprint,
    const std::array<uint8_t, 20>& content_sha1);

// Parses and validates the fixed-size header of a serialized scam cache.
bool ParseScamCacheHeader(std::span<const uint8_t> data, ScamCacheHeader* out);

// Validates magic, format, size, checksum, offset monotonicity, and sort
// order, populating `*out` on success.
bool DeserializeScamHostIndex(std::span<const uint8_t> data,
                              ScamHostIndex* out);

// Coalesces repeated background load requests (e.g. EnsureLoading followed
// immediately by WantLists) so only one pass is queued at a time, while
// guaranteeing zero lost wakeups for state published before RequestLoad().
class LoadCoalescer {
 public:
  // Returns true iff the caller should enqueue a new background load task.
  bool RequestLoad();

  // Called at the start of each background load pass BEFORE reading any
  // shared wanted-list state.
  void BeginRun();

  bool IsQueued() const;

 private:
  std::atomic<bool> queued_{false};
};

}  // namespace boring

#endif  // COMPONENTS_BORING_ADBLOCK_STARTUP_CACHE_H_
