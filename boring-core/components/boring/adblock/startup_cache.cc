// Copyright 2026 boring. BSD style license.

#include "components/boring/adblock/startup_cache.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring {

namespace {

constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;
constexpr std::array<uint8_t, 4> kScamMagic = {'B', 'S', 'C', 'M'};

void AppendU32LE(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value & 0xFFu));
  out.push_back(static_cast<uint8_t>((value >> 8) & 0xFFu));
  out.push_back(static_cast<uint8_t>((value >> 16) & 0xFFu));
  out.push_back(static_cast<uint8_t>((value >> 24) & 0xFFu));
}

void AppendU64LE(std::vector<uint8_t>& out, uint64_t value) {
  for (int shift = 0; shift < 64; shift += 8) {
    out.push_back(static_cast<uint8_t>((value >> shift) & 0xFFu));
  }
}

uint32_t ReadU32LE(std::span<const uint8_t> bytes) {
  return static_cast<uint32_t>(bytes[0]) |
         (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) |
         (static_cast<uint32_t>(bytes[3]) << 24);
}

uint64_t ReadU64LE(std::span<const uint8_t> bytes) {
  uint64_t value = 0;
  for (size_t i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(bytes[i]) << (i * 8);
  }
  return value;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' ||
         c == '\f';
}

std::string_view TrimAsciiWhitespace(std::string_view text) {
  while (!text.empty() && IsAsciiSpace(text.front())) {
    text.remove_prefix(1);
  }
  while (!text.empty() && IsAsciiSpace(text.back())) {
    text.remove_suffix(1);
  }
  return text;
}

std::string ToLowerAscii(std::string_view text) {
  std::string out(text);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return out;
}

// 4-lane 64-bit word FNV-1a checksum used by scam cache format v2 for fast
// warm-startup payload verification with full bit-flip sensitivity and
// endian-normalized little-endian word reads.
uint64_t ComputeFnv1a64Word4Lane(std::span<const uint8_t> data) {
  uint64_t h0 = kFnvOffsetBasis;
  uint64_t h1 = kFnvOffsetBasis ^ 0x9E3779B97F4A7C15ULL;
  uint64_t h2 = kFnvOffsetBasis ^ 0xBF58476D1CE4E5B9ULL;
  uint64_t h3 = kFnvOffsetBasis ^ 0x94D049BB133111EBULL;
  const size_t size = data.size();
  size_t i = 0;
  for (; i + 32 <= size; i += 32) {
    uint64_t w0 = 0;
    uint64_t w1 = 0;
    uint64_t w2 = 0;
    uint64_t w3 = 0;
    if constexpr (std::endian::native == std::endian::little) {
      std::memcpy(&w0, data.subspan(i, 8).data(), sizeof(w0));
      std::memcpy(&w1, data.subspan(i + 8, 8).data(), sizeof(w1));
      std::memcpy(&w2, data.subspan(i + 16, 8).data(), sizeof(w2));
      std::memcpy(&w3, data.subspan(i + 24, 8).data(), sizeof(w3));
    } else {
      w0 = ReadU64LE(data.subspan(i, 8));
      w1 = ReadU64LE(data.subspan(i + 8, 8));
      w2 = ReadU64LE(data.subspan(i + 16, 8));
      w3 = ReadU64LE(data.subspan(i + 24, 8));
    }
    h0 = (h0 ^ w0) * kFnvPrime;
    h1 = (h1 ^ w1) * kFnvPrime;
    h2 = (h2 ^ w2) * kFnvPrime;
    h3 = (h3 ^ w3) * kFnvPrime;
  }
  uint64_t hash = h0;
  hash = (hash ^ h1) * kFnvPrime;
  hash = (hash ^ h2) * kFnvPrime;
  hash = (hash ^ h3) * kFnvPrime;
  for (; i < size; ++i) {
    hash ^= static_cast<uint64_t>(data[i]);
    hash *= kFnvPrime;
  }
  hash = (hash ^ static_cast<uint64_t>(size)) * kFnvPrime;
  return hash;
}

uint64_t ComputeScamPayloadChecksum(uint32_t format,
                                    std::span<const uint8_t> payload) {
  if (format == kScamCacheFormatVersionV1) {
    return ComputeFnv1a64(payload);
  }
  return ComputeFnv1a64Word4Lane(payload);
}

}  // namespace

std::string BuildEngineStatDescriptor(
    int format,
    std::string_view crate_version,
    const std::vector<ListStatInput>& entries) {
  std::string key;
  key.reserve(128 + entries.size() * 96);
  key.append(kEngineCacheStatMagic);
  key.append(" format=");
  key.append(std::to_string(format));
  key.append(" adblock=");
  key.append(crate_version);
  key.push_back('\n');
  for (const ListStatInput& entry : entries) {
    key.append(entry.trusted ? "trusted " : "standard ");
    key.append(std::to_string(entry.size));
    key.push_back(' ');
    key.append(std::to_string(entry.mtime_us));
    key.push_back(' ');
    key.append(entry.path);
    key.push_back('\n');
  }
  return key;
}

std::string BuildEngineContentDescriptor(
    int format,
    std::string_view crate_version,
    const std::vector<ListContentInput>& entries) {
  std::string key;
  key.reserve(128 + entries.size() * 80);
  key.append(kEngineCacheContentMagic);
  key.append(" format=");
  key.append(std::to_string(format));
  key.append(" adblock=");
  key.append(crate_version);
  key.push_back('\n');
  for (const ListContentInput& entry : entries) {
    key.append(entry.trusted ? "trusted " : "standard ");
    key.append(entry.sha256_hex);
    key.push_back('\n');
  }
  return key;
}

std::string FormatEngineCacheLine(std::string_view magic,
                                  std::string_view sha256_hex) {
  std::string line;
  line.reserve(magic.size() + 1 + sha256_hex.size() + 1);
  line.append(magic);
  line.push_back(' ');
  line.append(sha256_hex);
  line.push_back('\n');
  return line;
}

ParsedEngineCache ParseEngineCacheHeaders(std::string_view data) {
  ParsedEngineCache result;
  if (!data.starts_with(kEngineCacheStatMagic)) {
    return result;
  }
  const size_t first_nl = data.find('\n');
  if (first_nl == std::string_view::npos || first_nl + 1 >= data.size()) {
    return result;
  }
  const std::string_view stat_line = data.substr(0, first_nl + 1);
  const std::string_view rest = data.substr(first_nl + 1);
  if (!rest.starts_with(kEngineCacheContentMagic)) {
    return result;
  }
  const size_t second_nl = rest.find('\n');
  if (second_nl == std::string_view::npos) {
    return result;
  }
  const size_t payload_offset = first_nl + 1 + second_nl + 1;
  if (payload_offset >= data.size()) {
    return result;
  }
  result.stat_line = stat_line;
  result.content_line = rest.substr(0, second_nl + 1);
  result.payload_offset = payload_offset;
  result.payload_size = data.size() - payload_offset;
  result.valid = true;
  return result;
}

uint64_t ComputeFnv1a64(std::span<const uint8_t> data) {
  uint64_t hash = kFnvOffsetBasis;
  const size_t size = data.size();
  size_t i = 0;
  if constexpr (std::endian::native == std::endian::little) {
    for (; i + 8 <= size; i += 8) {
      uint64_t w = 0;
      std::memcpy(&w, data.subspan(i, 8).data(), sizeof(w));
      hash ^= (w & 0xFFu);
      hash *= kFnvPrime;
      hash ^= ((w >> 8) & 0xFFu);
      hash *= kFnvPrime;
      hash ^= ((w >> 16) & 0xFFu);
      hash *= kFnvPrime;
      hash ^= ((w >> 24) & 0xFFu);
      hash *= kFnvPrime;
      hash ^= ((w >> 32) & 0xFFu);
      hash *= kFnvPrime;
      hash ^= ((w >> 40) & 0xFFu);
      hash *= kFnvPrime;
      hash ^= ((w >> 48) & 0xFFu);
      hash *= kFnvPrime;
      hash ^= (w >> 56);
      hash *= kFnvPrime;
    }
  }
  for (; i < size; ++i) {
    hash ^= static_cast<uint64_t>(data[i]);
    hash *= kFnvPrime;
  }
  return hash;
}

uint64_t ComputeScamStatFingerprint(const ScamStatInput& stat) {
  std::string descriptor;
  descriptor.reserve(64 + stat.path.size());
  descriptor.append("scam-stat-v");
  descriptor.append(std::to_string(kScamCacheFormatVersion));
  descriptor.push_back('\n');
  descriptor.append(std::to_string(stat.size));
  descriptor.push_back('\n');
  descriptor.append(std::to_string(stat.mtime_us));
  descriptor.push_back('\n');
  descriptor.append(stat.path);
  uint64_t hash = kFnvOffsetBasis;
  for (char ch : descriptor) {
    hash ^= static_cast<uint64_t>(static_cast<uint8_t>(ch));
    hash *= kFnvPrime;
  }
  return hash;
}

ScamHostIndex::ScamHostIndex() = default;
ScamHostIndex::ScamHostIndex(const ScamHostIndex&) = default;
ScamHostIndex& ScamHostIndex::operator=(const ScamHostIndex&) = default;
ScamHostIndex::ScamHostIndex(ScamHostIndex&&) noexcept = default;
ScamHostIndex& ScamHostIndex::operator=(ScamHostIndex&&) noexcept = default;
ScamHostIndex::~ScamHostIndex() = default;

std::string_view ScamHostIndex::host_at(size_t index) const {
  const uint32_t start = offsets[index];
  const uint32_t end = offsets[index + 1];
  return std::string_view(blob).substr(start, end - start);
}

bool ScamHostIndex::ContainsExact(std::string_view normalized_host) const {
  const size_t count = size();
  size_t lo = 0;
  size_t hi = count;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    const std::string_view candidate = host_at(mid);
    const int cmp = candidate.compare(normalized_host);
    if (cmp == 0) {
      return true;
    }
    if (cmp < 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return false;
}

bool ScamHostIndex::ContainsHostOrParent(
    std::string_view normalized_host,
    std::string_view registrable_domain) const {
  if (empty() || normalized_host.empty() || registrable_domain.empty() ||
      normalized_host.size() < registrable_domain.size()) {
    return false;
  }
  std::string_view part = normalized_host;
  while (part.size() >= registrable_domain.size()) {
    if (ContainsExact(part)) {
      return true;
    }
    const size_t dot = part.find('.');
    if (dot == std::string_view::npos) {
      break;
    }
    part.remove_prefix(dot + 1);
  }
  return false;
}

ScamHostIndex BuildScamHostIndex(std::string_view text) {
  std::vector<std::string> hosts;
  // Estimate line count to avoid repeated vector growth on large lists.
  hosts.reserve(text.size() / 24 + 16);

  size_t pos = 0;
  while (pos < text.size()) {
    size_t nl = text.find('\n', pos);
    const std::string_view raw_line =
        nl == std::string_view::npos ? text.substr(pos)
                                     : text.substr(pos, nl - pos);
    pos = nl == std::string_view::npos ? text.size() : nl + 1;

    const std::string_view line = TrimAsciiWhitespace(raw_line);
    if (line.empty() || line.front() == '#' || line.front() == '!') {
      continue;
    }
    // Take the last whitespace-separated field so hosts-file lines work too.
    size_t sep = line.size();
    while (sep > 0 && !IsAsciiSpace(line[sep - 1])) {
      --sep;
    }
    std::string_view host = line.substr(sep);
    while (host.starts_with("*.")) {
      host.remove_prefix(2);
    }
    while (!host.empty() && host.back() == '.') {
      host.remove_suffix(1);
    }
    if (host.find('.') != std::string_view::npos &&
        host.find('/') == std::string_view::npos) {
      hosts.push_back(ToLowerAscii(host));
    }
  }

  std::sort(hosts.begin(), hosts.end());
  hosts.erase(std::unique(hosts.begin(), hosts.end()), hosts.end());

  ScamHostIndex index;
  if (hosts.empty() || hosts.size() > kMaxScamCacheHosts) {
    return index;
  }
  size_t total_bytes = 0;
  for (const std::string& host : hosts) {
    total_bytes += host.size();
    if (total_bytes > kMaxScamCacheBlobBytes) {
      return index;
    }
  }

  index.offsets.reserve(hosts.size() + 1);
  index.blob.reserve(total_bytes);
  index.offsets.push_back(0);
  for (const std::string& host : hosts) {
    index.blob.append(host);
    index.offsets.push_back(static_cast<uint32_t>(index.blob.size()));
  }
  return index;
}

std::vector<uint8_t> SerializeScamHostIndex(
    const ScamHostIndex& index,
    uint64_t stat_fingerprint,
    const std::array<uint8_t, 20>& content_sha1) {
  if (index.empty() || index.size() > kMaxScamCacheHosts ||
      index.blob.size() > kMaxScamCacheBlobBytes) {
    return {};
  }
  const uint32_t host_count = static_cast<uint32_t>(index.size());
  const uint32_t blob_bytes = static_cast<uint32_t>(index.blob.size());
  const size_t offsets_bytes = (static_cast<size_t>(host_count) + 1) * 4;
  const size_t total_bytes =
      kScamCacheHeaderBytes + offsets_bytes + blob_bytes;

  std::vector<uint8_t> out;
  out.reserve(total_bytes);
  out.insert(out.end(), kScamMagic.begin(), kScamMagic.end());
  AppendU32LE(out, kScamCacheFormatVersion);
  AppendU64LE(out, stat_fingerprint);
  out.insert(out.end(), content_sha1.begin(), content_sha1.end());
  AppendU32LE(out, host_count);
  AppendU32LE(out, blob_bytes);
  // Reserve 8 bytes for payload_checksum, patched once payload is appended.
  const size_t checksum_pos = out.size();
  AppendU64LE(out, 0);

  if constexpr (std::endian::native == std::endian::little) {
    const size_t offsets_pos = out.size();
    out.resize(offsets_pos + offsets_bytes + blob_bytes);
    std::memcpy(std::span<uint8_t>(out).subspan(offsets_pos, offsets_bytes).data(),
                index.offsets.data(), offsets_bytes);
    if (blob_bytes > 0) {
      std::memcpy(std::span<uint8_t>(out)
                      .subspan(offsets_pos + offsets_bytes, blob_bytes)
                      .data(),
                  index.blob.data(), blob_bytes);
    }
  } else {
    for (uint32_t offset : index.offsets) {
      AppendU32LE(out, offset);
    }
    out.insert(out.end(), index.blob.begin(), index.blob.end());
  }

  const uint64_t checksum = ComputeScamPayloadChecksum(
      kScamCacheFormatVersion,
      std::span<const uint8_t>(out).subspan(kScamCacheHeaderBytes));
  for (size_t i = 0; i < 8; ++i) {
    out[checksum_pos + i] = static_cast<uint8_t>((checksum >> (i * 8)) & 0xFFu);
  }
  return out;
}

bool ParseScamCacheHeader(std::span<const uint8_t> data, ScamCacheHeader* out) {
  if (!out || data.size() < kScamCacheHeaderBytes) {
    return false;
  }
  if (!std::equal(kScamMagic.begin(), kScamMagic.end(), data.begin())) {
    return false;
  }
  ScamCacheHeader header;
  header.format = ReadU32LE(data.subspan(4, 4));
  if (header.format != kScamCacheFormatVersion &&
      header.format != kScamCacheFormatVersionV1) {
    return false;
  }
  header.stat_fingerprint = ReadU64LE(data.subspan(8, 8));
  std::copy_n(data.subspan(16, 20).begin(), 20, header.content_sha1.begin());
  header.host_count = ReadU32LE(data.subspan(36, 4));
  header.blob_bytes = ReadU32LE(data.subspan(40, 4));
  header.payload_checksum = ReadU64LE(data.subspan(44, 8));
  if (header.host_count == 0 || header.host_count > kMaxScamCacheHosts ||
      header.blob_bytes > kMaxScamCacheBlobBytes) {
    return false;
  }
  *out = header;
  return true;
}

bool DeserializeScamHostIndex(std::span<const uint8_t> data,
                              ScamHostIndex* out) {
  if (!out) {
    return false;
  }
  ScamCacheHeader header;
  if (!ParseScamCacheHeader(data, &header)) {
    return false;
  }
  const uint64_t offsets_bytes =
      (static_cast<uint64_t>(header.host_count) + 1u) * 4u;
  const uint64_t expected_total =
      static_cast<uint64_t>(kScamCacheHeaderBytes) + offsets_bytes +
      header.blob_bytes;
  if (expected_total != data.size()) {
    return false;
  }
  const std::span<const uint8_t> payload = data.subspan(kScamCacheHeaderBytes);
  if (ComputeScamPayloadChecksum(header.format, payload) !=
      header.payload_checksum) {
    return false;
  }

  ScamHostIndex parsed;
  const size_t num_offsets = static_cast<size_t>(header.host_count) + 1;
  parsed.offsets.resize(num_offsets);
  if constexpr (std::endian::native == std::endian::little) {
    std::memcpy(parsed.offsets.data(), payload.data(),
                static_cast<size_t>(offsets_bytes));
  } else {
    for (size_t i = 0; i < num_offsets; ++i) {
      parsed.offsets[i] = ReadU32LE(payload.subspan(i * 4, 4));
    }
  }
  if (parsed.offsets[0] != 0 ||
      parsed.offsets[header.host_count] != header.blob_bytes) {
    return false;
  }

  // Bulk memcpy the host string blob (avoids zero-fill + byte-by-byte transform).
  const std::span<const uint8_t> blob_span =
      payload.subspan(static_cast<size_t>(offsets_bytes), header.blob_bytes);
  parsed.blob.assign(reinterpret_cast<const char*>(blob_span.data()),
                     blob_span.size());

  // Verify offset monotonicity and strict lexicographical sort order in one
  // linear pass so binary search is always valid even against crafted caches.
  const std::string_view blob_view(parsed.blob);
  uint32_t prev_start = 0;
  uint32_t prev_end = parsed.offsets[1];
  if (prev_end > header.blob_bytes) {
    return false;
  }
  for (size_t i = 1; i < header.host_count; ++i) {
    const uint32_t cur_end = parsed.offsets[i + 1];
    if (cur_end < prev_end || cur_end > header.blob_bytes) {
      return false;
    }
    const size_t prev_len = prev_end - prev_start;
    const size_t cur_len = cur_end - prev_end;
    if (prev_len > 0 && cur_len > 0) {
      const unsigned char c0 =
          static_cast<unsigned char>(blob_view[prev_start]);
      const unsigned char c1 = static_cast<unsigned char>(blob_view[prev_end]);
      if (c0 != c1) {
        if (c0 > c1) {
          return false;
        }
      } else {
        const size_t min_len = prev_len < cur_len ? prev_len : cur_len;
        const int cmp =
            std::memcmp(blob_view.substr(prev_start, min_len).data(),
                        blob_view.substr(prev_end, min_len).data(), min_len);
        if (cmp > 0 || (cmp == 0 && prev_len >= cur_len)) {
          return false;
        }
      }
    } else if (prev_len >= cur_len) {
      return false;
    }
    prev_start = prev_end;
    prev_end = cur_end;
  }

  *out = std::move(parsed);
  return true;
}

bool LoadCoalescer::RequestLoad() {
  return !queued_.exchange(true, std::memory_order_seq_cst);
}

void LoadCoalescer::BeginRun() {
  queued_.store(false, std::memory_order_seq_cst);
}

bool LoadCoalescer::IsQueued() const {
  return queued_.load(std::memory_order_seq_cst);
}

}  // namespace boring
