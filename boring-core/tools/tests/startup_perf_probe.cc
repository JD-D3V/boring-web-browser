// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe compiled by tools/tests/test_startup_perf.py via
// _probe_cache.build_probe() to exercise the real startup_cache.cc logic,
// cache invalidation rules, binary scam index, and concurrency invariants.

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "components/boring/adblock/startup_cache.h"

namespace {

int g_failures = 0;

void Check(bool cond, std::string_view label) {
  if (!cond) {
    std::cerr << "FAIL: " << label << "\n";
    ++g_failures;
  }
}

std::string Hex64(uint64_t v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(16, '0');
  for (int i = 15; i >= 0; --i) {
    out[i] = kHex[v & 0xFu];
    v >>= 4;
  }
  return out;
}

std::string FakeSha256(std::string_view text) {
  // Deterministic 64-char hex digest derived from FNV-1a over four salted passes
  // for offline probe testing without linking crypto.
  std::string hex;
  hex.reserve(64);
  for (uint8_t salt = 0; salt < 4; ++salt) {
    std::vector<uint8_t> buf;
    buf.reserve(text.size() + 1);
    buf.push_back(salt);
    for (char c : text) {
      buf.push_back(static_cast<uint8_t>(c));
    }
    hex.append(Hex64(boring::ComputeFnv1a64(buf)));
  }
  return hex;
}

std::array<uint8_t, 20> FakeSha1(std::string_view text) {
  std::array<uint8_t, 20> digest = {};
  for (size_t chunk = 0; chunk < 3; ++chunk) {
    std::vector<uint8_t> buf;
    buf.reserve(text.size() + 1);
    buf.push_back(static_cast<uint8_t>(chunk + 17));
    for (char c : text) {
      buf.push_back(static_cast<uint8_t>(c));
    }
    uint64_t h = boring::ComputeFnv1a64(buf);
    for (size_t i = 0; i < 8 && chunk * 8 + i < digest.size(); ++i) {
      digest[chunk * 8 + i] = static_cast<uint8_t>((h >> (i * 8)) & 0xFFu);
    }
  }
  return digest;
}

void TestEngineCacheFastPathAndInvalidation() {
  const std::vector<boring::ListStatInput> base_stats = {
      {"C:\\boring\\easylist.txt", 3617970, 134000000000000000LL, false},
      {"C:\\boring\\ubo.txt", 2886619, 134000000000000001LL, true},
  };
  const std::vector<boring::ListContentInput> base_contents = {
      {FakeSha256("easylist-v1"), false},
      {FakeSha256("ubo-v1"), true},
  };

  const std::string stat_desc = boring::BuildEngineStatDescriptor(
      boring::kEngineCacheFormatVersion, "0.13.3", base_stats);
  const std::string content_desc = boring::BuildEngineContentDescriptor(
      boring::kEngineCacheFormatVersion, "0.13.3", base_contents);
  const std::string stat_line = boring::FormatEngineCacheLine(
      boring::kEngineCacheStatMagic, FakeSha256(stat_desc));
  const std::string content_line = boring::FormatEngineCacheLine(
      boring::kEngineCacheContentMagic, FakeSha256(content_desc));
  const std::string payload = "SERIALIZED_ADBLOCK_PAYLOAD_BYTES_12345";
  const std::string file_bytes = stat_line + content_line + payload;

  // 1. Exact warm-start fast path hit.
  const boring::ParsedEngineCache parsed =
      boring::ParseEngineCacheHeaders(file_bytes);
  Check(parsed.valid, "v2 engine cache parses");
  Check(parsed.stat_line == stat_line, "v2 stat line matches on warm hit");
  Check(parsed.content_line == content_line, "v2 content line matches");
  Check(std::string_view(file_bytes)
                .substr(parsed.payload_offset, parsed.payload_size) == payload,
        "v2 payload slice matches exact bytes");

  // 2. Stat mismatch when mtime changes, but content fallback still hits.
  auto touched_stats = base_stats;
  touched_stats[0].mtime_us += 1000;
  const std::string touched_stat_line = boring::FormatEngineCacheLine(
      boring::kEngineCacheStatMagic,
      FakeSha256(boring::BuildEngineStatDescriptor(
          boring::kEngineCacheFormatVersion, "0.13.3", touched_stats)));
  Check(parsed.stat_line != touched_stat_line,
        "mtime change misses stat fast-path");
  Check(parsed.content_line == content_line,
        "unchanged content still hits content fallback");

  // 3. Path switch (shipped -> downloaded) invalidates stat key.
  auto moved_stats = base_stats;
  moved_stats[0].path = "C:\\Users\\test\\AppData\\Local\\boring\\lists\\easylist.txt";
  const std::string moved_stat_line = boring::FormatEngineCacheLine(
      boring::kEngineCacheStatMagic,
      FakeSha256(boring::BuildEngineStatDescriptor(
          boring::kEngineCacheFormatVersion, "0.13.3", moved_stats)));
  Check(parsed.stat_line != moved_stat_line,
        "path change (shipped vs downloaded) invalidates stat key");

  // 4. Size change invalidates stat key.
  auto resized_stats = base_stats;
  resized_stats[0].size += 19;
  const std::string resized_stat_line = boring::FormatEngineCacheLine(
      boring::kEngineCacheStatMagic,
      FakeSha256(boring::BuildEngineStatDescriptor(
          boring::kEngineCacheFormatVersion, "0.13.3", resized_stats)));
  Check(parsed.stat_line != resized_stat_line,
        "size change invalidates stat key");

  // 5. Trust change invalidates both stat and content keys.
  auto flipped_trust_stats = base_stats;
  flipped_trust_stats[0].trusted = true;
  auto flipped_trust_contents = base_contents;
  flipped_trust_contents[0].trusted = true;
  Check(boring::BuildEngineStatDescriptor(
            boring::kEngineCacheFormatVersion, "0.13.3", flipped_trust_stats) !=
            stat_desc,
        "trust flip invalidates stat descriptor");
  Check(boring::BuildEngineContentDescriptor(boring::kEngineCacheFormatVersion,
                                             "0.13.3",
                                             flipped_trust_contents) !=
            content_desc,
        "trust flip invalidates content descriptor");

  // 6. List version / content change invalidates content key.
  auto updated_contents = base_contents;
  updated_contents[0].sha256_hex = FakeSha256("easylist-v2");
  const std::string updated_content_line = boring::FormatEngineCacheLine(
      boring::kEngineCacheContentMagic,
      FakeSha256(boring::BuildEngineContentDescriptor(
          boring::kEngineCacheFormatVersion, "0.13.3", updated_contents)));
  Check(parsed.content_line != updated_content_line,
        "updated list content invalidates content header");

  // 7. Crate version and format bumps invalidate both headers.
  Check(boring::BuildEngineStatDescriptor(boring::kEngineCacheFormatVersion,
                                          "0.14.0", base_stats) != stat_desc,
        "crate version bump invalidates stat descriptor");
  Check(boring::BuildEngineContentDescriptor(boring::kEngineCacheFormatVersion,
                                             "0.14.0",
                                             base_contents) != content_desc,
        "crate version bump invalidates content descriptor");
  Check(boring::BuildEngineStatDescriptor(boring::kEngineCacheFormatVersion + 1,
                                          "0.13.3", base_stats) != stat_desc,
        "format bump invalidates stat descriptor");

  // 8. Legacy v1 single-line cache and truncated/empty payloads are rejected.
  const std::string legacy_v1 = content_line + payload;
  Check(!boring::ParseEngineCacheHeaders(legacy_v1).valid,
        "legacy v1 header rejected so it rebuilds cleanly into v2");
  Check(!boring::ParseEngineCacheHeaders(stat_line + content_line).valid,
        "empty payload rejected");
  Check(!boring::ParseEngineCacheHeaders(stat_line).valid,
        "missing second header line rejected");
  Check(!boring::ParseEngineCacheHeaders("").valid, "empty buffer rejected");
  Check(!boring::ParseEngineCacheHeaders("garbage\nlines\npayload").valid,
        "garbage header rejected");
}

void TestScamIndexParsingAndRules() {
  const std::string text =
      "# CERT Polska / hosts-file mixed sample\n"
      "! adblock-style comment\n"
      "\n"
      "   a.example.com   \r\n"
      "0.0.0.0   b.example.org\n"
      "127.0.0.1\tc.example.net.\n"
      "*.WILD.example.com.\n"
      "*.*.nested.example.com\n"
      "paypal-login.github.io\n"
      "co.uk\n"
      "github.io\n"
      "bad.test\n"
      "a.example.com\n"  // duplicate
      "no-dot-entry\n"
      "https://bad.url/path\n"
      "pad-01.invalid\n"
      "pad-02.invalid\n"
      "pad-03.invalid\n";

  const boring::ScamHostIndex idx = boring::BuildScamHostIndex(text);
  Check(idx.size() == 12, "scam index deduplicates and skips invalid lines");
  Check(idx.ContainsExact("a.example.com"), "contains trimmed host");
  Check(idx.ContainsExact("b.example.org"), "contains 0.0.0.0 hosts-file host");
  Check(idx.ContainsExact("c.example.net"), "contains tab hosts-file host");
  Check(idx.ContainsExact("wild.example.com"), "strips *. and lowercases");
  Check(idx.ContainsExact("nested.example.com"), "strips repeated *.");
  Check(!idx.ContainsExact("no-dot-entry"), "skips dotless tokens");
  Check(!idx.ContainsExact("https://bad.url/path"), "skips URLs with slash");

  // CERT Polska rule: block listed host and subdomains, never parent.
  Check(idx.ContainsHostOrParent("a.example.com", "example.com"),
        "listed host blocked");
  Check(idx.ContainsHostOrParent("sub.a.example.com", "example.com"),
        "subdomain of listed host blocked");
  Check(idx.ContainsHostOrParent("x.y.a.example.com", "example.com"),
        "deep subdomain blocked");
  Check(!idx.ContainsHostOrParent("example.com", "example.com"),
        "parent of listed host NOT blocked");
  Check(!idx.ContainsHostOrParent("other.example.com", "example.com"),
        "sibling host NOT blocked");
  Check(idx.ContainsHostOrParent("www.bad.test", "bad.test"),
        "registrable listed host blocks subdomains");
  Check(!idx.ContainsHostOrParent("notbad.test", "notbad.test"),
        "suffix mismatch NOT blocked");

  // Public suffix entries block nothing because registrable domain is longer
  // or empty.
  Check(!idx.ContainsHostOrParent("shop.co.uk", "shop.co.uk"),
        "co.uk entry does not block shop.co.uk");
  Check(!idx.ContainsHostOrParent("co.uk", ""),
        "bare public suffix returns false");
  Check(!idx.ContainsHostOrParent("other.github.io", "other.github.io"),
        "github.io entry does not block other.github.io");
  Check(idx.ContainsHostOrParent("paypal-login.github.io",
                                 "paypal-login.github.io"),
        "specific tenant on github.io IS blocked");
  Check(idx.ContainsHostOrParent("www.paypal-login.github.io",
                                 "paypal-login.github.io"),
        "subdomain of listed tenant on github.io IS blocked");
}

void TestScamBinaryCacheRoundTripAndCorruption() {
  std::string text = "# large deterministic scam list\n";
  constexpr size_t kHosts = 10000;
  text.reserve(kHosts * 28);
  for (size_t i = 0; i < kHosts; ++i) {
    text.append("scam-");
    text.append(std::to_string(kHosts - 1 - i));
    text.append(".phish.invalid\n");
  }

  const boring::ScamHostIndex built = boring::BuildScamHostIndex(text);
  Check(built.size() == kHosts, "10k host index built");

  const boring::ScamStatInput stat = {
      "C:\\boring\\scamlist.txt",
      static_cast<int64_t>(text.size()),
      134000000000000123LL,
  };
  const uint64_t stat_fp = boring::ComputeScamStatFingerprint(stat);
  const auto sha1 = FakeSha1(text);

  const std::vector<uint8_t> serialized =
      boring::SerializeScamHostIndex(built, stat_fp, sha1);
  Check(serialized.size() > boring::kScamCacheHeaderBytes,
        "serialized scam cache non-empty");

  // 1. Stat fingerprint hit + deserialize round-trip.
  boring::ScamCacheHeader header;
  Check(boring::ParseScamCacheHeader(serialized, &header),
        "scam cache header parses");
  Check(header.format == boring::kScamCacheFormatVersion,
        "scam cache format matches");
  Check(header.stat_fingerprint == stat_fp, "scam stat fingerprint matches");
  Check(header.content_sha1 == sha1, "scam content SHA-1 matches");
  Check(header.host_count == kHosts, "scam host count matches");

  boring::ScamHostIndex loaded;
  Check(boring::DeserializeScamHostIndex(serialized, &loaded),
        "scam cache deserializes cleanly");
  Check(loaded.size() == kHosts, "deserialized count matches");
  Check(loaded.ContainsHostOrParent("scam-0.phish.invalid", "phish.invalid"),
        "first host matches after deserialize");
  Check(loaded.ContainsHostOrParent("deep.scam-9999.phish.invalid",
                                    "phish.invalid"),
        "last host subdomain matches after deserialize");
  Check(!loaded.ContainsHostOrParent("clean.phish.invalid", "phish.invalid"),
        "unlisted host misses after deserialize");

  // 2. Stat invalidation on path, size, or mtime change.
  auto stat_path = stat;
  stat_path.path = "C:\\downloaded\\scamlist.txt";
  Check(boring::ComputeScamStatFingerprint(stat_path) != stat_fp,
        "scam stat fingerprint changes when path changes");
  auto stat_size = stat;
  stat_size.size += 1;
  Check(boring::ComputeScamStatFingerprint(stat_size) != stat_fp,
        "scam stat fingerprint changes when size changes");
  auto stat_mtime = stat;
  stat_mtime.mtime_us += 1;
  Check(boring::ComputeScamStatFingerprint(stat_mtime) != stat_fp,
        "scam stat fingerprint changes when mtime changes");

  // 3. Content SHA-1 invalidation when list version changes.
  const auto sha1_v2 = FakeSha1(text + "extra-scam.invalid\n");
  Check(header.content_sha1 != sha1_v2,
        "scam content SHA-1 changes on list update");

  // 4. Corruption detection: magic, format, truncation, extra byte, bit flips.
  auto bad_magic = serialized;
  bad_magic[0] ^= 0xFFu;
  Check(!boring::DeserializeScamHostIndex(bad_magic, &loaded),
        "corrupted magic rejected");

  auto bad_format = serialized;
  bad_format[4] = 99;
  Check(!boring::DeserializeScamHostIndex(bad_format, &loaded),
        "unknown format version rejected");

  std::span<const uint8_t> truncated(serialized.data(), serialized.size() - 1);
  Check(!boring::DeserializeScamHostIndex(truncated, &loaded),
        "truncated cache rejected");

  auto extra_byte = serialized;
  extra_byte.push_back(0);
  Check(!boring::DeserializeScamHostIndex(extra_byte, &loaded),
        "oversized cache rejected");

  for (size_t pos : {boring::kScamCacheHeaderBytes,
                     boring::kScamCacheHeaderBytes + 20,
                     serialized.size() / 2,
                     serialized.size() - 1}) {
    auto flipped = serialized;
    flipped[pos] ^= 0x01u;
    Check(!boring::DeserializeScamHostIndex(flipped, &loaded),
          "bit flip in payload caught by checksum");
  }

  // 5. Adversarial unsorted payload with valid checksum is rejected.
  boring::ScamHostIndex unsorted;
  unsorted.blob = "z.example.com" "a.example.com";
  unsorted.offsets = {0, 13, 26};
  const std::vector<uint8_t> bad_order =
      boring::SerializeScamHostIndex(unsorted, stat_fp, sha1);
  Check(!boring::DeserializeScamHostIndex(bad_order, &loaded),
        "unsorted host table rejected even with valid checksum");
}

void TestLoadCoalescerThreadSafety() {
  boring::LoadCoalescer coalescer;
  std::mutex state_mu;
  std::vector<uint64_t> requested_bits(8, 0);
  std::vector<uint64_t> observed_bits(8, 0);

  std::mutex queue_mu;
  std::condition_variable queue_cv;
  int queued_tasks = 0;
  bool stop = false;
  std::atomic<int> total_requests{0};
  std::atomic<int> total_runs{0};

  std::thread worker([&] {
    while (true) {
      {
        std::unique_lock<std::mutex> lock(queue_mu);
        queue_cv.wait(lock, [&] { return queued_tasks > 0 || stop; });
        if (queued_tasks == 0 && stop) {
          break;
        }
        --queued_tasks;
      }
      // Exactly mirrors AdblockService::LoadOnBackgroundThread():
      // clear coalescer BEFORE reading wanted state.
      coalescer.BeginRun();
      ++total_runs;
      std::lock_guard<std::mutex> lock(state_mu);
      for (size_t i = 0; i < requested_bits.size(); ++i) {
        observed_bits[i] |= requested_bits[i];
      }
    }
  });

  constexpr int kProducers = 8;
  constexpr int kBitsPerProducer = 64;
  std::vector<std::thread> producers;
  producers.reserve(kProducers);
  for (int p = 0; p < kProducers; ++p) {
    producers.emplace_back([&, p] {
      for (int bit = 0; bit < kBitsPerProducer; ++bit) {
        {
          std::lock_guard<std::mutex> lock(state_mu);
          requested_bits[p] |= (uint64_t{1} << bit);
        }
        ++total_requests;
        if (coalescer.RequestLoad()) {
          std::lock_guard<std::mutex> qlock(queue_mu);
          ++queued_tasks;
          queue_cv.notify_one();
        }
      }
    });
  }
  for (std::thread& t : producers) {
    t.join();
  }
  {
    std::lock_guard<std::mutex> qlock(queue_mu);
    stop = true;
  }
  queue_cv.notify_one();
  worker.join();

  for (int p = 0; p < kProducers; ++p) {
    Check(observed_bits[p] == ~uint64_t{0},
          "LoadCoalescer observed every bit with zero lost wakeups");
  }
  Check(total_runs.load() <= total_requests.load(),
        "LoadCoalescer never posts more runs than requests");
  Check(!coalescer.IsQueued(), "LoadCoalescer ends unqueued after drain");
}

void TestConcurrentScamSwapThreadSafety() {
  std::mutex mu;
  std::shared_ptr<const boring::ScamHostIndex> current;
  std::atomic<bool> done{false};
  std::atomic<int> reader_checks{0};

  auto build_version = [](int version) {
    std::string text;
    text.append("always-bad.example.com\n");
    text.append("ver-");
    text.append(std::to_string(version));
    text.append(".example.com\n");
    for (int i = 0; i < 20; ++i) {
      text.append("pad-");
      text.append(std::to_string(i));
      text.append(".invalid\n");
    }
    const auto idx = boring::BuildScamHostIndex(text);
    const auto bytes = boring::SerializeScamHostIndex(
        idx, static_cast<uint64_t>(version), FakeSha1(text));
    auto out = std::make_shared<boring::ScamHostIndex>();
    const bool ok = boring::DeserializeScamHostIndex(bytes, out.get());
    Check(ok, "concurrent swap version deserialized");
    return out;
  };

  {
    std::lock_guard<std::mutex> lock(mu);
    current = build_version(0);
  }

  std::atomic<int> readers_ready{0};
  std::vector<std::thread> readers;
  for (int r = 0; r < 4; ++r) {
    readers.emplace_back([&] {
      readers_ready.fetch_add(1, std::memory_order_release);
      int local_checks = 0;
      while (!done.load(std::memory_order_relaxed) || local_checks < 50) {
        std::shared_ptr<const boring::ScamHostIndex> snap;
        {
          std::lock_guard<std::mutex> lock(mu);
          snap = current;
        }
        if (snap) {
          Check(snap->ContainsHostOrParent("always-bad.example.com",
                                           "example.com"),
                "always-bad present in every swapped snapshot");
          Check(!snap->ContainsHostOrParent("never-bad.example.com",
                                            "example.com"),
                "never-bad absent in every swapped snapshot");
          ++local_checks;
          ++reader_checks;
        }
      }
    });
  }

  while (readers_ready.load(std::memory_order_acquire) < 4) {
    std::this_thread::yield();
  }
  for (int v = 1; v <= 30; ++v) {
    auto next = build_version(v);
    {
      std::lock_guard<std::mutex> lock(mu);
      current = std::move(next);
    }
    std::this_thread::yield();
  }
  done.store(true, std::memory_order_relaxed);
  for (std::thread& t : readers) {
    t.join();
  }
  Check(reader_checks.load() > 0, "readers exercised concurrent snapshots");
  {
    std::lock_guard<std::mutex> lock(mu);
    Check(current->ContainsHostOrParent("ver-30.example.com", "example.com"),
          "final swapped version visible");
    Check(!current->ContainsHostOrParent("ver-0.example.com", "example.com"),
          "old version replaced cleanly");
  }
}

}  // namespace

int main(int argc, char** argv) {
  const std::string mode = argc > 1 ? argv[1] : "all";
  if (mode == "all" || mode == "engine_cache") {
    TestEngineCacheFastPathAndInvalidation();
  }
  if (mode == "all" || mode == "scam_rules") {
    TestScamIndexParsingAndRules();
  }
  if (mode == "all" || mode == "scam_cache") {
    TestScamBinaryCacheRoundTripAndCorruption();
  }
  if (mode == "all" || mode == "coalescer") {
    TestLoadCoalescerThreadSafety();
  }
  if (mode == "all" || mode == "concurrent_swap") {
    TestConcurrentScamSwapThreadSafety();
  }
  if (g_failures > 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "OK " << mode << "\n";
  return 0;
}
