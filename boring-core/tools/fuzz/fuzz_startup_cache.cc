// Copyright 2026 boring. BSD style license.

#include <array>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/adblock/startup_cache.h"
#include "tools/fuzz/standalone_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> raw(data, size);

  // 1. Fuzz binary scam cache header & full deserializer.
  boring::ScamCacheHeader hdr;
  (void)boring::ParseScamCacheHeader(raw, &hdr);

  boring::ScamHostIndex deserialized;
  if (boring::DeserializeScamHostIndex(raw, &deserialized)) {
    if (deserialized.empty() ||
        deserialized.offsets.size() != deserialized.size() + 1 ||
        deserialized.offsets.front() != 0 ||
        deserialized.offsets.back() != deserialized.blob.size()) {
      std::abort();
    }
    const std::string_view first = deserialized.host_at(0);
    if (!deserialized.ContainsExact(first)) {
      std::abort();
    }
    (void)deserialized.ContainsHostOrParent(first, first);
  }

  // 2. Fuzz plain-text scamlist parser + binary round-trip.
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  const boring::ScamHostIndex built = boring::BuildScamHostIndex(text);
  if (!built.empty()) {
    const std::array<uint8_t, 20> sha1 = {};
    const std::vector<uint8_t> encoded =
        boring::SerializeScamHostIndex(built, 0x12345678ULL, sha1);
    boring::ScamHostIndex roundtrip;
    if (!boring::DeserializeScamHostIndex(encoded, &roundtrip)) {
      std::abort();
    }
    if (roundtrip.size() != built.size() || roundtrip.blob != built.blob) {
      std::abort();
    }
  }

  // 3. Fuzz v2 engine cache header parser.
  const boring::ParsedEngineCache parsed_engine =
      boring::ParseEngineCacheHeaders(text);
  if (parsed_engine.valid &&
      parsed_engine.payload_offset + parsed_engine.payload_size != size) {
    std::abort();
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  const std::string sample_list =
      "# comment\n! adblock comment\n0.0.0.0 bad.example.com\n"
      "*.phish.test.\nSUB.SCAM.ORG\ninvalid/host\nnodot\n";
  seeds.push_back(boring::fuzz::BytesFromString(sample_list));

  const boring::ScamHostIndex built = boring::BuildScamHostIndex(sample_list);
  const std::array<uint8_t, 20> sha1 = {1, 2, 3, 4, 5};
  std::vector<uint8_t> bin =
      boring::SerializeScamHostIndex(built, 0xabcdefULL, sha1);
  seeds.push_back(bin);

  // Corrupted payload checksum variant.
  if (bin.size() > boring::kScamCacheHeaderBytes) {
    std::vector<uint8_t> bad_crc = bin;
    bad_crc.back() ^= 0x55u;
    seeds.push_back(std::move(bad_crc));
  }

  // Engine cache v2 header seed.
  seeds.push_back(boring::fuzz::BytesFromString(
      "boring-engine-cache-stat 0123456789abcdef\n"
      "boring-engine-cache fedcba9876543210\n"
      "payload-bytes"));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_startup_cache", seeds, argc,
                                           argv, 2500, 0x13d05ca3ULL);
}
#endif
