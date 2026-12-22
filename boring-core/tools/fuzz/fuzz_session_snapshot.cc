// Copyright 2026 boring. BSD style license.

#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/session_guard/session_snapshot.h"
#include "tools/fuzz/standalone_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  const boring::session_guard::SnapshotParseResult parsed =
      boring::session_guard::ParseSessionSnapshot(input);

  if (parsed.status ==
          boring::session_guard::SnapshotParseStatus::kNewerSchemaVersion &&
      parsed.can_safely_overwrite()) {
    std::abort();
  }

  if (parsed.has_usable_snapshot()) {
    std::string invariant_err;
    if (!parsed.snapshot.CheckInvariants(&invariant_err)) {
      std::abort();
    }
    const std::string serialized =
        boring::session_guard::SerializeSessionSnapshot(parsed.snapshot);
    if (serialized.size() > boring::session_guard::kMaxSnapshotBytes) {
      std::abort();
    }
    const boring::session_guard::SnapshotParseResult reparsed =
        boring::session_guard::ParseSessionSnapshot(serialized);
    if (!reparsed.ok() || !(reparsed.snapshot == parsed.snapshot)) {
      std::abort();
    }
  }

  // Also exercise URL sanitizer directly on bounded input slices.
  const size_t url_len = size < 1024 ? size : 1024;
  bool stripped = false;
  const auto sanitized_url = boring::session_guard::SanitizeSessionUrl(
      input.substr(0, url_len), &stripped);
  if (sanitized_url) {
    if (!sanitized_url->starts_with("http://") &&
        !sanitized_url->starts_with("https://")) {
      std::abort();
    }
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds = {
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"snapshot_seq\":7,\"captured_at_ms\":1000,"
          "\"active_window_index\":0,\"windows\":[{\"window_id\":1,"
          "\"is_incognito\":false,\"active_tab_index\":0,\"tabs\":[{"
          "\"url\":\"https://example.com/page\",\"title\":\"Example\","
          "\"pinned\":true,\"container_id\":\"work-1\"}]}]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"windows\":[{\"window_id\":1,"
          "\"is_incognito\":true,\"tabs\":[{\"url\":\"https://secret.example/\"}]},"
          "{\"window_id\":2,\"tabs\":[{\"url\":\"https://user:pass@example.com:443/a\"},"
          "{\"url\":\"javascript:alert(1)\"},{\"url\":\"chrome://settings\"},"
          "{\"url\":\"http://[::1]:8080/ok\"}]}]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":99,\"windows\":[]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"windows\":[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]"
          "]]]]]]]]]]]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"windows\":[{\"tabs\":[{\"title\":"
          "\"\\uD83D\\uDE00\\u0000bad\"}]}]}"),
  };

  return boring::fuzz::RunStandaloneFuzzer("fuzz_session_snapshot", seeds,
                                           argc, argv, 2500, 0x13d05e55ULL);
}
#endif
