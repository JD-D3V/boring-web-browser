// Copyright 2026 boring. BSD style license.

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/containers/container_proxy.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool IsUpperHex12(std::string_view s) {
  if (s.size() != boring::containers::kContainerPartitionHashHexLength) {
    return false;
  }
  for (char c : s) {
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) {
      return false;
    }
  }
  return true;
}

bool ContainsEmDash(std::string_view s) {
  return s.find("\xE2\x80\x94") != std::string_view::npos;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  // Split arbitrary input into (spec, bypass_rules) on first '\n' or '|'.
  const size_t split = input.find_first_of("\n|");
  const std::string_view spec =
      (split == std::string_view::npos) ? input : input.substr(0, split);
  const std::string_view bypass =
      (split == std::string_view::npos || split + 1 >= input.size())
          ? std::string_view()
          : input.substr(split + 1);

  const boring::containers::ProxyParseResult parsed =
      boring::containers::ParseContainerProxySpec(spec, bypass);

  if (parsed.ok()) {
    const boring::containers::ProxyValidationResult recheck =
        boring::containers::ValidateContainerProxyConfig(parsed.config);
    if (!recheck.ok()) {
      std::abort();
    }

    // Never accept embedded credentials, control chars, or Chromium rule
    // delimiter injection characters in a validated host.
    for (unsigned char c : parsed.config.host) {
      if (c < 0x20 || c >= 0x7F || c == '@' || c == ';' || c == ',' ||
          c == '"' || c == '\'' || c == '\\' || c == ' ') {
        std::abort();
      }
    }

    const std::string rules =
        boring::containers::FormatChromiumProxyRules(parsed.config);
    const std::string bypass_fmt =
        boring::containers::FormatBypassRules(parsed.config);
    const std::string badge =
        boring::containers::FormatShortBadgeLabel(parsed.config);
    const std::string dns_note =
        boring::containers::DescribeDnsPrivacyNote(parsed.config);

    if (ContainsEmDash(badge) || ContainsEmDash(dns_note)) {
      std::abort();
    }

    if (parsed.config.mode ==
        boring::containers::ContainerProxyMode::kFixedServer) {
      if (parsed.config.port == 0 || rules.empty() || badge.empty()) {
        std::abort();
      }
      const boring::containers::ProxyParseResult roundtrip =
          boring::containers::ParseContainerProxySpec(rules, bypass_fmt);
      if (!roundtrip.ok() || !(roundtrip.config == parsed.config)) {
        std::abort();
      }
    } else {
      if (!rules.empty() || !bypass_fmt.empty()) {
        std::abort();
      }
    }
  } else {
    if (ContainsEmDash(parsed.message)) {
      std::abort();
    }
  }

  // Exercise StoragePartition relative-path matcher and SHA-256[:6] hex12.
  const std::optional<std::string> extracted =
      boring::containers::ExtractContainerHashFromRelativePartitionPath(input);
  if (extracted.has_value() && !IsUpperHex12(*extracted)) {
    std::abort();
  }

  const size_t id_len = std::min<size_t>(size, 128);
  const std::string_view id_slice = input.substr(0, id_len);
  const std::string hex12 =
      boring::containers::ComputeContainerPartitionPathHex(id_slice);
  if (id_slice.empty()) {
    if (!hex12.empty()) {
      std::abort();
    }
  } else {
    if (!IsUpperHex12(hex12)) {
      std::abort();
    }
    const auto posix =
        boring::containers::ExtractContainerHashFromRelativePartitionPath(
            "Storage/ext/boring_container/" + hex12);
    const auto win =
        boring::containers::ExtractContainerHashFromRelativePartitionPath(
            "Storage\\ext\\boring_container\\" + hex12);
    if (!posix.has_value() || *posix != hex12 || !win.has_value() ||
        *win != hex12) {
      std::abort();
    }
  }

  return 0;
}

#if defined(BORING_FUZZ_STANDALONE) || \
    !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds = {
      boring::fuzz::BytesFromString("socks5://127.0.0.1:1080"),
      boring::fuzz::BytesFromString(
          "socks5://[::1]:1080|localhost,127.0.0.1,.corp.local,10.0.0.0/8"),
      boring::fuzz::BytesFromString("http://127.0.0.1:8080|<local>"),
      boring::fuzz::BytesFromString("https://proxy.local:8443|<-loopback>"),
      boring::fuzz::BytesFromString("socks4://127.0.0.1:1080"),
      boring::fuzz::BytesFromString("direct"),
      boring::fuzz::BytesFromString("inherit"),
      boring::fuzz::BytesFromString("socks5://user:pass@127.0.0.1:1080"),
      boring::fuzz::BytesFromString("http://127.0.0.1:8080/proxy.pac"),
      boring::fuzz::BytesFromString("pac+http://127.0.0.1:8080/wpad.dat"),
      boring::fuzz::BytesFromString("socks5://127.0.0.1:0"),
      boring::fuzz::BytesFromString("socks5://127.0.0.1:70000"),
      boring::fuzz::BytesFromString("socks5://127.0.0.1:1080;direct://"),
      boring::fuzz::BytesFromString(
          "Storage/ext/boring_container/A1B2C3D4E5F6"),
      boring::fuzz::BytesFromString(
          "Storage\\ext\\boring_container\\a1b2c3d4e5f6"),
      boring::fuzz::BytesFromString(
          "../Storage/ext/boring_container/A1B2C3D4E5F6"),
  };

  return boring::fuzz::RunStandaloneFuzzer("fuzz_container_proxy", seeds, argc,
                                           argv, 2500, 0x17b0c0deULL);
}
#endif
