// Copyright 2026 boring. BSD style license.

#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/translate/model_registry.h"
#include "tools/fuzz/standalone_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view json(reinterpret_cast<const char*>(data), size);

  // 1. Fuzz single-manifest JSON parser + canonical round-trip invariant.
  boring::translate::ModelManifest manifest;
  if (boring::translate::ParseManifestJson(json, &manifest) ==
      boring::translate::ManifestError::kOk) {
    if (boring::translate::ValidateManifest(manifest) !=
        boring::translate::ManifestError::kOk) {
      std::abort();
    }
    const std::string serialized =
        boring::translate::SerializeManifestJson(manifest);
    boring::translate::ModelManifest reparsed;
    if (boring::translate::ParseManifestJson(serialized, &reparsed) !=
        boring::translate::ManifestError::kOk) {
      std::abort();
    }
    if (!(reparsed == manifest)) {
      std::abort();
    }
  }

  // 2. Fuzz catalog JSON loader (atomic registration & rollback).
  boring::translate::ModelRegistry registry;
  const boring::translate::ManifestError cat_err =
      registry.LoadCatalogJson(json);
  if (cat_err != boring::translate::ManifestError::kOk &&
      registry.size() != 0) {
    // Failed catalog load must never leave partial state behind.
    std::abort();
  }
  if (cat_err == boring::translate::ManifestError::kOk &&
      registry.size() > 0) {
    (void)registry.PlanTranslation("es", "de");
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  const std::string sha =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const std::string valid_manifest =
      "{\"pair_id\":\"es-en\",\"from_lang\":\"es\",\"to_lang\":\"en\","
      "\"version\":\"1.0.0\",\"engine\":\"bergamot-opus-mt\","
      "\"download_url\":\"https://example.invalid/es-en.bin\","
      "\"files\":[{\"relative_path\":\"model.intgemm.alphas.bin\","
      "\"sha256_hex\":\"" +
      sha + "\",\"size_bytes\":1024,\"role\":\"model\"}]}";
  const std::string valid_catalog =
      "{\"schema_version\":1,\"models\":[" + valid_manifest + "]}";

  std::vector<std::vector<uint8_t>> seeds = {
      boring::fuzz::BytesFromString(valid_manifest),
      boring::fuzz::BytesFromString(valid_catalog),
      boring::fuzz::BytesFromString(
          "{\"from_lang\":\"es\",\"to_lang\":\"en\",\"version\":\"1.0\","
          "\"files\":[{\"relative_path\":\"../escape.bin\",\"sha256\":\"" +
          sha + "\",\"size_bytes\":10}]}"),
      boring::fuzz::BytesFromString(
          "{\"from_lang\":\"es\",\"to_lang\":\"en\",\"version\":\"1.0\","
          "\"files\":[{\"relative_path\":\"CON.bin\",\"sha256\":\"" +
          sha + "\",\"size_bytes\":10}]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"models\":[{\"unknown\":[[[[[[[[[[[[[[[[[[[[["
          "[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}]}"),
      boring::fuzz::BytesFromString("{\"pair_id\":\"\\uD800\"}"),
  };

  return boring::fuzz::RunStandaloneFuzzer("fuzz_model_registry", seeds, argc,
                                           argv, 2500, 0x13d090d4ULL);
}
#endif
