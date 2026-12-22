// Copyright 2026 boring. BSD style license.

#ifndef TOOLS_FUZZ_STANDALONE_DRIVER_H_
#define TOOLS_FUZZ_STANDALONE_DRIVER_H_

// Deterministic standalone runner for libFuzzer harnesses when compiled without
// -fsanitize=fuzzer (e.g., local Windows clang-cl smoke checks).
//
// When compiled with libFuzzer, FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION is
// defined and libFuzzer supplies main() directly.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

namespace boring::fuzz {

class SplitMix64 {
 public:
  explicit SplitMix64(uint64_t seed) : state_(seed) {}

  uint64_t NextU64() {
    state_ += 0x9e3779b97f4a7c15ULL;
    uint64_t z = state_;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  }

  size_t NextIndex(size_t bound) {
    return bound == 0 ? 0 : static_cast<size_t>(NextU64() % bound);
  }

  std::vector<uint8_t> Mutate(const std::vector<uint8_t>& base,
                              size_t max_len = 8192) {
    std::vector<uint8_t> out = base;
    const size_t ops = 1 + NextIndex(6);
    for (size_t i = 0; i < ops; ++i) {
      const size_t op = NextIndex(6);
      if (op == 0 && !out.empty()) {
        const size_t idx = NextIndex(out.size());
        out[idx] ^= static_cast<uint8_t>(1u << NextIndex(8));
      } else if (op == 1 && !out.empty()) {
        const size_t idx = NextIndex(out.size());
        out[idx] = static_cast<uint8_t>(NextU64() & 0xffu);
      } else if (op == 2 && !out.empty()) {
        out.resize(NextIndex(out.size()));
      } else if (op == 3 && out.size() < max_len) {
        const size_t add = 1 + NextIndex(32);
        for (size_t k = 0; k < add && out.size() < max_len; ++k) {
          out.push_back(static_cast<uint8_t>(NextU64() & 0xffu));
        }
      } else if (op == 4 && out.size() >= 2) {
        const size_t a = NextIndex(out.size());
        const size_t b = NextIndex(out.size());
        const uint8_t tmp = out[a];
        out[a] = out[b];
        out[b] = tmp;
      } else if (op == 5 && !out.empty() && out.size() < max_len) {
        const size_t pos = NextIndex(out.size());
        static constexpr uint8_t kInteresting[] = {
            0x00, 0x01, 0x7f, 0x80, 0xff, '{', '}', '[', ']', '"', '\\', '/',
            '.',  ':',  '\n', '\r',
        };
        const uint8_t val =
            kInteresting[NextIndex(sizeof(kInteresting) / sizeof(uint8_t))];
        out.insert(out.begin() + static_cast<std::ptrdiff_t>(pos), val);
      } else if (out.size() < max_len) {
        out.push_back(static_cast<uint8_t>(NextU64() & 0xffu));
      }
    }
    return out;
  }

 private:
  uint64_t state_;
};

inline std::vector<uint8_t> BytesFromString(std::string_view s) {
  return std::vector<uint8_t>(
      reinterpret_cast<const uint8_t*>(s.data()),
      reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

inline int RunStandaloneFuzzer(std::string_view name,
                               const std::vector<std::vector<uint8_t>>& seeds,
                               int argc,
                               char** argv,
                               size_t default_iters = 2000,
                               uint64_t prng_seed = 0x13d0c0deULL) {
  size_t iterations = default_iters;
  std::vector<std::string> extra_files;

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--iters" && i + 1 < argc) {
      const long long parsed = std::atoll(argv[++i]);
      if (parsed >= 0) {
        iterations = static_cast<size_t>(parsed);
      }
    } else if (arg.starts_with("--iters=")) {
      const long long parsed = std::atoll(argv[i] + 8);
      if (parsed >= 0) {
        iterations = static_cast<size_t>(parsed);
      }
    } else if (!arg.starts_with("-")) {
      extra_files.emplace_back(arg);
    }
  }

  std::vector<std::vector<uint8_t>> corpus = seeds;
  corpus.emplace_back();  // Always exercise empty input.

  for (const std::string& path : extra_files) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      std::cerr << name << ": failed to open input file: " << path << "\n";
      return 2;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    corpus.push_back(std::move(bytes));
  }

  // Run every seed deterministically first.
  size_t total_runs = 0;
  for (const auto& entry : corpus) {
    LLVMFuzzerTestOneInput(entry.data(), entry.size());
    ++total_runs;
  }

  // Run deterministic PRNG mutations + pure random buffers.
  SplitMix64 rng(prng_seed);
  for (size_t i = 0; i < iterations; ++i) {
    std::vector<uint8_t> sample;
    if (i % 5 == 0) {
      const size_t len = rng.NextIndex(1024);
      sample.resize(len);
      for (uint8_t& b : sample) {
        b = static_cast<uint8_t>(rng.NextU64() & 0xffu);
      }
    } else {
      const auto& base = corpus[rng.NextIndex(corpus.size())];
      sample = rng.Mutate(base);
    }
    LLVMFuzzerTestOneInput(sample.data(), sample.size());
    ++total_runs;
  }

  std::cout << name << ": OK (" << corpus.size() << " seeds, " << total_runs
            << " total inputs)\n";
  return 0;
}

}  // namespace boring::fuzz

#endif  // !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

#endif  // TOOLS_FUZZ_STANDALONE_DRIVER_H_
