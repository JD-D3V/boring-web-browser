#!/usr/bin/env python3
"""Comprehensive offline unit, C++20 compiled end-to-end, fuzz smoke, and
Chromium 159 syntax tests for Wave 17A: Cryptographically Verified Binary Delta
Updates (BDELTA1 + //third_party/zstd + BoringSSL Ed25519/SHA-256).

Exercises:
  1. Hygiene, GN dependency boundaries, gn format --dry-run, connections.json,
     and 0-patch budget checks.
  2. Read-only Chromium 159 clang-cl /Zs /WX checks on delta_patch.cc,
     update_policy.cc, and browser_updater.cc.
  3. Real compiled C++20 end-to-end probe linking production delta_patch.cc +
     update_policy.cc + real Chromium third_party/zstd decompress C sources +
     RFC 8032 Ed25519 & FIPS 180-4 SHA-256 matching BoringSSL's ABI:
       - make_delta.py -> C++ delta_patch.cc round-trip (identical, patched,
         relocated blocks, multi-block RLE > 256 KiB, empty target, unrelated)
       - All 3 mandatory verification stages in ApplyVerifiedDelta:
         Stage 1 (.bdelta Ed25519 + SHA-256), Stage 2 (base SHA-256 before
         decode), Stage 3 (.part temp write -> target_sha256 + full-installer
         Ed25519 -> atomic rename), plus temp .part cleanup on every failure
       - Hard security caps (>512 MiB, >256 MiB, overflow, trailing bytes,
         multi-frame zstd smuggling, out-of-bounds base offsets, unknown ops)
       - C++ ValidateDeltaOffer policy checks (pinned hosts, monotonicity,
         base match, Ed25519/SHA-256 syntax, 256 MiB length cap)
  4. make_delta.py CLI (generation, determinism, --key signing, --json-meta,
     --verify) and make_appcast.py --delta (colon spec with Windows paths &
     ports, JSON metadata, repeatable flags, backward compatibility).
  5. browser_updater.{h,cc} ParseAppcastXml <sparkle:deltas> +
     SelectDeltaOfferForVersion contracts.
  6. fuzz_delta_patch.cc standalone smoke (both pure standalone AND linked
     with real Chromium third_party/zstd decompress sources).
  7. verify_update_recovery.py delta recovery & full-installer fallback checks.

100% offline. Never mutates E:\\ung-159-112. Zero visible browser windows.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"
UPDATE_DIR = BORING / "update"

DELTA_H = UPDATE_DIR / "delta_patch.h"
DELTA_CC = UPDATE_DIR / "delta_patch.cc"
POLICY_H = UPDATE_DIR / "update_policy.h"
POLICY_CC = UPDATE_DIR / "update_policy.cc"
UPDATER_H = UPDATE_DIR / "browser_updater.h"
UPDATER_CC = UPDATE_DIR / "browser_updater.cc"
UPDATE_GN = UPDATE_DIR / "BUILD.gn"
MAKE_DELTA_PY = TOOLS / "make_delta.py"
MAKE_APPCAST_PY = TOOLS / "make_appcast.py"
VERIFY_RECOVERY_PY = TOOLS / "verify_update_recovery.py"
FUZZ_DELTA_CC = TOOLS / "fuzz" / "fuzz_delta_patch.cc"

OWNED_FILES = (
    DELTA_H,
    DELTA_CC,
    POLICY_H,
    POLICY_CC,
    UPDATER_H,
    UPDATER_CC,
    UPDATE_GN,
    MAKE_DELTA_PY,
    MAKE_APPCAST_PY,
    VERIFY_RECOVERY_PY,
    FUZZ_DELTA_CC,
)

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"
CHROMIUM_159_ZSTD_DIR = CHROMIUM_159_SRC / "third_party" / "zstd" / "src" / "lib"
CHROMIUM_159_BSSL_INC = (
    CHROMIUM_159_SRC / "third_party" / "boringssl" / "src" / "include"
)
LIKE_UPDATER_OBJ = "obj/components/boring/update/update/browser_updater.obj"

ZSTD_DECOMPRESS_C_FILES = (
    "common/debug.c",
    "common/entropy_common.c",
    "common/error_private.c",
    "common/fse_decompress.c",
    "common/pool.c",
    "common/threading.c",
    "common/xxhash.c",
    "common/zstd_common.c",
    "decompress/huf_decompress.c",
    "decompress/zstd_ddict.c",
    "decompress/zstd_decompress.c",
    "decompress/zstd_decompress_block.c",
)

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import make_appcast  # noqa: E402
import make_delta  # noqa: E402
import patch_budget  # noqa: E402
import verify_update_recovery as recovery_harness  # noqa: E402

SPARKLE_NS = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"
BORING_NS = f"{{{make_appcast.BORING_NS}}}"


def to_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def make_temp_dir(prefix: str = "boring-w17a-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


# ---------------------------------------------------------------------------
# C++20 end-to-end probe source linking production delta_patch.cc +
# update_policy.cc + real Chromium third_party/zstd decompress C sources.
# Provides exact BoringSSL ABI symbols (SHA256_Init/Update/Final,
# OPENSSL_cleanse, ED25519_verify) implemented with FIPS 180-4 SHA-256,
# Windows CNG SHA-512, and exact RFC 8032 Ed25519 field arithmetic.

_CPP_PROBE_SOURCE = r"""
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/update/delta_patch.h"
#include "components/boring/update/update_policy.h"
#include "third_party/boringssl/src/include/openssl/curve25519.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/sha2.h"

#pragma comment(lib, "bcrypt.lib")

namespace {

using u128 = unsigned __int128;

// ---- FIPS 180-4 SHA-256 implementing BoringSSL's SHA256_CTX ABI ------------

uint32_t Rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

void Sha256CompressBlock(uint32_t state[8], const uint8_t block[64]) {
  static constexpr uint32_t kRound[64] = {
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
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
           (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
           (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
           static_cast<uint32_t>(block[i * 4 + 3]);
  }
  for (int i = 16; i < 64; ++i) {
    const uint32_t s0 =
        Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const uint32_t s1 =
        Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (int i = 0; i < 64; ++i) {
    const uint32_t s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
    const uint32_t ch = (e & f) ^ ((~e) & g);
    const uint32_t t1 = h + s1 + ch + kRound[i] + w[i];
    const uint32_t s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
    const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t t2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

// ---- Exact RFC 8032 Ed25519 verification over GF(2^255 - 19) ---------------

struct U256 {
  uint64_t l[4] = {0, 0, 0, 0};
};

constexpr U256 kEdP = {{0xffffffffffffffedULL, 0xffffffffffffffffULL,
                        0xffffffffffffffffULL, 0x7fffffffffffffffULL}};
constexpr U256 kEdL = {{0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL,
                        0x0000000000000000ULL, 0x1000000000000000ULL}};

int Cmp256(const U256& a, const U256& b) {
  for (int i = 3; i >= 0; --i) {
    if (a.l[i] < b.l[i]) return -1;
    if (a.l[i] > b.l[i]) return 1;
  }
  return 0;
}

U256 SubRaw256(const U256& a, const U256& b) {
  U256 r{};
  u128 borrow = 0;
  for (int i = 0; i < 4; ++i) {
    const u128 ai = a.l[i];
    const u128 bi = static_cast<u128>(b.l[i]) + borrow;
    if (ai >= bi) {
      r.l[i] = static_cast<uint64_t>(ai - bi);
      borrow = 0;
    } else {
      r.l[i] = static_cast<uint64_t>((static_cast<u128>(1) << 64) + ai - bi);
      borrow = 1;
    }
  }
  return r;
}

U256 FeReduce(const U256& a) {
  U256 r = a;
  while (Cmp256(r, kEdP) >= 0) {
    r = SubRaw256(r, kEdP);
  }
  return r;
}

U256 FeAdd(const U256& a, const U256& b) {
  U256 r{};
  u128 carry = 0;
  for (int i = 0; i < 4; ++i) {
    const u128 sum = static_cast<u128>(a.l[i]) + b.l[i] + carry;
    r.l[i] = static_cast<uint64_t>(sum);
    carry = sum >> 64;
  }
  if (carry) {
    u128 c2 = 38;
    for (int i = 0; i < 4; ++i) {
      const u128 sum = static_cast<u128>(r.l[i]) + c2;
      r.l[i] = static_cast<uint64_t>(sum);
      c2 = sum >> 64;
    }
  }
  return FeReduce(r);
}

U256 FeSub(const U256& a, const U256& b) {
  if (Cmp256(a, b) >= 0) {
    return FeReduce(SubRaw256(a, b));
  }
  return FeAdd(a, SubRaw256(kEdP, FeReduce(b)));
}

U256 FeMul(const U256& a, const U256& b) {
  uint64_t prod[8] = {};
  for (int i = 0; i < 4; ++i) {
    u128 carry = 0;
    for (int j = 0; j < 4; ++j) {
      const u128 cur = static_cast<u128>(prod[i + j]) +
                       static_cast<u128>(a.l[i]) * b.l[j] + carry;
      prod[i + j] = static_cast<uint64_t>(cur);
      carry = cur >> 64;
    }
    prod[i + 4] = static_cast<uint64_t>(carry);
  }
  // Fold high 256 bits using 2^256 == 38 (mod 2^255 - 19).
  u128 carry = 0;
  for (int i = 0; i < 4; ++i) {
    const u128 cur =
        static_cast<u128>(prod[i]) + static_cast<u128>(prod[i + 4]) * 38u + carry;
    prod[i] = static_cast<uint64_t>(cur);
    carry = cur >> 64;
  }
  // Fold remaining carry (at most ~39) using 2^256 == 38.
  u128 c2 = carry * 38u;
  U256 r{};
  for (int i = 0; i < 4; ++i) {
    const u128 cur = static_cast<u128>(prod[i]) + c2;
    r.l[i] = static_cast<uint64_t>(cur);
    c2 = cur >> 64;
  }
  if (c2) {
    u128 c3 = c2 * 38u;
    for (int i = 0; i < 4; ++i) {
      const u128 cur = static_cast<u128>(r.l[i]) + c3;
      r.l[i] = static_cast<uint64_t>(cur);
      c3 = cur >> 64;
    }
  }
  return FeReduce(r);
}

U256 FePow(U256 base, const U256& exp) {
  U256 acc = {{1, 0, 0, 0}};
  for (int limb = 0; limb < 4; ++limb) {
    for (int bit = 0; bit < 64; ++bit) {
      if ((exp.l[limb] >> bit) & 1ULL) {
        acc = FeMul(acc, base);
      }
      base = FeMul(base, base);
    }
  }
  return acc;
}

U256 FeInv(const U256& a) {
  constexpr U256 kPm2 = {{0xffffffffffffffebULL, 0xffffffffffffffffULL,
                          0xffffffffffffffffULL, 0x7fffffffffffffffULL}};
  return FePow(a, kPm2);
}

U256 FeFromU64(uint64_t v) { return {{v, 0, 0, 0}}; }

U256 FeD() {
  // d = -121665 / 121666 mod p
  const U256 neg121665 = FeSub(FeFromU64(0), FeFromU64(121665));
  return FeMul(neg121665, FeInv(FeFromU64(121666)));
}

U256 FeSqrtM1() {
  // 2^((p - 1) / 4) mod p
  constexpr U256 kExp = {{0xfffffffffffffffbULL, 0xffffffffffffffffULL,
                          0xffffffffffffffffULL, 0x1fffffffffffffffULL}};
  return FePow(FeFromU64(2), kExp);
}

bool FeIsZero(const U256& a) {
  return (a.l[0] | a.l[1] | a.l[2] | a.l[3]) == 0;
}

bool RecoverX(const U256& y, uint64_t sign, U256* out_x) {
  if (Cmp256(y, kEdP) >= 0) return false;
  const U256 y2 = FeMul(y, y);
  const U256 num = FeSub(y2, FeFromU64(1));
  const U256 den = FeAdd(FeMul(FeD(), y2), FeFromU64(1));
  const U256 x2 = FeMul(num, FeInv(den));
  if (FeIsZero(x2)) {
    if (sign != 0) return false;
    *out_x = FeFromU64(0);
    return true;
  }
  constexpr U256 kP38 = {{0xfffffffffffffffeULL, 0xffffffffffffffffULL,
                          0xffffffffffffffffULL, 0x0fffffffffffffffULL}};
  U256 x = FePow(x2, kP38);
  if (Cmp256(FeMul(x, x), x2) != 0) {
    x = FeMul(x, FeSqrtM1());
  }
  if (Cmp256(FeMul(x, x), x2) != 0) {
    return false;
  }
  if ((x.l[0] & 1ULL) != sign) {
    x = FeSub(FeFromU64(0), x);
  }
  *out_x = x;
  return true;
}

struct EdPoint {
  U256 x;
  U256 y;
  U256 z;
  U256 t;
};

EdPoint PointNeutral() {
  return {FeFromU64(0), FeFromU64(1), FeFromU64(1), FeFromU64(0)};
}

EdPoint PointBase() {
  const U256 by = FeMul(FeFromU64(4), FeInv(FeFromU64(5)));
  U256 bx{};
  RecoverX(by, 0, &bx);
  return {bx, by, FeFromU64(1), FeMul(bx, by)};
}

EdPoint PointAdd(const EdPoint& p, const EdPoint& q) {
  const U256 a = FeMul(FeSub(p.y, p.x), FeSub(q.y, q.x));
  const U256 b = FeMul(FeAdd(p.y, p.x), FeAdd(q.y, q.x));
  const U256 c = FeMul(FeMul(FeFromU64(2), FeMul(p.t, q.t)), FeD());
  const U256 d = FeMul(FeFromU64(2), FeMul(p.z, q.z));
  const U256 e = FeSub(b, a);
  const U256 f = FeSub(d, c);
  const U256 g = FeAdd(d, c);
  const U256 h = FeAdd(b, a);
  return {FeMul(e, f), FeMul(g, h), FeMul(f, g), FeMul(e, h)};
}

EdPoint PointMul(const U256& scalar, EdPoint point) {
  EdPoint acc = PointNeutral();
  for (int limb = 0; limb < 4; ++limb) {
    for (int bit = 0; bit < 64; ++bit) {
      if ((scalar.l[limb] >> bit) & 1ULL) {
        acc = PointAdd(acc, point);
      }
      point = PointAdd(point, point);
    }
  }
  return acc;
}

bool PointEqual(const EdPoint& p, const EdPoint& q) {
  return Cmp256(FeMul(p.x, q.z), FeMul(q.x, p.z)) == 0 &&
         Cmp256(FeMul(p.y, q.z), FeMul(q.y, p.z)) == 0;
}

U256 LoadLe256(const uint8_t raw[32]) {
  U256 v{};
  for (int i = 0; i < 4; ++i) {
    uint64_t limb = 0;
    for (int b = 0; b < 8; ++b) {
      limb |= static_cast<uint64_t>(raw[i * 8 + b]) << (b * 8);
    }
    v.l[i] = limb;
  }
  return v;
}

bool PointDecompress(const uint8_t enc[32], EdPoint* out) {
  U256 y = LoadLe256(enc);
  const uint64_t sign = (y.l[3] >> 63) & 1ULL;
  y.l[3] &= 0x7fffffffffffffffULL;
  U256 x{};
  if (!RecoverX(y, sign, &x)) return false;
  *out = {x, y, FeFromU64(1), FeMul(x, y)};
  return true;
}

bool ComputeSha512Cng(const uint8_t* a, size_t a_len,
                      const uint8_t* b, size_t b_len,
                      const uint8_t* c, size_t c_len,
                      uint8_t out[64]) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (!BCRYPT_SUCCESS(::BCryptOpenAlgorithmProvider(
          &alg, BCRYPT_SHA512_ALGORITHM, nullptr, 0))) {
    return false;
  }
  BCRYPT_HASH_HANDLE hash = nullptr;
  bool ok = false;
  if (BCRYPT_SUCCESS(::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0))) {
    ok = true;
    if (ok && a_len > 0) {
      ok = BCRYPT_SUCCESS(::BCryptHashData(
          hash, const_cast<PUCHAR>(a), static_cast<ULONG>(a_len), 0));
    }
    if (ok && b_len > 0) {
      ok = BCRYPT_SUCCESS(::BCryptHashData(
          hash, const_cast<PUCHAR>(b), static_cast<ULONG>(b_len), 0));
    }
    if (ok && c_len > 0) {
      ok = BCRYPT_SUCCESS(::BCryptHashData(
          hash, const_cast<PUCHAR>(c), static_cast<ULONG>(c_len), 0));
    }
    if (ok) {
      ok = BCRYPT_SUCCESS(::BCryptFinishHash(hash, out, 64, 0));
    }
    ::BCryptDestroyHash(hash);
  }
  ::BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

// Compute 512-bit little-endian integer mod L via exact shift-and-subtract.
U256 ModL512(const uint8_t digest[64]) {
  U256 rem{};
  for (int byte_idx = 63; byte_idx >= 0; --byte_idx) {
    for (int bit = 7; bit >= 0; --bit) {
      // rem = (rem << 1) | cur_bit
      uint64_t carry = (digest[byte_idx] >> bit) & 1u;
      for (int i = 0; i < 4; ++i) {
        const uint64_t next_carry = rem.l[i] >> 63;
        rem.l[i] = (rem.l[i] << 1) | carry;
        carry = next_carry;
      }
      if (carry || Cmp256(rem, kEdL) >= 0) {
        rem = SubRaw256(rem, kEdL);
      }
    }
  }
  return rem;
}

}  // namespace

extern "C" {

void OPENSSL_cleanse(void* ptr, size_t len) {
  if (ptr && len > 0) {
    ::SecureZeroMemory(ptr, len);
  }
}

int SHA256_Init(SHA256_CTX* sha) {
  if (!sha) return 0;
  sha->h[0] = 0x6a09e667u;
  sha->h[1] = 0xbb67ae85u;
  sha->h[2] = 0x3c6ef372u;
  sha->h[3] = 0xa54ff53au;
  sha->h[4] = 0x510e527fu;
  sha->h[5] = 0x9b05688cu;
  sha->h[6] = 0x1f83d9abu;
  sha->h[7] = 0x5be0cd19u;
  sha->Nl = 0;
  sha->Nh = 0;
  sha->num = 0;
  sha->md_len = SHA256_DIGEST_LENGTH;
  return 1;
}

int SHA256_Update(SHA256_CTX* sha, const void* data, size_t len) {
  if (!sha) return 0;
  const auto* p = static_cast<const uint8_t*>(data);
  uint64_t total_bits =
      (static_cast<uint64_t>(sha->Nh) << 32) | static_cast<uint64_t>(sha->Nl);
  total_bits += static_cast<uint64_t>(len) * 8ULL;
  sha->Nl = static_cast<uint32_t>(total_bits & 0xffffffffULL);
  sha->Nh = static_cast<uint32_t>(total_bits >> 32);

  size_t i = 0;
  if (sha->num > 0) {
    while (i < len && sha->num < 64) {
      sha->data[sha->num++] = p[i++];
    }
    if (sha->num == 64) {
      Sha256CompressBlock(sha->h, sha->data);
      sha->num = 0;
    }
  }
  while (i + 64 <= len) {
    Sha256CompressBlock(sha->h, p + i);
    i += 64;
  }
  while (i < len) {
    sha->data[sha->num++] = p[i++];
  }
  return 1;
}

int SHA256_Final(uint8_t out[SHA256_DIGEST_LENGTH], SHA256_CTX* sha) {
  if (!sha || !out) return 0;
  const uint64_t total_bits =
      (static_cast<uint64_t>(sha->Nh) << 32) | static_cast<uint64_t>(sha->Nl);
  sha->data[sha->num++] = 0x80u;
  if (sha->num > 56) {
    while (sha->num < 64) sha->data[sha->num++] = 0;
    Sha256CompressBlock(sha->h, sha->data);
    sha->num = 0;
  }
  while (sha->num < 56) sha->data[sha->num++] = 0;
  for (int shift = 56; shift >= 0; shift -= 8) {
    sha->data[sha->num++] = static_cast<uint8_t>((total_bits >> shift) & 0xffu);
  }
  Sha256CompressBlock(sha->h, sha->data);
  for (int i = 0; i < 8; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>((sha->h[i] >> 24) & 0xffu);
    out[i * 4 + 1] = static_cast<uint8_t>((sha->h[i] >> 16) & 0xffu);
    out[i * 4 + 2] = static_cast<uint8_t>((sha->h[i] >> 8) & 0xffu);
    out[i * 4 + 3] = static_cast<uint8_t>(sha->h[i] & 0xffu);
  }
  return 1;
}

int ED25519_verify(const uint8_t* message,
                   size_t message_len,
                   const uint8_t signature[64],
                   const uint8_t public_key[32]) {
  if (!signature || !public_key) return 0;
  EdPoint a_pt{};
  if (!PointDecompress(public_key, &a_pt)) return 0;
  const U256 s = LoadLe256(signature + 32);
  if (Cmp256(s, kEdL) >= 0) return 0;
  EdPoint r_pt{};
  if (!PointDecompress(signature, &r_pt)) return 0;
  uint8_t h_digest[64] = {};
  if (!ComputeSha512Cng(signature, 32, public_key, 32, message, message_len,
                        h_digest)) {
    return 0;
  }
  const U256 k = ModL512(h_digest);
  const EdPoint lhs = PointMul(s, PointBase());
  const EdPoint rhs = PointAdd(r_pt, PointMul(k, a_pt));
  return PointEqual(lhs, rhs) ? 1 : 0;
}

}  // extern "C"

namespace upd = boring::update;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::vector<uint8_t> FromHexBytes(std::string_view hex) {
  if (hex == "-") return {};
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<uint8_t>((HexVal(hex[i]) << 4) | HexVal(hex[i + 1])));
  }
  return out;
}

std::string FromHexStr(std::string_view hex) {
  auto v = FromHexBytes(hex);
  return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

std::string ToHexBytes(std::span<const uint8_t> bytes) {
  if (bytes.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0f]);
    out.push_back(kHex[b & 0x0f]);
  }
  return out;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    std::istringstream in(line);
    std::string op;
    in >> op;

    if (op == "VERIFY_SIG") {
      std::string msg_h, sig_h, pub_h;
      in >> msg_h >> sig_h >> pub_h;
      auto msg = FromHexBytes(msg_h);
      auto sig = FromHexBytes(sig_h);
      auto pub = FromHexBytes(pub_h);
      if (sig.size() != 64 || pub.size() != 32) {
        std::cout << "BAD_LEN\n";
        continue;
      }
      std::array<uint8_t, 64> sig_a{};
      std::array<uint8_t, 32> pub_a{};
      std::copy_n(sig.begin(), 64, sig_a.begin());
      std::copy_n(pub.begin(), 32, pub_a.begin());
      const bool ok = upd::VerifyDeltaSignature(msg, sig_a, pub_a);
      std::cout << (ok ? "1" : "0") << "\n";
    } else if (op == "FILE_SHA256") {
      std::string path_h;
      uint64_t max_b = upd::kMaxDeltaFromBytes;
      in >> path_h >> max_b;
      std::array<uint8_t, 32> digest{};
      uint64_t sz = 0;
      const bool ok =
          upd::ComputeFileSha256(FromHexStr(path_h), &digest, &sz, max_b);
      if (!ok) {
        std::cout << "ERR\n";
      } else {
        std::cout << "OK " << sz << " " << ToHexBytes(digest) << "\n";
      }
    } else if (op == "APPLY_BUF") {
      std::string base_h, delta_h;
      uint64_t max_t = upd::kMaxDeltaTargetBytes;
      uint64_t max_ops = upd::kMaxDeltaOpCount;
      in >> base_h >> delta_h >> max_t >> max_ops;
      auto base = FromHexBytes(base_h);
      auto delta = FromHexBytes(delta_h);
      upd::DeltaApplyOptions opts;
      opts.max_target_bytes = max_t;
      opts.max_op_count = max_ops;
      std::vector<uint8_t> target;
      const auto st = upd::ApplyDeltaBuffer(base, delta, &target, opts);
      std::cout << upd::DeltaApplyStatusToString(st) << " " << target.size()
                << " " << ToHexBytes(target) << "\n";
    } else if (op == "APPLY_VERIFIED") {
      std::string base_p, delta_p, out_p, pub_h, dsig_h, tsig_h, dsha_h, tsha_h;
      in >> base_p >> delta_p >> out_p >> pub_h >> dsig_h >> tsig_h >> dsha_h >>
          tsha_h;
      const std::string base_s = FromHexStr(base_p);
      const std::string delta_s = FromHexStr(delta_p);
      const std::string out_s = FromHexStr(out_p);
      auto pub = FromHexBytes(pub_h);
      auto dsig = FromHexBytes(dsig_h);
      auto tsig = FromHexBytes(tsig_h);
      std::array<uint8_t, 32> pub_a{};
      std::array<uint8_t, 64> dsig_a{};
      std::array<uint8_t, 64> tsig_a{};
      std::copy_n(pub.begin(), 32, pub_a.begin());
      std::copy_n(dsig.begin(), 64, dsig_a.begin());
      std::copy_n(tsig.begin(), 64, tsig_a.begin());

      upd::VerifiedDeltaRequest req{
          .base_installer_path_utf8 = base_s,
          .delta_file_path_utf8 = delta_s,
          .output_installer_path_utf8 = out_s,
          .public_key = pub_a,
          .delta_signature = dsig_a,
          .target_installer_signature = tsig_a,
      };
      if (dsha_h != "-") {
        auto dsha = FromHexBytes(dsha_h);
        std::array<uint8_t, 32> a{};
        std::copy_n(dsha.begin(), 32, a.begin());
        req.expected_delta_sha256 = a;
      }
      if (tsha_h != "-") {
        auto tsha = FromHexBytes(tsha_h);
        std::array<uint8_t, 32> a{};
        std::copy_n(tsha.begin(), 32, a.begin());
        req.expected_target_sha256 = a;
      }
      const auto res = upd::ApplyVerifiedDelta(req);
      std::cout << (res.ok() ? 1 : 0) << " "
                << (res.should_fallback_to_full ? 1 : 0) << " "
                << upd::DeltaApplyStatusToString(res.status) << " "
                << res.output_size << " " << ToHexBytes(res.output_sha256)
                << "\n";
    } else if (op == "VALIDATE_DELTA_OFFER") {
      std::string cur_h, targ_h, from_h, url_h, sig_h, sha_h;
      uint64_t len_b = 0;
      int allow_local = 0;
      in >> cur_h >> targ_h >> from_h >> url_h >> sig_h >> sha_h >> len_b >>
          allow_local;
      upd::DeltaOffer offer;
      offer.delta_from_version = FromHexStr(from_h);
      offer.url = FromHexStr(url_h);
      offer.ed_signature_b64 = FromHexStr(sig_h);
      offer.sha256_hex = FromHexStr(sha_h);
      offer.length_bytes = len_b;
      upd::UpdatePolicyConfig cfg;
      cfg.allow_localhost_http = (allow_local != 0);
      const auto res = upd::ValidateDeltaOffer(offer, FromHexStr(cur_h),
                                               FromHexStr(targ_h), cfg);
      std::cout << (res.allowed() ? 1 : 0) << " "
                << upd::DecisionToString(res.decision) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
"""


def _build_delta_cpp_probe() -> str:
    """Compile and cache the C++20 probe against real Chromium zstd + BoringSSL ABI."""
    clang_cl = find_clang_cl()
    if not clang_cl:
        raise unittest.SkipTest("clang-cl is not installed here")
    if not CHROMIUM_159_ZSTD_DIR.is_dir() or not CHROMIUM_159_BSSL_INC.is_dir():
        raise unittest.SkipTest("Read-only Chromium 159 zstd/boringssl not present")
    vcvars = _probe_cache.find_vcvars()
    if not vcvars:
        raise unittest.SkipTest("Visual Studio 2022 headers are not installed here")

    env, _cl = _probe_cache._vcvars_env(vcvars)
    zstd_sources = [CHROMIUM_159_ZSTD_DIR / rel for rel in ZSTD_DECOMPRESS_C_FILES]
    for src in zstd_sources:
        assert src.is_file(), f"Missing Chromium zstd source: {src}"

    # Hash probe source + delta_patch + update_policy + compiler path for caching.
    h = hashlib.sha256(b"w17a-delta-probe-v1\0")
    h.update(str(clang_cl).encode("utf-8"))
    h.update(_CPP_PROBE_SOURCE.encode("utf-8"))
    for p in (DELTA_H, DELTA_CC, POLICY_H, POLICY_CC):
        h.update(p.read_bytes())
    key = h.hexdigest()[:20]

    out_dir = _probe_cache.cache_dir() / f"w17a_delta_probe_{key}"
    exe = out_dir / "w17a_delta_probe.exe"
    if exe.is_file():
        return str(exe)

    with make_temp_dir("boring-w17a-build-") as build_tmp:
        bdir = Path(build_tmp)
        probe_cc = bdir / "delta_probe.cc"
        probe_cc.write_text(_CPP_PROBE_SOURCE, encoding="utf-8", newline="\n")

        # 1. Compile zstd C decompress sources once into obj files.
        zstd_objs: list[str] = []
        for c_src in zstd_sources:
            obj = bdir / (c_src.stem + ".obj")
            cmd_c = [
                str(clang_cl),
                "/nologo",
                "/c",
                "/O2",
                "-DZSTD_STRIP_ERROR_STRINGS=1",
                f"-I{CHROMIUM_159_ZSTD_DIR}",
                f"-I{CHROMIUM_159_ZSTD_DIR / 'common'}",
                str(c_src),
                f"/Fo:{obj}",
            ]
            done = subprocess.run(
                cmd_c,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            if done.returncode != 0:
                raise AssertionError(
                    f"Failed compiling zstd C source {c_src.name}:\n"
                    f"{done.stdout}\n{done.stderr}"
                )
            zstd_objs.append(str(obj))

        # 2. Compile C++20 production delta_patch.cc + update_policy.cc + probe
        # into separate object files, then link cleanly.
        cxx_objs: list[str] = []
        for cxx_src in (probe_cc, DELTA_CC, POLICY_CC):
            obj = bdir / (cxx_src.stem + ".obj")
            cmd_cxx = [
                str(clang_cl),
                "/nologo",
                "/c",
                "/std:c++20",
                "/EHsc",
                "/O2",
                "/W3",
                "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                f"-I{CORE}",
                f"-I{CHROMIUM_159_SRC}",
                f"-I{CHROMIUM_159_BSSL_INC}",
                str(cxx_src),
                f"/Fo:{obj}",
            ]
            done = subprocess.run(
                cmd_cxx,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
            )
            if done.returncode != 0:
                raise AssertionError(
                    f"Failed compiling {cxx_src.name} for w17a probe:\n"
                    f"{done.stdout}\n{done.stderr}"
                )
            cxx_objs.append(str(obj))

        staged_exe = bdir / "w17a_delta_probe.exe"
        # Strip _CL_ during the pure link step: conftest.py populates _CL_ with
        # /D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH, which clang-cl appends to
        # the end of argv (breaking linker-only invocations).
        link_env = {k: v for k, v in env.items() if k.upper() != "_CL_"}
        cmd_link = [
            str(clang_cl),
            "/nologo",
            *cxx_objs,
            *zstd_objs,
            "bcrypt.lib",
            f"/Fe:{staged_exe}",
        ]
        done = subprocess.run(
            cmd_link,
            env=link_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        if done.returncode != 0:
            raise AssertionError(
                f"Failed linking w17a C++20 probe:\n{done.stdout}\n{done.stderr}"
            )

        out_dir.mkdir(parents=True, exist_ok=True)
        tmp_dst = out_dir / f"w17a_delta_probe.{os.getpid()}.tmp.exe"
        shutil.copy2(staged_exe, tmp_dst)
        try:
            os.replace(tmp_dst, exe)
        except OSError:
            tmp_dst.unlink(missing_ok=True)
            if not exe.is_file():
                raise
    return str(exe)


class Wave17AHygieneAndChromiumSyntaxTest(unittest.TestCase):
    def test_no_em_dashes_boms_zero_byte_or_forbidden_word(self) -> None:
        for path in OWNED_FILES:
            self.assertTrue(path.is_file(), f"Missing owned file: {path}")
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path.name}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path.name}"
            )

    def test_delta_patch_has_zero_chromium_framework_or_url_deps(self) -> None:
        for path in (DELTA_H, DELTA_CC):
            code = "\n".join(
                ln
                for ln in path.read_text(encoding="utf-8").splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            for forbidden in (
                '#include "base/',
                '#include "content/',
                '#include "chrome/',
                '#include "net/',
                '#include "services/network/',
                '#include "url/',
                "http://",
                "https://",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_update_build_gn_deps_and_gn_format(self) -> None:
        gn_text = UPDATE_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("delta_patch")', gn_text)
        self.assertIn('"delta_patch.cc"', gn_text)
        self.assertIn('"delta_patch.h"', gn_text)
        self.assertIn('"//third_party/zstd:decompress"', gn_text)
        self.assertIn('"//third_party/boringssl"', gn_text)
        self.assertIn('":delta_patch"', gn_text)

        delta_block = gn_text.split('source_set("delta_patch")', 1)[1].split(
            'static_library("update")', 1
        )[0]
        for forbidden in ("//base", "//content/", "//chrome/", "//net", "//url"):
            self.assertNotIn(forbidden, delta_block)

        if CHROMIUM_159_GN.is_file():
            with make_temp_dir("boring-gnfmt-") as tmp:
                lf_copy = Path(tmp) / "BUILD.gn"
                lf_copy.write_bytes(gn_text.replace("\r\n", "\n").encode("utf-8"))
                done = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--dry-run", str(lf_copy)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed:\n{done.stdout}\n{done.stderr}",
                )

    def test_connections_manifest_and_zero_patch_budget(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])
        report = patch_budget.analyze_patch_tree(
            patch_budget.DEFAULT_PATCHES_DIR,
            max_patches=patch_budget.DEFAULT_MAX_PATCHES,
            max_total_hunks=patch_budget.DEFAULT_MAX_TOTAL_HUNKS,
        )
        self.assertTrue(report["check"]["passed"], report["check"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1085)

    def test_chromium_159_clang_cl_strict_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build.ninja not present")
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not found")
        gen_dir = find_chromium_159_gen_dir()
        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_UPDATER_OBJ)

        for src in (DELTA_CC, POLICY_CC, UPDATER_CC):
            with self.subTest(source=src.name):
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if "--" in cmd and (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
                ):
                    cmd = cmd[cmd.index("--") + 1 :]
                cmd[0] = str(clang_cl)
                if gen_dir is not None:
                    remapped: list[str] = []
                    for arg in cmd:
                        if arg in ("-Igen", "/Igen"):
                            remapped.append(f"-I{gen_dir.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(gen_dir / arg[6:]).as_posix()}")
                        else:
                            remapped.append(arg)
                    cmd = remapped
                cmd = [
                    cmd[0],
                    f"-I{CORE.as_posix()}",
                    "/Zs",
                    "/WX",
                    "/clang:-Wall",
                    "/clang:-Wextra",
                    "/clang:-Wno-unused-parameter",
                    "/clang:-Wshadow",
                    "/clang:-Wexit-time-destructors",
                    "/clang:-Werror",
                    *cmd[1:],
                ]
                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"{done.stdout}\n{done.stderr}",
                )


class Wave17ACppEndToEndDeltaTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _build_delta_cpp_probe()

    def ask(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def test_cpp_ed25519_matches_rfc8032_official_vectors(self) -> None:
        vectors = [
            (
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        cmds: list[str] = []
        expected: list[str] = []
        for pub_h, msg_h, sig_h in vectors:
            m = msg_h if msg_h else "-"
            cmds.append(f"VERIFY_SIG {m} {sig_h} {pub_h}")
            expected.append("1")
            bad_sig = bytearray.fromhex(sig_h)
            bad_sig[-1] ^= 0x01
            cmds.append(f"VERIFY_SIG {m} {bad_sig.hex()} {pub_h}")
            expected.append("0")
        self.assertEqual(self.ask(*cmds), expected)

    def test_make_delta_to_cpp_libzstd_roundtrip_all_shapes(self) -> None:
        shared_a = hashlib.sha512(b"w17a-section-a").digest() * 64
        shared_b = hashlib.sha512(b"w17a-section-b").digest() * 64
        cases = [
            ("identical", shared_a, shared_a),
            (
                "scattered_edits_and_relocation",
                b"HDR-V1\x00\x00" + shared_a + b"OLD-STAMP-1234" + shared_b,
                b"HDR-V2\x00\x00"
                + shared_b
                + b"NEW-STAMP-5678"
                + shared_a
                + b"TRAILER-EXT",
            ),
            (
                "in_place_diff_add",
                bytes((i * 13) & 0xFF for i in range(4096)),
                bytes(
                    ((i * 13) + (1 if (i % 97 == 0) else 0)) & 0xFF for i in range(4096)
                ),
            ),
            ("empty_target", shared_a[:128], b""),
            (
                "unrelated_extra_bytes",
                b"AAAA" * 256,
                bytes((i * 73 + 19) & 0xFF for i in range(1024)),
            ),
        ]
        for label, base_b, target_b in cases:
            with self.subTest(case=label):
                delta1, hdr1, _ = make_delta.build_delta_bytes(
                    base_b, target_b, force_fallback_zstd=True
                )
                delta2, _, _ = make_delta.build_delta_bytes(
                    base_b, target_b, force_fallback_zstd=True
                )
                # Strict byte-for-byte determinism.
                self.assertEqual(delta1, delta2)
                self.assertEqual(hdr1.from_size, len(base_b))
                self.assertEqual(hdr1.target_size, len(target_b))

                (line,) = self.ask(
                    f"APPLY_BUF {to_hex(base_b)} {to_hex(delta1)} "
                    f"{make_delta.MAX_TARGET_BYTES} {make_delta.MAX_OP_COUNT}"
                )
                status, out_len_s, out_hex = line.split(" ", 2)
                self.assertEqual(status, "ok", label)
                self.assertEqual(int(out_len_s), len(target_b))
                self.assertEqual(from_hex(out_hex), target_b)

    def test_large_multiblock_rle_roundtrip_via_file_apply(self) -> None:
        # > 300 KiB payload with repeated runs exercising multi-block RFC 8878
        # RLE + raw zstd blocks decoded by real Chromium third_party/zstd.
        seed = hashlib.sha256(b"w17a-multiblock-seed").digest()
        pub = make_delta.ed25519_public_key(seed)
        base_b = (b"\x00" * 140000) + (b"ABCDEFGH" * 20000) + (b"\x5a" * 30000)
        target_b = (
            (b"\x00" * 140000)
            + (b"ABCDEFGH" * 10000)
            + (b"\xff" * 4096)
            + (b"ABCDEFGH" * 10000)
            + (b"\x5b" * 30000)
        )
        delta_b, _, _ = make_delta.build_delta_bytes(
            base_b, target_b, force_fallback_zstd=True
        )
        self.assertLess(len(delta_b), len(target_b) // 10)

        d_sig = make_delta.ed25519_sign(seed, delta_b)
        t_sig = make_delta.ed25519_sign(seed, target_b)
        d_sha = hashlib.sha256(delta_b).digest()
        t_sha = hashlib.sha256(target_b).digest()

        with make_temp_dir("boring-w17a-large-") as tmp:
            work = Path(tmp)
            base_p = work / "base.exe"
            delta_p = work / "patch.bdelta"
            out_p = work / "reconstructed.exe"
            base_p.write_bytes(base_b)
            delta_p.write_bytes(delta_b)

            (sha_line,) = self.ask(
                f"FILE_SHA256 {to_hex(str(base_p))} {make_delta.MAX_FROM_BYTES}"
            )
            self.assertEqual(
                sha_line, f"OK {len(base_b)} {hashlib.sha256(base_b).hexdigest()}"
            )

            (line,) = self.ask(
                f"APPLY_VERIFIED {to_hex(str(base_p))} {to_hex(str(delta_p))} "
                f"{to_hex(str(out_p))} {pub.hex()} {d_sig.hex()} {t_sig.hex()} "
                f"{d_sha.hex()} {t_sha.hex()}"
            )
            ok_f, fb_f, st, out_sz, out_sha = line.split(" ")
            self.assertEqual((ok_f, fb_f, st), ("1", "0", "ok"))
            self.assertEqual(int(out_sz), len(target_b))
            self.assertEqual(out_sha, t_sha.hex())
            self.assertEqual(out_p.read_bytes(), target_b)
            # Zero temp .part files left behind.
            leftovers = [p.name for p in work.iterdir() if ".part." in p.name]
            self.assertEqual(leftovers, [])

    def test_three_stage_verification_tamper_rejection_and_temp_cleanup(self) -> None:
        seed = hashlib.sha256(b"w17a-stage-seed").digest()
        rogue_seed = hashlib.sha256(b"w17a-rogue-seed").digest()
        pub = make_delta.ed25519_public_key(seed)

        base_b = b"MZ-BASE-INSTALLER-" + (b"0123456789abcdef" * 512)
        target_b = b"MZ-NEW-INSTALLER--" + (b"0123456789abcdef" * 512) + b"-END"
        delta_b, _, _ = make_delta.build_delta_bytes(
            base_b, target_b, force_fallback_zstd=True
        )
        d_sig = make_delta.ed25519_sign(seed, delta_b)
        t_sig = make_delta.ed25519_sign(seed, target_b)
        d_sha = hashlib.sha256(delta_b).digest()
        t_sha = hashlib.sha256(target_b).digest()

        with make_temp_dir("boring-w17a-stages-") as tmp:
            work = Path(tmp)
            base_p = work / "base.exe"
            delta_p = work / "patch.bdelta"
            out_p = work / "target.exe"
            base_p.write_bytes(base_b)
            delta_p.write_bytes(delta_b)

            def run_verified(
                *,
                bp: Path = base_p,
                dp: Path = delta_p,
                op: Path = out_p,
                pk: bytes = pub,
                ds: bytes = d_sig,
                ts: bytes = t_sig,
                dh: bytes | None = d_sha,
                th: bytes | None = t_sha,
            ) -> tuple[str, str, str]:
                dh_s = dh.hex() if dh is not None else "-"
                th_s = th.hex() if th is not None else "-"
                (ln,) = self.ask(
                    f"APPLY_VERIFIED {to_hex(str(bp))} {to_hex(str(dp))} "
                    f"{to_hex(str(op))} {pk.hex()} {ds.hex()} {ts.hex()} "
                    f"{dh_s} {th_s}"
                )
                parts = ln.split(" ")
                return parts[0], parts[1], parts[2]

            # Stage 1a: Tampered .bdelta signature -> delta_signature_invalid.
            bad_dsig = bytearray(d_sig)
            bad_dsig[0] ^= 0x01
            self.assertEqual(
                run_verified(ds=bytes(bad_dsig)),
                ("0", "1", "delta_signature_invalid"),
            )
            self.assertFalse(out_p.exists())

            # Stage 1b: .bdelta signed with rogue key -> delta_signature_invalid.
            rogue_dsig = make_delta.ed25519_sign(rogue_seed, delta_b)
            self.assertEqual(
                run_verified(ds=rogue_dsig),
                ("0", "1", "delta_signature_invalid"),
            )

            # Stage 1c: Expected delta SHA-256 mismatch -> delta_sha256_mismatch.
            bad_dsha = bytearray(d_sha)
            bad_dsha[0] ^= 0xFF
            self.assertEqual(
                run_verified(dh=bytes(bad_dsha)),
                ("0", "1", "delta_sha256_mismatch"),
            )

            # Stage 2a: Missing base installer -> base_read_failed.
            self.assertEqual(
                run_verified(bp=work / "missing_base.exe"),
                ("0", "1", "base_read_failed"),
            )

            # Stage 2b: Corrupted base installer -> base_sha256_mismatch BEFORE decode.
            bad_base_p = work / "corrupted_base.exe"
            corrupted_base = bytearray(base_b)
            corrupted_base[len(corrupted_base) // 2] ^= 0x01
            bad_base_p.write_bytes(bytes(corrupted_base))
            self.assertEqual(
                run_verified(bp=bad_base_p),
                ("0", "1", "base_sha256_mismatch"),
            )

            # Stage 2c: Wrong-size base installer -> base_size_mismatch.
            short_base_p = work / "short_base.exe"
            short_base_p.write_bytes(base_b[:-5])
            self.assertEqual(
                run_verified(bp=short_base_p),
                ("0", "1", "base_size_mismatch"),
            )

            # Stage 3a: Valid .bdelta + valid base + valid target_sha256, but
            # full-installer Ed25519 signature mismatch -> target_signature_invalid
            # AND temp .part file deleted cleanly!
            bad_tsig = bytearray(t_sig)
            bad_tsig[-1] ^= 0x80
            self.assertEqual(
                run_verified(ts=bytes(bad_tsig)),
                ("0", "1", "target_signature_invalid"),
            )
            self.assertFalse(out_p.exists())
            self.assertEqual([p.name for p in work.iterdir() if ".part." in p.name], [])

            # Stage 3b: Signed delta whose header target_sha256 does not match
            # reconstructed bytes -> target_sha256_mismatch + clean temp dir.
            tampered_hdr_delta = bytearray(delta_b)
            tampered_hdr_delta[64] ^= 0x01  # flip target_sha256 byte
            tampered_hdr_bytes = bytes(tampered_hdr_delta)
            th_delta_p = work / "tampered_target_sha.bdelta"
            th_delta_p.write_bytes(tampered_hdr_bytes)
            th_dsig = make_delta.ed25519_sign(seed, tampered_hdr_bytes)
            self.assertEqual(
                run_verified(dp=th_delta_p, ds=th_dsig, dh=None, th=None),
                ("0", "1", "target_sha256_mismatch"),
            )
            self.assertFalse(out_p.exists())
            self.assertEqual([p.name for p in work.iterdir() if ".part." in p.name], [])

            # Stage 3c: All 3 stages valid -> ok + fallback=0 + exact output.
            self.assertEqual(run_verified(), ("1", "0", "ok"))
            self.assertEqual(out_p.read_bytes(), target_b)
            self.assertEqual([p.name for p in work.iterdir() if ".part." in p.name], [])

    def test_security_caps_overflow_and_malformed_bdelta1_rejection(self) -> None:
        base_b = b"BASE-DATA-" * 16
        target_b = b"TARG-DATA-" * 16
        valid_delta, _, _ = make_delta.build_delta_bytes(
            base_b, target_b, force_fallback_zstd=True
        )

        def make_raw_delta(ops: bytes, *, target_override: bytes = target_b) -> bytes:
            comp, _ = make_delta.zstd_compress_bytes(ops, force_fallback=True)
            return (
                make_delta.DELTA_HEADER_STRUCT.pack(
                    make_delta.DELTA_MAGIC,
                    1,
                    0,
                    len(base_b),
                    len(target_override),
                    hashlib.sha256(base_b).digest(),
                    hashlib.sha256(target_override).digest(),
                    len(comp),
                    len(ops),
                )
                + comp
            )

        # 1. Bad magic
        bad_magic = b"BDELTA2\x00" + valid_delta[8:]
        # 2. Unsupported version = 2
        bad_ver = valid_delta[:8] + struct.pack("<I", 2) + valid_delta[12:]
        # 3. Non-zero reserved flags
        bad_flags = valid_delta[:12] + struct.pack("<I", 1) + valid_delta[16:]
        # 4. target_size > 512 MiB
        huge_target = (
            valid_delta[:24]
            + struct.pack("<Q", make_delta.MAX_TARGET_BYTES + 1)
            + valid_delta[32:]
        )
        # 5. from_size > 512 MiB
        huge_from = (
            valid_delta[:16]
            + struct.pack("<Q", make_delta.MAX_FROM_BYTES + 1)
            + valid_delta[24:]
        )
        # 6. compressed_payload_size > 256 MiB
        huge_comp = (
            valid_delta[:96]
            + struct.pack("<Q", make_delta.MAX_COMPRESSED_BYTES + 1)
            + valid_delta[104:]
        )
        # 7. Trailing byte after payload
        trailing = valid_delta + b"\x00"
        # 8. Truncated payload
        truncated = valid_delta[:-1]
        # 9. Multi-frame zstd smuggling (two valid frames concatenated)
        f1, _ = make_delta.zstd_compress_bytes(b"", force_fallback=True)
        two_frames = f1 + f1
        smuggled_frames = (
            make_delta.DELTA_HEADER_STRUCT.pack(
                make_delta.DELTA_MAGIC,
                1,
                0,
                len(base_b),
                0,
                hashlib.sha256(base_b).digest(),
                hashlib.sha256(b"").digest(),
                len(two_frames),
                0,
            )
            + two_frames
        )
        # 10. Out-of-bounds base offset
        oob_op = make_raw_delta(
            struct.pack("<BQQ", make_delta.OP_COPY_FROM_BASE, len(base_b) - 4, 16)
        )
        # 11. 64-bit integer overflow (UINT64_MAX - 2 + 16)
        overflow_op = make_raw_delta(
            struct.pack("<BQQ", make_delta.OP_COPY_FROM_BASE, (1 << 64) - 3, 16)
        )
        # 12. Unknown opcode 0x99
        unknown_op = make_raw_delta(b"\x99\x00\x01")
        # 13. Zero-length copy op
        zero_len_op = make_raw_delta(
            struct.pack("<BQQ", make_delta.OP_COPY_FROM_BASE, 0, 0)
        )
        # 14. Target size underflow (ops emit fewer bytes than target_size)
        short_ops = make_raw_delta(
            struct.pack("<BQQ", make_delta.OP_COPY_FROM_BASE, 0, 8)
        )

        cases = [
            ("bad_magic", bad_magic, "invalid_header_magic"),
            ("bad_ver", bad_ver, "unsupported_version"),
            ("bad_flags", bad_flags, "invalid_header_flags"),
            ("huge_target", huge_target, "header_size_limit_exceeded"),
            ("huge_from", huge_from, "header_size_limit_exceeded"),
            ("huge_comp", huge_comp, "header_size_limit_exceeded"),
            ("trailing", trailing, "header_payload_length_mismatch"),
            ("truncated", truncated, "header_payload_length_mismatch"),
            ("smuggled_frames", smuggled_frames, "decompress_failed"),
            ("oob_op", oob_op, "op_out_of_bounds"),
            ("overflow_op", overflow_op, "op_integer_overflow"),
            ("unknown_op", unknown_op, "invalid_op_code"),
            ("zero_len_op", zero_len_op, "op_out_of_bounds"),
            ("short_ops", short_ops, "target_size_mismatch"),
        ]
        cmds = [
            f"APPLY_BUF {to_hex(base_b)} {to_hex(blob)} "
            f"{make_delta.MAX_TARGET_BYTES} {make_delta.MAX_OP_COUNT}"
            for _, blob, _ in cases
        ]
        lines = self.ask(*cmds)
        for idx, (label, _, expected_status) in enumerate(cases):
            st, out_len_s, out_h = lines[idx].split(" ", 2)
            self.assertEqual(st, expected_status, label)
            self.assertEqual(out_len_s, "0", f"{label} leaked partial output")
            self.assertEqual(out_h, "-", f"{label} leaked partial output bytes")

        # 15a. Pre-decompression op-stream bound rejects inflated stream before
        # zstd decode (100B > target_size(10) + max_ops(5) * 17 = 95B).
        many_ops = struct.pack("<BQ", make_delta.OP_EXTRA_BYTES, 1) + b"x"
        many_delta = make_raw_delta(many_ops * 10, target_override=b"x" * 10)
        (ln,) = self.ask(f"APPLY_BUF {to_hex(base_b)} {to_hex(many_delta)} 1024 5")
        self.assertTrue(ln.startswith("decompressed_size_limit_exceeded 0 -"), ln)

        # 15b. In-loop op-count cap enforcement (6 ops = 60B <= 6 + 5*17 = 91B,
        # decompresses cleanly then rejects on the 6th op).
        six_ops_delta = make_raw_delta(many_ops * 6, target_override=b"x" * 6)
        (ln2,) = self.ask(f"APPLY_BUF {to_hex(base_b)} {to_hex(six_ops_delta)} 1024 5")
        self.assertTrue(ln2.startswith("too_many_ops 0 -"), ln2)

    def test_cpp_validate_delta_offer_policy(self) -> None:
        sig = base64.b64encode(bytes(range(64))).decode("ascii")
        sha = "0123456789abcdef" * 4
        good_url = (
            "https://github.com/JD-D3V/boring-web-browser/releases/download/v6/"
            "BoringBrowser_159.0.8154.58.1_to_159.0.8154.112.1.bdelta"
        )

        def cmd(
            *,
            cur: str = "159.0.8154.58.1",
            targ: str = "159.0.8154.112.1",
            dfrom: str = "159.0.8154.58.1",
            url: str = good_url,
            s: str = sig,
            h: str = sha,
            length: int = 1024 * 1024,
            local: int = 0,
        ) -> str:
            return (
                f"VALIDATE_DELTA_OFFER {to_hex(cur)} {to_hex(targ)} "
                f"{to_hex(dfrom)} {to_hex(url)} {to_hex(s)} {to_hex(h)} "
                f"{length} {local}"
            )

        cases = [
            (cmd(), "1 allow"),
            (
                cmd(dfrom="159.0.8154.40.1"),
                "0 reject_delta_base_mismatch",
            ),
            (
                cmd(dfrom="159.0.8154.112.1"),
                "0 reject_delta_not_monotonic",
            ),
            (
                cmd(dfrom="160.0.0.0.1"),
                "0 reject_delta_not_monotonic",
            ),
            (
                cmd(dfrom="159.0.8154.58"),
                "0 reject_invalid_delta_from_version",
            ),
            (
                cmd(cur="159.0.8154.112.1", targ="159.0.8154.58.1"),
                "0 reject_downgrade",
            ),
            (
                cmd(cur="159.0.8154.58.1", targ="159.0.8154.58.2"),
                "0 reject_same_chromium_version",
            ),
            (
                cmd(url="https://evil.invalid/patch.bdelta"),
                "0 reject_untrusted_host",
            ),
            (
                cmd(url="http://github.com/JD-D3V/repo/patch.bdelta"),
                "0 reject_insecure_scheme",
            ),
            (
                cmd(url="http://127.0.0.1:8080/patch.bdelta", local=1),
                "1 allow",
            ),
            (
                cmd(length=0),
                "0 reject_invalid_payload_length",
            ),
            (
                cmd(length=256 * 1024 * 1024 + 1),
                "0 reject_invalid_payload_length",
            ),
            (cmd(s=""), "0 reject_missing_signature"),
            (cmd(s="bad-b64"), "0 reject_malformed_signature"),
            (cmd(h=""), "0 reject_missing_sha256"),
            (cmd(h="deadbeef"), "0 reject_malformed_sha256"),
        ]
        out = self.ask(*(c for c, _ in cases))
        for idx, (_, expected) in enumerate(cases):
            self.assertEqual(out[idx], expected, f"case #{idx}")


class Wave17ACliAndAppcastTest(unittest.TestCase):
    def test_make_delta_cli_generate_sign_meta_and_verify(self) -> None:
        seed = hashlib.sha256(b"w17a-cli-key").digest()
        pub_b64 = base64.b64encode(make_delta.ed25519_public_key(seed)).decode("ascii")

        with make_temp_dir("boring-w17a-cli-") as tmp:
            work = Path(tmp)
            old_p = work / "old.exe"
            new_p = work / "new.exe"
            delta_p = work / "old_to_new.bdelta"
            key_p = work / "update.key"
            meta_p = work / "delta.meta.json"

            old_p.write_bytes(b"OLD-HDR" + (b"SHARED-BODY-" * 500))
            new_p.write_bytes(b"NEW-HDR" + (b"SHARED-BODY-" * 500) + b"EXTRA")
            key_p.write_text(base64.b64encode(seed).decode("ascii"), encoding="ascii")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = make_delta.main(
                    [
                        "--from",
                        str(old_p),
                        "--to",
                        str(new_p),
                        "--out",
                        str(delta_p),
                        "--key",
                        str(key_p),
                        "--from-version",
                        "159.0.8154.58.1",
                        "--to-version",
                        "159.0.8154.112.1",
                        "--url",
                        "https://github.com/JD-D3V/boring-web-browser/releases/download/v6/old_to_new.bdelta",
                        "--json-meta",
                        str(meta_p),
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertTrue(delta_p.is_file())
            self.assertTrue(meta_p.is_file())

            meta = json.loads(meta_p.read_text(encoding="utf-8"))
            self.assertEqual(meta["format"], "BDELTA1")
            self.assertEqual(meta["version"], 1)
            self.assertEqual(meta["from_version"], "159.0.8154.58.1")
            self.assertEqual(meta["to_version"], "159.0.8154.112.1")
            self.assertTrue(
                make_appcast.is_ed25519_signature(meta["delta_ed_signature"])
            )

            vbuf = io.StringIO()
            with contextlib.redirect_stdout(vbuf):
                vrc = make_delta.main(
                    [
                        "--verify",
                        "--from",
                        str(old_p),
                        "--delta",
                        str(delta_p),
                        "--to",
                        str(new_p),
                        "--public-key",
                        pub_b64,
                        "--signature",
                        meta["delta_ed_signature"],
                    ]
                )
            self.assertEqual(vrc, 0, vbuf.getvalue())
            self.assertIn("OK BDELTA1 v1", vbuf.getvalue())

            # Tampered signature must fail --verify with exit code 1.
            bad_sig = bytearray(base64.b64decode(meta["delta_ed_signature"]))
            bad_sig[0] ^= 0x01
            ebuf = io.StringIO()
            with contextlib.redirect_stderr(ebuf):
                erc = make_delta.main(
                    [
                        "--verify",
                        "--from",
                        str(old_p),
                        "--delta",
                        str(delta_p),
                        "--public-key",
                        pub_b64,
                        "--signature",
                        base64.b64encode(bytes(bad_sig)).decode("ascii"),
                    ]
                )
            self.assertEqual(erc, make_delta.EXIT_VERIFY_FAILED)

    def test_make_appcast_delta_json_and_colon_specs_and_backward_compat(self) -> None:
        seed = hashlib.sha256(b"w17a-appcast-key").digest()
        full_sig = base64.b64encode(bytes(range(64))).decode("ascii")

        with make_temp_dir("boring-w17a-appcast-") as tmp:
            work = Path(tmp)
            inst_p = work / "BoringBrowser_159.0.8154.112.1_installer_x64.exe"
            base1_p = work / "base1.exe"
            delta1_p = work / "d1.bdelta"
            delta2_p = work / "d2.bdelta"
            meta1_p = work / "d1.meta.json"
            key_p = work / "key.bin"
            out_plain = work / "plain.xml"
            out_deltas = work / "with_deltas.xml"

            inst_p.write_bytes(b"INSTALLER-NEW-" * 100)
            base1_p.write_bytes(b"INSTALLER-OLD-" * 100)
            key_p.write_bytes(seed)

            meta1 = make_delta.create_delta_file(
                from_path=base1_p,
                to_path=inst_p,
                out_path=delta1_p,
                key_path=key_p,
                from_version="159.0.8154.58.1",
                to_version="159.0.8154.112.1",
                url="https://github.com/JD-D3V/boring-web-browser/releases/download/v6/d1.bdelta",
            )
            meta1_p.write_text(
                json.dumps(
                    {
                        "from_version": meta1.from_version,
                        "delta_path": str(delta1_p),
                        "url": meta1.url,
                        "delta_ed_signature": meta1.delta_ed_signature,
                        "delta_sha256": meta1.delta_sha256,
                        "delta_size": meta1.delta_size,
                    }
                ),
                encoding="utf-8",
            )

            delta2_p.write_bytes(delta1_p.read_bytes())
            d2_sig = base64.b64encode(
                make_delta.ed25519_sign(seed, delta2_p.read_bytes())
            ).decode("ascii")
            d2_sha = hashlib.sha256(delta2_p.read_bytes()).hexdigest()

            # 1. Backward compatibility: no --delta -> no <sparkle:deltas>.
            with contextlib.redirect_stdout(io.StringIO()):
                rc = make_appcast.main(
                    [
                        "--installer",
                        str(inst_p),
                        "--version",
                        "159.0.8154.112",
                        "--release",
                        "1",
                        "--base-url",
                        "https://github.com/JD-D3V/boring-web-browser/releases/download/v6",
                        "--feed-url",
                        make_appcast.FEED_URL,
                        "--ed-signature",
                        full_sig,
                        "--require-signature",
                        "--out",
                        str(out_plain),
                    ]
                )
            self.assertEqual(rc, 0)
            plain_xml = out_plain.read_text(encoding="utf-8")
            self.assertNotIn("sparkle:deltas", plain_xml)

            # 2. Repeatable --delta: one JSON metadata path + one colon spec
            # with Windows drive letter in path AND explicit SHA-256.
            colon_spec = (
                f"159.0.8154.40.1:{delta2_p}:"
                f"https://github.com/JD-D3V/boring-web-browser/releases/download/v6/d2.bdelta:"
                f"{d2_sig}:{d2_sha}"
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc2 = make_appcast.main(
                    [
                        "--installer",
                        str(inst_p),
                        "--version",
                        "159.0.8154.112",
                        "--release",
                        "1",
                        "--base-url",
                        "https://github.com/JD-D3V/boring-web-browser/releases/download/v6",
                        "--feed-url",
                        make_appcast.FEED_URL,
                        "--ed-signature",
                        full_sig,
                        "--require-signature",
                        "--arch",
                        "x64",
                        "--delta",
                        str(meta1_p),
                        "--delta",
                        colon_spec,
                        "--out",
                        str(out_deltas),
                    ]
                )
            self.assertEqual(rc2, 0)
            root = ElementTree.parse(out_deltas).getroot()
            item = root.find("./channel/item")
            assert item is not None
            main_enc = item.find("enclosure")
            assert main_enc is not None
            self.assertEqual(main_enc.get(SPARKLE_NS + "version"), "159.0.8154.112.1")
            deltas_el = item.find(SPARKLE_NS + "deltas")
            assert deltas_el is not None
            d_encs = deltas_el.findall("enclosure")
            self.assertEqual(len(d_encs), 2)
            self.assertEqual(d_encs[0].get(SPARKLE_NS + "deltaFrom"), "159.0.8154.58.1")
            self.assertEqual(d_encs[0].get(BORING_NS + "sha256"), meta1.delta_sha256)
            self.assertEqual(
                d_encs[0].get(SPARKLE_NS + "edSignature"),
                meta1.delta_ed_signature,
            )
            self.assertEqual(d_encs[1].get(SPARKLE_NS + "deltaFrom"), "159.0.8154.40.1")
            self.assertEqual(d_encs[1].get(BORING_NS + "sha256"), d2_sha)
            self.assertEqual(d_encs[1].get(SPARKLE_NS + "os"), "windows-x64")

            # 3. Non-monotonic deltaFrom >= target must be refused.
            bad_spec = (
                f"159.0.8154.112.1:{delta2_p}:"
                f"https://github.com/JD-D3V/boring-web-browser/releases/download/v6/d2.bdelta:"
                f"{d2_sig}:{d2_sha}"
            )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc3 = make_appcast.main(
                    [
                        "--installer",
                        str(inst_p),
                        "--version",
                        "159.0.8154.112",
                        "--release",
                        "1",
                        "--base-url",
                        "https://github.com/JD-D3V/boring-web-browser/releases/download/v6",
                        "--feed-url",
                        make_appcast.FEED_URL,
                        "--ed-signature",
                        full_sig,
                        "--delta",
                        bad_spec,
                        "--out",
                        str(work / "bad.xml"),
                    ]
                )
            self.assertEqual(rc3, make_appcast.CONFIG_ERROR)
            self.assertIn("older than", err.getvalue())

    def test_browser_updater_appcast_delta_contracts(self) -> None:
        h_text = UPDATER_H.read_text(encoding="utf-8")
        cc_text = UPDATER_CC.read_text(encoding="utf-8")
        for sym in (
            "std::vector<update::DeltaOffer> deltas;",
            "using AppcastItem = ParsedAppcastItem;",
            "SelectDeltaOfferForVersion(",
        ):
            self.assertIn(sym, h_text)
        for token in (
            '"sparkle:deltas"',
            '"</sparkle:deltas>"',
            '"sparkle:deltaFrom"',
            "kMaxAppcastDeltas",
            "BrowserUpdater::SelectDeltaOfferForVersion(",
            "update::ValidateDeltaOffer(delta, current_version, item.version, cfg)",
        ):
            self.assertIn(token, cc_text)
        # Preserve zero new network hosts & NoDestructor SharedURLLoaderFactory cleanup.
        self.assertNotIn("https://github.com", cc_text)
        self.assertIn("updater.url_loader_factory.reset();", cc_text)


class Wave17AFuzzAndRecoveryHarnessTest(unittest.TestCase):
    def test_fuzz_delta_patch_standalone_and_libzstd_smoke(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with make_temp_dir("boring-w17a-fuzz-") as tmp:
            bdir = Path(tmp)
            # Mode 0: Strict /Zs /W4 /WX -Wall -Wextra -Werror syntax check in
            # libFuzzer CI mode (FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION, no
            # Chromium headers on include path).
            for src in (FUZZ_DELTA_CC, DELTA_CC):
                lf_check = subprocess.run(
                    [
                        str(clang_cl),
                        "/nologo",
                        "/Zs",
                        "/std:c++20",
                        "/EHsc",
                        "/W4",
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Werror",
                        "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                        "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                        f"-I{CORE}",
                        str(src),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    lf_check.returncode,
                    0,
                    f"libFuzzer-mode /Zs /WX failed on {src.name}:\n"
                    f"{lf_check.stdout}\n{lf_check.stderr}",
                )

            # Mode 1: Pure standalone (zero Chromium headers required, /W3 /WX).
            bin_standalone = bdir / "fuzz_delta_standalone.exe"
            cmd1 = [
                str(clang_cl),
                "/nologo",
                "/std:c++20",
                "/EHsc",
                "/O2",
                "/W3",
                "/WX",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Werror",
                "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                "-DBORING_FUZZ_STANDALONE",
                f"-I{CORE}",
                str(FUZZ_DELTA_CC),
                str(DELTA_CC),
                f"/Fe:{bin_standalone}",
                f"/Fo:{bdir / 'standalone'}{os.sep}",
            ]
            (bdir / "standalone").mkdir()
            b1 = subprocess.run(
                cmd1,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                b1.returncode,
                0,
                f"Standalone fuzz build failed:\n{b1.stdout}\n{b1.stderr}",
            )
            r1 = subprocess.run(
                [str(bin_standalone), "--iters=1000"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("fuzz_delta_patch: OK", r1.stdout)

            # Mode 2: Linked with real Chromium third_party/zstd decompress sources.
            if CHROMIUM_159_ZSTD_DIR.is_dir():
                zdir = bdir / "with_zstd"
                zdir.mkdir()
                zstd_objs: list[str] = []
                for rel in ZSTD_DECOMPRESS_C_FILES:
                    c_src = CHROMIUM_159_ZSTD_DIR / rel
                    obj = zdir / (c_src.stem + ".obj")
                    bc = subprocess.run(
                        [
                            str(clang_cl),
                            "/nologo",
                            "/c",
                            "/O2",
                            "/DZSTD_STRIP_ERROR_STRINGS=1",
                            f"/I{CHROMIUM_159_ZSTD_DIR}",
                            f"/I{CHROMIUM_159_ZSTD_DIR / 'common'}",
                            str(c_src),
                            f"/Fo:{obj}",
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    self.assertEqual(bc.returncode, 0, bc.stdout + bc.stderr)
                    zstd_objs.append(str(obj))

                bin_zstd = zdir / "fuzz_delta_zstd.exe"
                b2 = subprocess.run(
                    [
                        str(clang_cl),
                        "/nologo",
                        "/std:c++20",
                        "/EHsc",
                        "/O2",
                        "/W3",
                        "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                        "/DBORING_FUZZ_STANDALONE",
                        "/DBORING_DELTA_PATCH_USE_ZSTD",
                        f"/I{CORE}",
                        f"/I{CHROMIUM_159_SRC}",
                        str(FUZZ_DELTA_CC),
                        str(DELTA_CC),
                        *zstd_objs,
                        f"/Fe:{bin_zstd}",
                        f"/Fo:{zdir}{os.sep}",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    b2.returncode,
                    0,
                    f"Zstd fuzz build failed:\n{b2.stdout}\n{b2.stderr}",
                )
                r2 = subprocess.run(
                    [str(bin_zstd), "--iters=1000"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                self.assertIn("fuzz_delta_patch: OK", r2.stdout)

    def test_verify_update_recovery_delta_scenarios_all_pass(self) -> None:
        delta_scenarios = (
            "delta_valid_roundtrip",
            "delta_tampered_signature_fallback",
            "delta_corrupted_base_fallback",
            "delta_tampered_target_cleanup_fallback",
        )
        report = recovery_harness.run_all_scenarios(delta_scenarios)
        self.assertTrue(report["all_passed"], json.dumps(report, indent=2))
        self.assertEqual(report["total"], 4)
        self.assertEqual(report["passed"], 4)
        self.assertEqual(report["failed"], 0)

        by_name = {s["name"]: s["details"] for s in report["scenarios"]}
        self.assertEqual(by_name["delta_valid_roundtrip"]["full_requests"], 0)
        self.assertEqual(by_name["delta_valid_roundtrip"]["delta_requests"], 1)
        self.assertEqual(
            by_name["delta_tampered_signature_fallback"]["outcome"]["delta_status"],
            "delta_signature_invalid",
        )
        self.assertEqual(
            by_name["delta_tampered_signature_fallback"]["full_requests"], 1
        )
        self.assertEqual(
            by_name["delta_corrupted_base_fallback"]["outcome"]["delta_status"],
            "base_sha256_mismatch",
        )
        self.assertEqual(by_name["delta_corrupted_base_fallback"]["full_requests"], 1)
        self.assertEqual(
            by_name["delta_tampered_target_cleanup_fallback"]["outcome"][
                "delta_status"
            ],
            "target_signature_invalid",
        )
        self.assertTrue(
            by_name["delta_tampered_target_cleanup_fallback"]["outcome"][
                "part_cleaned_before_fallback"
            ]
        )
        self.assertEqual(
            by_name["delta_tampered_target_cleanup_fallback"]["staging_leftovers"], []
        )


if __name__ == "__main__":
    unittest.main()
