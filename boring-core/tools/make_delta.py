#!/usr/bin/env python3
"""Deterministic BDELTA1 binary delta generator and verifier CLI.

Builds and verifies bounded BDELTA1 binary patches matching
`boring-core/components/boring/update/delta_patch.{h,cc}`:
  - Fixed 112-byte little-endian header ("BDELTA1\\0", version=1, flags=0,
    from_size, target_size, from_sha256[32], target_sha256[32],
    compressed_payload_size, uncompressed_payload_size)
  - Single zstd frame containing bounded ops:
      0x01 kCopyFromBase(base_offset, length)
      0x02 kDiffAddFromBase(base_offset, length, diff_bytes)
      0x03 kExtraBytes(length, literal_bytes)

Uses Python's `compression.zstd` or `zstandard` when installed, and falls back
to a deterministic RFC 8878 single-frame RLE + raw-block zstd writer that is
100% valid to Chromium's `//third_party/zstd` (`libzstd`).

Usage:
  python make_delta.py --from old.exe --to new.exe --out patch.bdelta \\
      --from-version 159.0.8154.58.1 --to-version 159.0.8154.112.1 \\
      --key update.key --json-meta patch.meta.json
  python make_delta.py --verify --from old.exe --delta patch.bdelta --to new.exe
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import importlib
import json
import os
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DELTA_MAGIC = b"BDELTA1\x00"
DELTA_FORMAT_VERSION = 1
DELTA_HEADER_STRUCT = struct.Struct("<8sIIQQ32s32sQQ")
DELTA_HEADER_SIZE = DELTA_HEADER_STRUCT.size  # 112 bytes

OP_COPY_FROM_BASE = 0x01
OP_DIFF_ADD_FROM_BASE = 0x02
OP_EXTRA_BYTES = 0x03

MAX_FROM_BYTES = 512 * 1024 * 1024
MAX_TARGET_BYTES = 512 * 1024 * 1024
MAX_COMPRESSED_BYTES = 256 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 528 * 1024 * 1024
MAX_OP_COUNT = 4 * 1024 * 1024

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZSTD_BLOCKSIZE_MAX = 1 << 17  # 128 KiB

EXIT_OK = 0
EXIT_VERIFY_FAILED = 1
EXIT_CONFIG_ERROR = 2


class DeltaError(RuntimeError):
    """Raised when BDELTA1 encoding, decoding, signing, or verification fails."""


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (stdlib only, zero third-party dependencies).

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow((_ED_D * y * y + 1) % _ED_P, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_BASE: tuple[int, int, int, int] = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_NEUTRAL: tuple[int, int, int, int] = (0, 1, 1, 0)


def _ed_point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_point_mul(
    scalar: int, point: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    acc = _ED_NEUTRAL
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return acc


def _ed_point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return ((x1 * z2 - x2 * z1) % _ED_P == 0) and ((y1 * z2 - y2 * z1) % _ED_P == 0)


def _ed_point_compress(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zinv = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zinv) % _ED_P
    ay = (y * zinv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_point_decompress(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    raw = int.from_bytes(encoded, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def _ed_secret_expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise DeltaError("Ed25519 private seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    scalar, _ = _ed_secret_expand(seed)
    return _ed_point_compress(_ed_point_mul(scalar, _ED_BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign message with a 32-byte RFC 8032 Ed25519 seed (returns 64 bytes)."""
    scalar, prefix = _ed_secret_expand(seed)
    pub = _ed_point_compress(_ed_point_mul(scalar, _ED_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_bytes = _ed_point_compress(_ed_point_mul(r, _ED_BASE))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little")
        % _ED_L
    )
    s = (r + k * scalar) % _ED_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature (strict canonical S < L)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _ed_point_decompress(public_key)
    if a_point is None:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    r_point = _ed_point_decompress(r_bytes)
    if r_point is None:
        return False
    k = (
        int.from_bytes(
            hashlib.sha512(r_bytes + public_key + message).digest(), "little"
        )
        % _ED_L
    )
    lhs = _ed_point_mul(s, _ED_BASE)
    rhs = _ed_point_add(r_point, _ed_point_mul(k, a_point))
    return _ed_point_equal(lhs, rhs)


def load_ed25519_seed(key_path: Path) -> bytes:
    """Load a 32-byte Ed25519 seed from raw, hex, or base64 key file.

    Never includes the key file path in raised errors.
    """
    if not key_path.is_file():
        raise DeltaError("Ed25519 private key file does not exist")
    raw = key_path.read_bytes()
    if len(raw) == 32:
        return raw
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise DeltaError("unsupported binary Ed25519 private key length") from exc
    if len(text) == 64:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DeltaError("unrecognized Ed25519 private key encoding") from exc
    if len(decoded) == 32:
        return decoded
    if len(decoded) == 64:
        return decoded[:32]
    raise DeltaError("Ed25519 private key must decode to 32-byte seed or 64-byte key")


# ---------------------------------------------------------------------------
# Zstandard compression & decompression (real zstd when available, else
# RFC 8878 single-frame RLE + raw-block encoder valid to Chromium libzstd).


def _load_optional_zstd() -> tuple[str, Any] | None:
    for mod_name in ("compression.zstd", "zstandard"):
        try:
            mod = importlib.import_module(mod_name)
            return mod_name, mod
        except ImportError:
            continue
    return None


def _rfc8878_encode_rle_raw(data: bytes) -> bytes:
    """Encode bytes as a deterministic RFC 8878 single zstd frame.

    Uses Window_Descriptor = 0x38 (128 KiB window = ZSTD_BLOCKSIZE_MAX) and an
    explicit Frame_Content_Size (4-byte LE up to 4 GiB, 8-byte LE above),
    emitting RLE_Block (type 1) for runs of >= 8 identical bytes and Raw_Block
    (type 0) otherwise. 100% compatible with Chromium's libzstd.
    """
    n = len(data)
    out = bytearray(ZSTD_MAGIC)
    if n <= 0xFFFFFFFF:
        # FCS_Flag=2 (4 bytes), Single_Segment=0, Checksum=0, Dict=0
        out.append(0x80)
        out.append(0x38)  # windowLog = 10 + 7 = 17 (128 KiB)
        out.extend(struct.pack("<I", n))
    else:
        # FCS_Flag=3 (8 bytes), Single_Segment=0, Checksum=0, Dict=0
        out.append(0xC0)
        out.append(0x38)
        out.extend(struct.pack("<Q", n))

    if n == 0:
        # RFC 8878 requires at least one block with Last_Block=1.
        out.extend(b"\x01\x00\x00")
        return bytes(out)

    # Partition into (block_type, start_or_byte, block_size) tuples.
    # block_type: 0 = Raw_Block, 1 = RLE_Block.
    blocks: list[tuple[int, int, int]] = []
    min_rle_run = 8
    pos = 0
    raw_start = 0

    def flush_raw(end_pos: int) -> None:
        nonlocal raw_start
        cur = raw_start
        while cur < end_pos:
            chunk = min(ZSTD_BLOCKSIZE_MAX, end_pos - cur)
            blocks.append((0, cur, chunk))
            cur += chunk
        raw_start = end_pos

    while pos < n:
        b = data[pos]
        # Fast probe: only scan a run if at least min_rle_run identical bytes start here.
        if (
            pos + min_rle_run <= n
            and data[pos + 1] == b
            and data[pos : pos + min_rle_run] == bytes([b]) * min_rle_run
        ):
            run_end = pos + min_rle_run
            # Exponential/chunk scan for long runs (fast in Python C layer).
            while run_end < n and data[run_end] == b:
                step = min(4096, n - run_end)
                if step > 1 and data[run_end : run_end + step] == bytes([b]) * step:
                    run_end += step
                else:
                    run_end += 1
            if raw_start < pos:
                flush_raw(pos)
            rem = run_end - pos
            while rem > 0:
                chunk = min(ZSTD_BLOCKSIZE_MAX, rem)
                blocks.append((1, b, chunk))
                rem -= chunk
            pos = run_end
            raw_start = run_end
        else:
            pos += 1
            if pos - raw_start >= ZSTD_BLOCKSIZE_MAX:
                flush_raw(pos)

    if raw_start < n:
        flush_raw(n)

    last_idx = len(blocks) - 1
    for idx, (block_type, ref, size) in enumerate(blocks):
        is_last = 1 if idx == last_idx else 0
        bhdr = (size << 3) | (block_type << 1) | is_last
        out.extend(struct.pack("<I", bhdr)[:3])
        if block_type == 0:
            out.extend(data[ref : ref + size])
        else:
            out.append(ref)

    return bytes(out)


def _rfc8878_decode_rle_raw(
    compressed: bytes, *, max_output: int = MAX_DECOMPRESSED_BYTES
) -> bytes:
    """Decode a single RFC 8878 zstd frame made of raw/RLE blocks."""
    if len(compressed) < 6 or compressed[:4] != ZSTD_MAGIC:
        raise DeltaError("invalid zstd frame magic")
    fhd = compressed[4]
    if fhd & 0x08:
        raise DeltaError("reserved bit set in zstd frame header")
    dict_flag = fhd & 0x03
    has_checksum = bool((fhd >> 2) & 0x01)
    single_segment = bool((fhd >> 5) & 0x01)
    fcs_flag = (fhd >> 6) & 0x03
    if dict_flag != 0 or has_checksum:
        raise DeltaError("unsupported zstd dictionary or checksum flag in fallback")

    pos = 5
    if not single_segment:
        if pos >= len(compressed):
            raise DeltaError("truncated zstd window descriptor")
        pos += 1

    if fcs_flag == 0:
        if not single_segment or pos >= len(compressed):
            raise DeltaError("missing zstd frame content size")
        fcs = compressed[pos]
        pos += 1
    elif fcs_flag == 1:
        if pos + 2 > len(compressed):
            raise DeltaError("truncated zstd frame content size")
        fcs = struct.unpack_from("<H", compressed, pos)[0] + 256
        pos += 2
    elif fcs_flag == 2:
        if pos + 4 > len(compressed):
            raise DeltaError("truncated zstd frame content size")
        fcs = struct.unpack_from("<I", compressed, pos)[0]
        pos += 4
    else:
        if pos + 8 > len(compressed):
            raise DeltaError("truncated zstd frame content size")
        fcs = struct.unpack_from("<Q", compressed, pos)[0]
        pos += 8

    if fcs > max_output:
        raise DeltaError("zstd frame content size exceeds hard cap")

    out = bytearray()
    saw_last = False
    while not saw_last:
        if pos + 3 > len(compressed):
            raise DeltaError("truncated zstd block header")
        bhdr = (
            compressed[pos] | (compressed[pos + 1] << 8) | (compressed[pos + 2] << 16)
        )
        pos += 3
        saw_last = bool(bhdr & 1)
        block_type = (bhdr >> 1) & 3
        block_size = bhdr >> 3
        if block_size > ZSTD_BLOCKSIZE_MAX:
            raise DeltaError("zstd block exceeds 128 KiB limit")
        if len(out) + block_size > fcs:
            raise DeltaError("zstd block overflows declared frame content size")
        if block_type == 0:
            if pos + block_size > len(compressed):
                raise DeltaError("truncated zstd raw block")
            out.extend(compressed[pos : pos + block_size])
            pos += block_size
        elif block_type == 1:
            if pos + 1 > len(compressed):
                raise DeltaError("truncated zstd RLE block")
            out.extend(bytes([compressed[pos]]) * block_size)
            pos += 1
        else:
            raise DeltaError(
                "zstd compressed block requires `zstandard` or `compression.zstd`"
            )

    if pos != len(compressed) or len(out) != fcs:
        raise DeltaError("trailing bytes or size mismatch in zstd frame")
    return bytes(out)


def zstd_compress_bytes(
    data: bytes, *, force_fallback: bool = False
) -> tuple[bytes, str]:
    """Compress bytes into a deterministic single zstd frame with content size."""
    if not force_fallback:
        loaded = _load_optional_zstd()
        if loaded is not None:
            mod_name, mod = loaded
            if mod_name == "compression.zstd":
                return mod.compress(data), mod_name
            if mod_name == "zstandard":
                cctx = mod.ZstdCompressor(
                    level=9,
                    write_content_size=True,
                    write_checksum=False,
                    threads=0,
                )
                return cctx.compress(data), mod_name
    return _rfc8878_encode_rle_raw(data), "rfc8878_rle_raw"


def zstd_decompress_bytes(
    compressed: bytes, *, max_output: int = MAX_DECOMPRESSED_BYTES
) -> bytes:
    """Decompress a bounded single zstd frame."""
    loaded = _load_optional_zstd()
    if loaded is not None:
        mod_name, mod = loaded
        if mod_name == "compression.zstd":
            out = mod.decompress(compressed)
            if len(out) > max_output:
                raise DeltaError("decompressed payload exceeds cap")
            return out
        if mod_name == "zstandard":
            dctx = mod.ZstdDecompressor()
            out = dctx.decompress(compressed, max_output_size=max_output)
            if len(out) > max_output:
                raise DeltaError("decompressed payload exceeds cap")
            return out
    return _rfc8878_decode_rle_raw(compressed, max_output=max_output)


# ---------------------------------------------------------------------------
# Deterministic BDELTA1 op encoder, container framing, and applier.


@dataclass(frozen=True)
class DeltaHeader:
    version: int
    flags: int
    from_size: int
    target_size: int
    from_sha256: bytes
    target_sha256: bytes
    compressed_payload_size: int
    uncompressed_payload_size: int


@dataclass(frozen=True)
class DeltaMetadata:
    format: str
    version: int
    from_version: str
    to_version: str
    delta_path: str
    delta_filename: str
    delta_size: int
    delta_sha256: str
    delta_ed_signature: str
    from_size: int
    from_sha256: str
    target_size: int
    target_sha256: str
    compressed_payload_size: int
    uncompressed_payload_size: int
    zstd_backend: str
    url: str


def _extend_exact_match(
    base: bytes, base_pos: int, target: bytes, target_pos: int
) -> int:
    """Return exact match length starting at (base_pos, target_pos)."""
    max_len = min(len(base) - base_pos, len(target) - target_pos)
    matched = 0
    while matched + 4096 <= max_len and (
        base[base_pos + matched : base_pos + matched + 4096]
        == target[target_pos + matched : target_pos + matched + 4096]
    ):
        matched += 4096
    while matched + 64 <= max_len and (
        base[base_pos + matched : base_pos + matched + 64]
        == target[target_pos + matched : target_pos + matched + 64]
    ):
        matched += 64
    while (
        matched < max_len and base[base_pos + matched] == target[target_pos + matched]
    ):
        matched += 1
    return matched


def encode_delta_ops(base_bytes: bytes, target_bytes: bytes) -> bytes:
    """Deterministically encode base_bytes -> target_bytes into BDELTA1 ops."""
    target_len = len(target_bytes)
    base_len = len(base_bytes)

    if target_len == 0:
        return b""
    if base_bytes == target_bytes:
        return struct.pack("<BQQ", OP_COPY_FROM_BASE, 0, target_len)

    anchor_len = 16 if base_len < 4096 else (32 if base_len < 65536 else 64)
    base_index: dict[bytes, int] = {}
    if base_len >= anchor_len:
        for off in range(0, base_len - anchor_len + 1, anchor_len):
            key = base_bytes[off : off + anchor_len]
            if key not in base_index:
                base_index[key] = off

    ops = bytearray()
    pending_extra = bytearray()

    def flush_extra() -> None:
        if pending_extra:
            ops.extend(struct.pack("<BQ", OP_EXTRA_BYTES, len(pending_extra)))
            ops.extend(pending_extra)
            pending_extra.clear()

    t = 0
    last_delta = 0
    min_copy_len = 24 if base_len >= 4096 else 12

    while t < target_len:
        # 1. Check same-offset (relative to last_delta) exact match first.
        same_b = t + last_delta
        if 0 <= same_b < base_len and base_bytes[same_b] == target_bytes[t]:
            eq_len = _extend_exact_match(base_bytes, same_b, target_bytes, t)
            if eq_len >= min_copy_len or (eq_len >= 8 and t + eq_len == target_len):
                flush_extra()
                ops.extend(struct.pack("<BQQ", OP_COPY_FROM_BASE, same_b, eq_len))
                t += eq_len
                continue

        # 2. Check if a short in-place diff bridges to a matching run at last_delta.
        if 0 <= same_b < base_len:
            rem = min(base_len - same_b, target_len - t)
            if rem >= 4:
                # Look ahead up to 48 bytes for an exact resync run of >= 8 bytes
                # at the same offset delta.
                lookahead = min(48, rem)
                resync_at = -1
                for k in range(1, lookahead):
                    if (
                        base_bytes[same_b + k] == target_bytes[t + k]
                        and _extend_exact_match(
                            base_bytes, same_b + k, target_bytes, t + k
                        )
                        >= 8
                    ):
                        resync_at = k
                        break
                if resync_at > 0:
                    flush_extra()
                    diff = bytes(
                        (target_bytes[t + i] - base_bytes[same_b + i]) & 0xFF
                        for i in range(resync_at)
                    )
                    ops.extend(
                        struct.pack("<BQQ", OP_DIFF_ADD_FROM_BASE, same_b, resync_at)
                    )
                    ops.extend(diff)
                    t += resync_at
                    continue

        # 3. Anchor lookup for shifted/relocated identical blocks.
        if base_index and t + anchor_len <= target_len:
            hit = base_index.get(target_bytes[t : t + anchor_len])
            if hit is not None:
                eq_len = _extend_exact_match(base_bytes, hit, target_bytes, t)
                if eq_len >= min_copy_len:
                    flush_extra()
                    ops.extend(struct.pack("<BQQ", OP_COPY_FROM_BASE, hit, eq_len))
                    last_delta = hit - t
                    t += eq_len
                    continue

        pending_extra.append(target_bytes[t])
        t += 1

    flush_extra()
    return bytes(ops)


def build_delta_bytes(
    base_bytes: bytes,
    target_bytes: bytes,
    *,
    force_fallback_zstd: bool = False,
) -> tuple[bytes, DeltaHeader, str]:
    """Build a complete deterministic BDELTA1 byte blob."""
    if len(base_bytes) > MAX_FROM_BYTES:
        raise DeltaError("base file exceeds 512 MiB hard cap")
    if len(target_bytes) > MAX_TARGET_BYTES:
        raise DeltaError("target file exceeds 512 MiB hard cap")

    op_stream = encode_delta_ops(base_bytes, target_bytes)
    if len(op_stream) > MAX_DECOMPRESSED_BYTES:
        raise DeltaError("op stream exceeds decompressed hard cap")

    compressed, backend = zstd_compress_bytes(
        op_stream, force_fallback=force_fallback_zstd
    )
    if len(compressed) == 0 or len(compressed) > MAX_COMPRESSED_BYTES:
        raise DeltaError("compressed delta payload outside allowed bounds")

    from_sha = hashlib.sha256(base_bytes).digest()
    target_sha = hashlib.sha256(target_bytes).digest()

    header = DeltaHeader(
        version=DELTA_FORMAT_VERSION,
        flags=0,
        from_size=len(base_bytes),
        target_size=len(target_bytes),
        from_sha256=from_sha,
        target_sha256=target_sha,
        compressed_payload_size=len(compressed),
        uncompressed_payload_size=len(op_stream),
    )
    raw_header = DELTA_HEADER_STRUCT.pack(
        DELTA_MAGIC,
        header.version,
        header.flags,
        header.from_size,
        header.target_size,
        header.from_sha256,
        header.target_sha256,
        header.compressed_payload_size,
        header.uncompressed_payload_size,
    )
    return raw_header + compressed, header, backend


def parse_delta_header(delta_bytes: bytes) -> DeltaHeader:
    """Parse and validate a fixed 112-byte BDELTA1 header and exact framing."""
    if len(delta_bytes) < DELTA_HEADER_SIZE:
        raise DeltaError("delta truncated before header")
    (
        magic,
        version,
        flags,
        from_size,
        target_size,
        from_sha,
        target_sha,
        comp_size,
        uncomp_size,
    ) = DELTA_HEADER_STRUCT.unpack_from(delta_bytes, 0)
    if magic != DELTA_MAGIC:
        raise DeltaError("invalid BDELTA1 magic")
    if version != DELTA_FORMAT_VERSION:
        raise DeltaError(f"unsupported BDELTA1 version: {version}")
    if flags != 0:
        raise DeltaError(f"invalid BDELTA1 header flags: {flags}")
    if from_size > MAX_FROM_BYTES or target_size > MAX_TARGET_BYTES:
        raise DeltaError("BDELTA1 header exceeds 512 MiB size cap")
    if comp_size == 0 or comp_size > MAX_COMPRESSED_BYTES:
        raise DeltaError("BDELTA1 compressed payload size outside 256 MiB cap")
    if uncomp_size > MAX_DECOMPRESSED_BYTES:
        raise DeltaError("BDELTA1 uncompressed payload size exceeds cap")
    if DELTA_HEADER_SIZE + comp_size != len(delta_bytes):
        raise DeltaError(
            "BDELTA1 payload length mismatch (truncated or trailing bytes)"
        )
    return DeltaHeader(
        version=version,
        flags=flags,
        from_size=from_size,
        target_size=target_size,
        from_sha256=from_sha,
        target_sha256=target_sha,
        compressed_payload_size=comp_size,
        uncompressed_payload_size=uncomp_size,
    )


def apply_delta_bytes(base_bytes: bytes, delta_bytes: bytes) -> bytes:
    """Verify and apply a BDELTA1 buffer to base_bytes in pure Python."""
    header = parse_delta_header(delta_bytes)
    if len(base_bytes) != header.from_size:
        raise DeltaError("base file size does not match BDELTA1 header")
    actual_from_sha = hashlib.sha256(base_bytes).digest()
    if not hmac.compare_digest(actual_from_sha, header.from_sha256):
        raise DeltaError("base file SHA-256 does not match BDELTA1 header")

    payload = delta_bytes[DELTA_HEADER_SIZE:]
    op_stream = zstd_decompress_bytes(payload, max_output=MAX_DECOMPRESSED_BYTES)
    if len(op_stream) != header.uncompressed_payload_size:
        raise DeltaError("decompressed op stream size does not match header")

    out = bytearray()
    cursor = 0
    op_count = 0
    stream_len = len(op_stream)

    while cursor < stream_len:
        if op_count >= MAX_OP_COUNT:
            raise DeltaError("op count exceeds hard cap")
        op_count += 1
        opcode = op_stream[cursor]
        cursor += 1
        if opcode == OP_COPY_FROM_BASE:
            if cursor + 16 > stream_len:
                raise DeltaError("truncated kCopyFromBase op")
            base_off, length = struct.unpack_from("<QQ", op_stream, cursor)
            cursor += 16
            if length == 0 or base_off + length > header.from_size:
                raise DeltaError("kCopyFromBase out of base bounds")
            if len(out) + length > header.target_size:
                raise DeltaError("kCopyFromBase overflows target_size")
            out.extend(base_bytes[base_off : base_off + length])
        elif opcode == OP_DIFF_ADD_FROM_BASE:
            if cursor + 16 > stream_len:
                raise DeltaError("truncated kDiffAddFromBase op")
            base_off, length = struct.unpack_from("<QQ", op_stream, cursor)
            cursor += 16
            if length == 0 or base_off + length > header.from_size:
                raise DeltaError("kDiffAddFromBase out of base bounds")
            if cursor + length > stream_len:
                raise DeltaError("truncated kDiffAddFromBase diff payload")
            if len(out) + length > header.target_size:
                raise DeltaError("kDiffAddFromBase overflows target_size")
            diff_slice = op_stream[cursor : cursor + length]
            cursor += length
            base_slice = base_bytes[base_off : base_off + length]
            out.extend(
                (b + d) & 0xFF for b, d in zip(base_slice, diff_slice, strict=True)
            )
        elif opcode == OP_EXTRA_BYTES:
            if cursor + 8 > stream_len:
                raise DeltaError("truncated kExtraBytes op")
            (length,) = struct.unpack_from("<Q", op_stream, cursor)
            cursor += 8
            if length == 0 or cursor + length > stream_len:
                raise DeltaError("kExtraBytes out of stream bounds")
            if len(out) + length > header.target_size:
                raise DeltaError("kExtraBytes overflows target_size")
            out.extend(op_stream[cursor : cursor + length])
            cursor += length
        else:
            raise DeltaError(f"unknown BDELTA1 opcode: 0x{opcode:02x}")

    if len(out) != header.target_size:
        raise DeltaError("reconstructed size does not match target_size")

    result = bytes(out)
    actual_target_sha = hashlib.sha256(result).digest()
    if not hmac.compare_digest(actual_target_sha, header.target_sha256):
        raise DeltaError("reconstructed SHA-256 does not match target_sha256")
    return result


def create_delta_file(
    *,
    from_path: Path,
    to_path: Path,
    out_path: Path,
    key_path: Path | None = None,
    from_version: str = "",
    to_version: str = "",
    url: str = "",
    force_fallback_zstd: bool = False,
) -> DeltaMetadata:
    """Create a BDELTA1 file, verify round-trip, and optionally sign it."""
    if not from_path.is_file():
        raise DeltaError(f"base file not found: {from_path}")
    if not to_path.is_file():
        raise DeltaError(f"target file not found: {to_path}")

    base_bytes = from_path.read_bytes()
    target_bytes = to_path.read_bytes()
    delta_bytes, header, backend = build_delta_bytes(
        base_bytes, target_bytes, force_fallback_zstd=force_fallback_zstd
    )

    # Self-verify round-trip before writing output.
    reconstructed = apply_delta_bytes(base_bytes, delta_bytes)
    if reconstructed != target_bytes:
        raise DeltaError("internal error: generated delta failed round-trip check")

    sig_b64 = ""
    if key_path is not None:
        seed = load_ed25519_seed(key_path)
        sig_bytes = ed25519_sign(seed, delta_bytes)
        pub_bytes = ed25519_public_key(seed)
        if not ed25519_verify(pub_bytes, delta_bytes, sig_bytes):
            raise DeltaError(
                "internal error: generated Ed25519 signature failed verify"
            )
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_bytes(delta_bytes)
        os.replace(tmp_path, out_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    return DeltaMetadata(
        format="BDELTA1",
        version=DELTA_FORMAT_VERSION,
        from_version=from_version,
        to_version=to_version,
        delta_path=str(out_path),
        delta_filename=out_path.name,
        delta_size=len(delta_bytes),
        delta_sha256=hashlib.sha256(delta_bytes).hexdigest(),
        delta_ed_signature=sig_b64,
        from_size=header.from_size,
        from_sha256=header.from_sha256.hex(),
        target_size=header.target_size,
        target_sha256=header.target_sha256.hex(),
        compressed_payload_size=header.compressed_payload_size,
        uncompressed_payload_size=header.uncompressed_payload_size,
        zstd_backend=backend,
        url=url,
    )


def verify_delta_file(
    *,
    from_path: Path,
    delta_path: Path,
    expected_to_path: Path | None = None,
    public_key_b64: str | None = None,
    signature_b64: str | None = None,
) -> DeltaHeader:
    """Verify a BDELTA1 file against a base file and optional target/signature."""
    if not from_path.is_file():
        raise DeltaError(f"base file not found: {from_path}")
    if not delta_path.is_file():
        raise DeltaError(f"delta file not found: {delta_path}")

    delta_bytes = delta_path.read_bytes()
    if public_key_b64 is not None or signature_b64 is not None:
        if not public_key_b64 or not signature_b64:
            raise DeltaError("--public-key and --signature must be passed together")
        try:
            pub = base64.b64decode(public_key_b64.strip(), validate=True)
            sig = base64.b64decode(signature_b64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise DeltaError("invalid base64 public key or signature") from exc
        if not ed25519_verify(pub, delta_bytes, sig):
            raise DeltaError("Ed25519 signature verification failed for delta file")

    header = parse_delta_header(delta_bytes)
    base_bytes = from_path.read_bytes()
    reconstructed = apply_delta_bytes(base_bytes, delta_bytes)
    if expected_to_path is not None:
        if not expected_to_path.is_file():
            raise DeltaError(f"expected target file not found: {expected_to_path}")
        if reconstructed != expected_to_path.read_bytes():
            raise DeltaError("reconstructed bytes do not match expected target file")
    return header


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Deterministic BDELTA1 binary delta generator and verifier."
    )
    ap.add_argument(
        "--from",
        dest="from_path",
        required=True,
        help="path to the base (previous version) installer",
    )
    ap.add_argument(
        "--to",
        dest="to_path",
        default=None,
        help="path to the target (new version) installer",
    )
    ap.add_argument(
        "--out",
        dest="out_path",
        default=None,
        help="output path for the generated .bdelta file",
    )
    ap.add_argument(
        "--delta",
        dest="delta_path",
        default=None,
        help="path to an existing .bdelta file (for --verify mode)",
    )
    ap.add_argument(
        "--verify",
        action="store_true",
        help="verify an existing .bdelta file instead of generating one",
    )
    ap.add_argument(
        "--key",
        dest="key_path",
        default=None,
        help="optional Ed25519 private key file used to sign the .bdelta output",
    )
    ap.add_argument(
        "--public-key",
        default=None,
        help="optional base64 Ed25519 public key (for --verify mode)",
    )
    ap.add_argument(
        "--signature",
        default=None,
        help="optional base64 Ed25519 signature (for --verify mode)",
    )
    ap.add_argument(
        "--from-version",
        default="",
        help="optional 5-part Boring base version recorded in --json-meta",
    )
    ap.add_argument(
        "--to-version",
        default="",
        help="optional 5-part Boring target version recorded in --json-meta",
    )
    ap.add_argument(
        "--url",
        default="",
        help="optional hosted HTTPS URL recorded in --json-meta",
    )
    ap.add_argument(
        "--json-meta",
        default=None,
        help="write deterministic JSON metadata to this path (or '-' for stdout)",
    )
    ap.add_argument(
        "--force-fallback-zstd",
        action="store_true",
        help="force pure-Python RFC 8878 RLE+raw zstd frame encoder",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.verify:
            delta_file = args.delta_path or args.out_path
            if not delta_file:
                print(
                    "make_delta: --verify requires --delta (or --out)",
                    file=sys.stderr,
                )
                return EXIT_CONFIG_ERROR
            header = verify_delta_file(
                from_path=Path(args.from_path),
                delta_path=Path(delta_file),
                expected_to_path=Path(args.to_path) if args.to_path else None,
                public_key_b64=args.public_key,
                signature_b64=args.signature,
            )
            print(
                f"OK BDELTA1 v{header.version} "
                f"from={header.from_size} target={header.target_size} "
                f"target_sha256={header.target_sha256.hex()}"
            )
            return EXIT_OK

        if not args.to_path or not args.out_path:
            print(
                "make_delta: generation requires --from, --to, and --out",
                file=sys.stderr,
            )
            return EXIT_CONFIG_ERROR

        meta = create_delta_file(
            from_path=Path(args.from_path),
            to_path=Path(args.to_path),
            out_path=Path(args.out_path),
            key_path=Path(args.key_path) if args.key_path else None,
            from_version=args.from_version,
            to_version=args.to_version,
            url=args.url,
            force_fallback_zstd=args.force_fallback_zstd,
        )
    except (DeltaError, OSError) as err:
        print(f"make_delta: {err}", file=sys.stderr)
        return EXIT_VERIFY_FAILED if args.verify else EXIT_CONFIG_ERROR

    meta_json = json.dumps(asdict(meta), indent=2, sort_keys=True) + "\n"
    if args.json_meta == "-":
        sys.stdout.write(meta_json)
    else:
        if args.json_meta:
            meta_out = Path(args.json_meta)
            meta_out.parent.mkdir(parents=True, exist_ok=True)
            meta_out.write_text(meta_json, encoding="utf-8", newline="\n")
        print(
            f"wrote {meta.delta_path} ({meta.delta_size} bytes, "
            f"backend={meta.zstd_backend}, sha256={meta.delta_sha256})"
        )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
