#!/usr/bin/env python3
"""The bytes in a file of a LevelDB folder, the way they were put in.

A search for an address in the file itself can miss it. A table (.ldb) is
compressed with Snappy, which replaces four or more bytes it has seen before
with a pointer back to them, and that can fall in the middle of the address.
A log (.log) cuts what it writes at every 32 KB.

Chromium's own two formats only, nothing to install: table_format.md and
log_format.md in third_party/leveldatabase/src/doc, and
third_party/snappy/src/format_description.txt.
"""

TABLE_MAGIC = (0xDB4775248B80FB57).to_bytes(8, "little")
FOOTER = 48
LOG_BLOCK = 32768
LOG_HEADER = 7


def varint(data, at):
    """(number, where the next thing starts)."""
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, at
        shift += 7


def unsnap(data):
    """What Snappy's raw format holds. ValueError if it is not that."""
    size, at = varint(data, 0)
    out = bytearray()
    while at < len(data):
        tag = data[at]
        at += 1
        kind = tag & 3
        if kind == 0:  # The next bytes as they are.
            count = tag >> 2
            if count >= 60:
                width = count - 59
                count = int.from_bytes(data[at : at + width], "little")
                at += width
            count += 1
            out += data[at : at + count]
            at += count
            continue
        if kind == 1:  # Bytes from before, from 1, 2 or 4 bytes of distance.
            count = (tag >> 2 & 7) + 4
            back = (tag >> 5) << 8 | data[at]
            at += 1
        else:
            count = (tag >> 2) + 1
            width = 2 if kind == 2 else 4
            back = int.from_bytes(data[at : at + width], "little")
            at += width
        if not 0 < back <= len(out):
            raise ValueError("a pointer to before the start")
        for _ in range(count):
            out.append(out[-back])
    if len(out) != size:
        raise ValueError(f"{len(out)} bytes instead of {size}")
    return bytes(out)


def block(table, offset, size):
    """One block, as it was before it was compressed."""
    data, kind = table[offset : offset + size], table[offset + size]
    if len(data) != size or kind not in (0, 1):
        raise ValueError(f"a block of kind {kind}")
    return unsnap(data) if kind else data


def entries(data):
    """The (key, value) pairs of a block."""
    end = len(data) - 4 - 4 * int.from_bytes(data[-4:], "little")
    at, key = 0, b""
    while at < end:
        shared, at = varint(data, at)
        own, at = varint(data, at)
        length, at = varint(data, at)
        key = key[:shared] + data[at : at + own]
        at += own
        yield key, data[at : at + length]
        at += length


def table_text(table):
    """Every key and value of a table. ValueError if it is not a whole one."""
    if len(table) < FOOTER or not table.endswith(TABLE_MAGIC):
        raise ValueError("not a whole table")
    footer = table[-FOOTER:]
    out = []
    try:
        _, at = varint(footer, 0)
        _, at = varint(footer, at)
        offset, at = varint(footer, at)
        size, at = varint(footer, at)
        for _, handle in entries(block(table, offset, size)):
            where, after = varint(handle, 0)
            length, _ = varint(handle, after)
            for key, value in entries(block(table, where, length)):
                out += [key, value]
    except IndexError as e:
        raise ValueError("the table ends too soon") from e
    return b"\0".join(out)


def log_text(log):
    """What a log's records hold, put together again where they were cut."""
    out, at = bytearray(), 0
    while at + LOG_HEADER <= len(log):
        left = LOG_BLOCK - at % LOG_BLOCK
        length = int.from_bytes(log[at + 4 : at + 6], "little")
        if left < LOG_HEADER or (length == 0 and log[at + 6] == 0):
            at += left  # The end of a block is left empty.
            continue
        out += log[at + LOG_HEADER : at + LOG_HEADER + length]
        at += LOG_HEADER + length
    return bytes(out)


def leveldb_text(name, data):
    """What to search, for a file of a LevelDB folder: the file as it is, and
    what it says. ValueError for a table that cannot be read."""
    if name.endswith((".ldb", ".sst")):
        return data + b"\0" + table_text(data)
    if name.endswith(".log"):
        return data + b"\0" + log_text(data)
    return data
