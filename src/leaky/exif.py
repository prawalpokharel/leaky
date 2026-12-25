"""A small, defensive TIFF/EXIF reader and a tiny EXIF writer.

The reader never trusts an offset or a count from the file. Anything that
points outside the data is skipped, so a damaged photo gives a partial result
and never a crash.
"""

from __future__ import annotations

import struct

EXIF_HEADER = b"Exif\x00\x00"

TAG_EXIF_IFD = 0x8769
TAG_GPS_IFD = 0x8825
TAG_INTEROP_IFD = 0xA005
TAG_ORIENTATION = 0x0112

_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
_TYPE_FMT = {3: "H", 4: "I", 8: "h", 9: "i", 11: "f", 12: "d", 13: "I"}
_MAX_ENTRIES = 2000
_MAX_VALUE_BYTES = 8 * 1024 * 1024


def strip_exif_header(blob: bytes) -> bytes:
    return blob[6:] if blob.startswith(EXIF_HEADER) else blob


_bad = [0]      # entries skipped because they point outside the data


def _read_ifd(data: bytes, offset: int, endian: str) -> tuple[dict[int, object], int]:
    tags: dict[int, object] = {}
    if offset <= 0 or offset + 2 > len(data):
        _bad[0] += 1
        return tags, 0
    (count,) = struct.unpack_from(endian + "H", data, offset)
    count = min(count, _MAX_ENTRIES)
    position = offset + 2
    for _ in range(count):
        if position + 12 > len(data):
            _bad[0] += 1
            return tags, 0
        tag, kind, number = struct.unpack_from(endian + "HHI", data, position)
        size = _TYPE_SIZE.get(kind)
        value_at = position + 8
        position += 12
        if size is None:
            continue
        total = size * number
        if total > _MAX_VALUE_BYTES:
            continue
        if total > 4:
            (value_at,) = struct.unpack_from(endian + "I", data, value_at)
        if value_at < 0 or value_at + total > len(data):
            _bad[0] += 1
            continue
        raw = data[value_at : value_at + total]
        tags[tag] = _decode(raw, kind, number, endian)
    next_ifd = 0
    if position + 4 <= len(data):
        (next_ifd,) = struct.unpack_from(endian + "I", data, position)
    return tags, next_ifd


def _decode(raw: bytes, kind: int, number: int, endian: str) -> object:
    if kind == 2:
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
    if kind in (1, 6, 7):
        if kind != 7 and number == 1:
            return raw[0]
        return raw
    if kind in (5, 10):
        fmt = "II" if kind == 5 else "ii"
        values = []
        for index in range(number):
            top, bottom = struct.unpack_from(endian + fmt, raw, index * 8)
            values.append(top / bottom if bottom else None)
        return values[0] if number == 1 else tuple(values)
    values = struct.unpack(endian + _TYPE_FMT[kind] * number, raw)
    return values[0] if number == 1 else values


def parse_tiff(data: bytes) -> dict[str, dict[int, object]]:
    """Return the tags of each directory: ifd0, exif, gps, interop, ifd1.

    The extra "bad" entry is non-empty when part of the block could not be read.
    """
    empty: dict[str, dict[int, object]] = {
        "ifd0": {}, "exif": {}, "gps": {}, "interop": {}, "ifd1": {}, "bad": {0: 1},
    }
    _bad[0] = 0
    data = strip_exif_header(data)
    if len(data) < 8:
        return empty
    if data[:2] == b"II":
        endian = "<"
    elif data[:2] == b"MM":
        endian = ">"
    else:
        return empty
    (magic, first) = struct.unpack_from(endian + "HI", data, 2)
    if magic != 42:
        return empty
    out = dict(empty)
    out["bad"] = {}
    out["ifd0"], next_ifd = _read_ifd(data, first, endian)
    for name, pointer in (("exif", TAG_EXIF_IFD), ("gps", TAG_GPS_IFD)):
        target = out["ifd0"].get(pointer)
        if isinstance(target, int):
            out[name], _ = _read_ifd(data, target, endian)
    target = out["exif"].get(TAG_INTEROP_IFD)
    if isinstance(target, int):
        out["interop"], _ = _read_ifd(data, target, endian)
    if next_ifd:
        out["ifd1"], _ = _read_ifd(data, next_ifd, endian)
    if _bad[0]:
        out["bad"] = {0: _bad[0]}
    return out


def thumbnail_bytes(data: bytes, ifd1: dict[int, object]) -> bytes | None:
    """The JPEG preview stored in the second directory, if there is one."""
    data = strip_exif_header(data)
    start, length = ifd1.get(0x0201), ifd1.get(0x0202)
    if not isinstance(start, int) or not isinstance(length, int):
        return None
    if length < 4 or start <= 0 or start + length > len(data):
        return None
    blob = data[start : start + length]
    return blob if blob[:2] == b"\xff\xd8" else None


def build_exif(ifd0: dict[int, object], exif: dict[int, object] | None = None) -> bytes:
    """Write a minimal little-endian TIFF block.

    Values are either an int (stored as SHORT) or a str (stored as ASCII).
    That covers every tag leaky ever writes back.
    """
    exif = exif or {}

    def encode(tags: dict[int, object], base: int, pointer: tuple[int, int] | None) -> bytes:
        entries = sorted(tags.items())
        count = len(entries) + (1 if pointer else 0)
        table_size = 2 + 12 * count + 4
        extra = b""
        rows = []
        for tag, value in entries:
            if isinstance(value, int):
                rows.append((tag, struct.pack("<HHIHH", tag, 3, 1, value, 0)))
                continue
            text = str(value).encode("utf-8") + b"\x00"
            if len(text) <= 4:
                rows.append((tag, struct.pack("<HHI", tag, 2, len(text)) + text.ljust(4, b"\x00")))
            else:
                where = base + table_size + len(extra)
                rows.append((tag, struct.pack("<HHII", tag, 2, len(text), where)))
                extra += text + (b"\x00" if len(text) % 2 else b"")
        if pointer:
            rows.append((pointer[0], struct.pack("<HHII", pointer[0], 4, 1, pointer[1])))
        rows.sort()
        body = struct.pack("<H", count) + b"".join(row for _, row in rows)
        return body + struct.pack("<I", 0) + extra

    header = b"II*\x00" + struct.pack("<I", 8)
    if not exif:
        return header + encode(ifd0, 8, None)
    first_pass = encode(ifd0, 8, (TAG_EXIF_IFD, 0))
    exif_at = 8 + len(first_pass)
    return header + encode(ifd0, 8, (TAG_EXIF_IFD, exif_at)) + encode(exif, exif_at, None)
