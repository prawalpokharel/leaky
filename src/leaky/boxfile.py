"""Shared machinery for the box-based formats (HEIC, AVIF, MP4, MOV).

The rule for these formats is "fail closed":

  * A cleaned file starts out as nothing but zero bytes, the same length as
    the original. A part of the original is copied into it only after that
    part has been parsed to its last byte and found on an allow-list. So a
    part leaky does not know is not "found and removed": it is simply never
    copied.
  * Anything that does not parse exactly raises `Refuse`. A refused file is
    never called clean and no cleaned copy is written.
"""

from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass, field

MAX_BOXES = 200_000          # more parts than any real file has
BLOCK = 1 << 20


class Refuse(Exception):
    """The file has a layout leaky cannot vouch for. The text is shown to the reader."""


class Damaged(Exception):
    """The file stops early or contradicts itself."""


@dataclass
class Box:
    kind: bytes
    start: int
    body: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.body


def name_of(kind: bytes) -> str:
    return "".join(ch if ch.isprintable() and ch.isascii() else "?" for ch in kind.decode("latin-1"))


class Counter:
    def __init__(self) -> None:
        self.left = MAX_BOXES

    def take(self) -> None:
        self.left -= 1
        if self.left < 0:
            raise Refuse("it has more parts than leaky is willing to read")


def children(data: bytes, start: int, end: int, counter: Counter) -> list[Box]:
    """Split data[start:end] into boxes. They must fill the range exactly."""
    found = []
    position = start
    while position < end:
        if position + 8 > end:
            raise Refuse("a part of it has loose bytes that belong to nothing")
        size, kind = struct.unpack_from(">I4s", data, position)
        header = 8
        if size == 1:
            if position + 16 > end:
                raise Refuse("a part of it has a broken size")
            (size,) = struct.unpack_from(">Q", data, position + 8)
            header = 16
        if size < header or position + size > end:
            raise Refuse("a part of it has a size that does not fit")
        counter.take()
        found.append(Box(kind, position, position + header, position + size))
        position += size
    return found


def walk_top(read, size: int, known: set[bytes], counter: Counter) -> tuple[list[Box], int]:
    """List the top-level boxes. Returns (boxes, where the last good box ends).

    Raises Damaged when a box of a known type runs past the end of the file.
    Bytes after the last good box that do not form a box are extra data.
    """
    found = []
    position = 0
    while position < size:
        header = read(position, 16)
        if len(header) < 8:
            break
        length, kind = struct.unpack_from(">I4s", header)
        head = 8
        if length == 1 and len(header) == 16:
            (length,) = struct.unpack_from(">Q", header, 8)
            head = 16
        elif length == 0:
            length = size - position
        if length < head or position + length > size:
            if kind in known and length >= head:
                raise Damaged("it stops before the end of its contents")
            break
        counter.take()
        found.append(Box(kind, position, position + head, position + length))
        position += length
    return found, position


@dataclass
class Plan:
    """How to build the cleaned file: copy these ranges, write these bytes, zero the rest."""

    size: int = 0
    copies: list[tuple[int, int]] = field(default_factory=list)      # start, end in the original
    writes: list[tuple[int, bytes]] = field(default_factory=list)    # offset, bytes (win over copies)
    notes: list[str] = field(default_factory=list)                   # plain-English findings
    text: list[tuple[str, str]] = field(default_factory=list)        # labelled findings

    def keep(self, start: int, end: int) -> None:
        if end > start:
            self.copies.append((start, end))

    def put(self, offset: int, value: bytes) -> None:
        if value:
            self.writes.append((offset, bytes(value)))

    def header(self, box: Box, base: int = 0) -> None:
        self.keep(base + box.start, base + box.body)

    def drop(self, box: Box, base: int = 0) -> None:
        """Turn a box into zero-filled unused space of the same size."""
        self.keep(base + box.start, base + box.body)
        self.put(base + box.start + 4, b"free")

    def _prepare(self) -> None:
        merged: list[list[int]] = []
        for start, end in sorted(self.copies):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self.copies = [(a, b) for a, b in merged]
        self.writes.sort(key=lambda item: item[0])
        for (a, first), (b, _second) in zip(self.writes, self.writes[1:]):
            if a + len(first) > b:
                raise Refuse("leaky planned two different rewrites of the same bytes")

    def blocks(self, read):
        """Yield the cleaned file piece by piece. `read(at, count)` reads the original."""
        self._prepare()
        starts = [a for a, _ in self.copies]
        write_at = 0
        position = 0
        while position < self.size:
            stop = min(self.size, position + BLOCK)
            block = bytearray(stop - position)
            index = max(0, bisect_right(starts, position) - 1)
            while index < len(self.copies) and self.copies[index][0] < stop:
                a, b = self.copies[index]
                a, b = max(a, position), min(b, stop)
                if a < b:
                    piece = read(a, b - a)
                    if len(piece) != b - a:
                        raise Damaged("it stops before the end of its contents")
                    block[a - position : b - position] = piece
                index += 1
            while write_at > 0 and self.writes[write_at - 1][0] + len(self.writes[write_at - 1][1]) > position:
                write_at -= 1
            scan = write_at
            while scan < len(self.writes) and self.writes[scan][0] < stop:
                offset, value = self.writes[scan]
                a, b = max(offset, position), min(offset + len(value), stop)
                if a < b:
                    block[a - position : b - position] = value[a - offset : b - offset]
                scan += 1
            write_at = scan
            yield position, bytes(block)
            position = stop

    def build(self, data: bytes) -> bytes:
        return b"".join(block for _, block in self.blocks(lambda at, count: data[at : at + count]))

    def changes(self, read, size: int) -> bool:
        """True when the cleaned file would differ from the original.

        Copied ranges are the same by definition, so only the rewritten bytes
        and the ranges left as zeros are read.
        """
        if size != self.size:
            return True
        self._prepare()
        for offset, value in self.writes:
            if read(offset, len(value)) != value:
                return True
        position = 0
        index = 0
        for start, end in self.copies + [(self.size, self.size)]:
            while position < start:
                stop = min(start, position + BLOCK)
                block = bytearray(read(position, stop - position))
                while index < len(self.writes) and self.writes[index][0] + len(self.writes[index][1]) <= position:
                    index += 1
                scan = index
                while scan < len(self.writes) and self.writes[scan][0] < stop:
                    offset, value = self.writes[scan]
                    a, b = max(offset, position), min(offset + len(value), stop)
                    if a < b:
                        block[a - position : b - position] = bytes(b - a)
                    scan += 1
                if any(block):
                    return True
                position = stop
            position = max(position, end)
        return False


def uint(data: bytes, position: int, width: int) -> int:
    if position + width > len(data):
        raise Refuse("a table in it is cut short")
    return int.from_bytes(data[position : position + width], "big")


def fix_brands(data: bytes, box: Box, plan: Plan, known: set[bytes], base: int = 0) -> None:
    """Rewrite the file-type box: known brand codes only, version number zeroed."""
    if box.size < 8 or box.size % 4:
        raise Refuse("its file-type header has an odd size")
    major = data[box.body : box.body + 4]
    out = bytearray(major + bytes(4))
    strange = 0
    for position in range(box.body + 8, box.end, 4):
        brand = data[position : position + 4]
        if brand in known:
            out += brand
        else:
            out += major
            strange += any(brand)
    if strange:
        plan.notes.append("text in the file-type header where format codes belong")
    plan.header(box, base)
    plan.put(base + box.body, bytes(out))


def plain_setting(kind: bytes, data: bytes, box: Box) -> bool:
    """True when a small numeric settings box holds only values a real file can have.

    These boxes are fixed tables of numbers. Each number is held to the range
    the format allows, so the table cannot be used as a place to park text.
    """
    body = data[box.body : box.end]
    size = len(body)
    if kind == b"pasp":
        return size == 8 and all(1 <= value <= 65535 for value in struct.unpack(">II", body))
    if kind == b"clap":
        if size != 32:
            return False
        values = struct.unpack(">8i", body)
        return all(abs(top) < 1 << 20 and 1 <= bottom <= 1 << 16 for top, bottom in zip(values[0::2], values[1::2]))
    if kind == b"mdcv":
        if size != 24:
            return False
        values = struct.unpack(">8HII", body)
        return all(value <= 50000 for value in values[:8]) and values[9] < values[8] <= 100_000_000
    if kind == b"clli":
        return size == 4
    if kind == b"pixi":
        return 5 <= size <= 9 and not any(body[:4]) and size == 5 + body[4] and all(1 <= depth <= 16 for depth in body[5:])
    if kind == b"nclx":
        return size == 11 and all(value <= 255 for value in struct.unpack(">3H", body[4:10])) and not body[10] & 0x7F
    if kind == b"ispe":
        return size == 12 and not any(body[:4]) and all(1 <= value <= 65536 for value in struct.unpack(">II", body[4:]))
    return False


def unescape(unit: bytes) -> bytes | None:
    """Remove the escape bytes from an H.264 or HEVC unit. None if it breaks the escaping rules."""
    out = bytearray()
    zeros = 0
    for byte in unit:
        if zeros >= 2 and byte <= 3:
            if byte != 3:
                return None
            zeros = 0
            continue
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return bytes(out)


class Bits:
    """Read numbers bit by bit (for the first fields of a decoder parameter set)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def take(self, count: int) -> int:
        if self.at + count > 8 * len(self.data):
            raise Refuse("its decoder settings are cut short")
        value = 0
        for _ in range(count):
            value = (value << 1) | ((self.data[self.at >> 3] >> (7 - (self.at & 7))) & 1)
            self.at += 1
        return value

    def golomb(self) -> int:
        zeros = 0
        while not self.take(1):
            zeros += 1
            if zeros > 31:
                raise Refuse("its decoder settings are not in a known layout")
        return (1 << zeros) - 1 + (self.take(zeros) if zeros else 0)
