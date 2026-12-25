"""Mutate a planted file at random and check that cleaning never lets a planted string through.

The mutations know the box structure of HEIC, AVIF, MP4 and MOV files, so
they can do what a careless or hostile writer does: insert or duplicate a
box with or without correcting the sizes and offsets around it, overwrite
the numbers inside a box with text, change a size or a type code, swap two
boxes, or cut the file short.

What this does and does not cover: the planted strings sit in metadata, in
extra tracks and in bytes the mutations write into box headers and settings.
Nothing is ever planted inside the compressed picture or sound data itself,
because leaky copies that data as it is and makes no promise about it.

Run it for longer from the command line:

    python tests/fuzzing.py 20000
"""

from __future__ import annotations

import random
import re
import struct
import sys

from leaky import heif, video
from leaky.boxfile import Damaged, Refuse

MARKER = re.compile(rb"ZQ[A-Z0-9]{3,}")
INSERT = b"ZQINSERT37N4219W"          # 16 bytes written by the insert and overwrite mutations
CONTAINERS = {
    b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta", b"mvex", b"moof", b"traf",
    b"tref", b"gmhd", b"iprp", b"ipco", b"grpl", b"tapt", b"mfra", b"wave",
}
SKIP = {b"stsd": 8, b"dref": 8, b"iref": 4, b"avc1": 78, b"hvc1": 78, b"mp4a": 28}
POOL = [
    b"free", b"skip", b"wide", b"uuid", b"udta", b"meta", b"zzzz", b"moov", b"trak", b"mdia", b"minf", b"stbl",
    b"stsd", b"stts", b"stsc", b"stsz", b"stco", b"co64", b"ctts", b"stss", b"sbgp", b"sgpd", b"edts", b"elst",
    b"tref", b"gmhd", b"dinf", b"dref", b"url ", b"iods", b"elng", b"tapt", b"load", b"styp", b"mfra", b"mvex",
    b"moof", b"traf", b"prft", b"sidx", b"mdat", b"ftyp", b"hdlr", b"mvhd", b"tkhd", b"mdhd", b"vmhd", b"smhd",
    b"avcC", b"esds", b"colr", b"pasp", b"clap", b"btrt", b"chan", b"wave", b"frma", b"iloc", b"iinf", b"infe",
    b"iprp", b"ipco", b"ipma", b"pitm", b"idat", b"grpl", b"altr", b"ispe", b"pixi", b"hvcC", b"av1C", b"irot",
    b"imir", b"auxC", b"udes", b"clli", b"mdcv", b"cdsc", b"dimg", b"thmb", b"auxl", b"Exif", b"mime", b"name",
    b"keys", b"ilst", b"mebx", b"tmcd", b"text", b"tx3g", b"avc1", b"mp4a", b"hvc1",
]


def markers(data: bytes, extra: list[bytes]) -> list[bytes]:
    found = set(MARKER.findall(data)) | {item for item in extra if item in data}
    return sorted(found)


def _box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body) + 8) + kind + body


def walk(data: bytes, start: int = 0, end: int | None = None, path: tuple = (), depth: int = 0):
    """Yield (path, start, body, end) for every box, going into the boxes that hold other boxes."""
    end = len(data) if end is None else end
    position = start
    while position + 8 <= end and depth < 12:
        size, kind = struct.unpack_from(">I4s", data, position)
        head = 8
        if size == 1 and position + 16 <= end:
            (size,) = struct.unpack_from(">Q", data, position + 8)
            head = 16
        elif size == 0:
            size = end - position
        if size < head or position + size > end:
            return
        here = path + (kind,)
        yield here, position, position + head, position + size
        inner = None
        if kind in CONTAINERS:
            inner = position + head
        elif kind == b"meta":
            inner = position + head + (0 if data[position + head + 4 : position + head + 8] == b"hdlr" else 4)
        elif kind == b"iinf":
            inner = position + head + (6 if data[position + head] == 0 else 8)
        elif kind in SKIP and (kind not in (b"avc1", b"hvc1", b"mp4a") or (path and path[-1] == b"stsd")):
            inner = position + head + SKIP[kind]
        if inner is not None and inner <= position + size:
            yield from walk(data, inner, position + size, here, depth + 1)
        position += size


def _grow(data: bytes, at: int, by: int, into: int | None) -> bytearray:
    """Add `by` to the size of every box that contains `at` (or ends there and is `into` or above it)."""
    out = bytearray(data)
    for _path, start, body, end in list(walk(data)):
        if body <= at < end or (end == at and into is not None and start <= into):
            (size,) = struct.unpack_from(">I", out, start)
            if size == 1:
                struct.pack_into(">Q", out, start + 8, struct.unpack_from(">Q", out, start + 8)[0] + by)
            elif size:
                struct.pack_into(">I", out, start, (size + by) & 0xFFFFFFFF)
    return out


def shift_offsets(data: bytes, at: int, by: int) -> bytes:
    """After `by` bytes were inserted at `at`, move every stored file offset at or past it."""
    out = bytearray(data)
    for path, _start, body, end in walk(data):
        kind = path[-1]
        if kind in (b"stco", b"co64") and end - body >= 8:
            wide = 8 if kind == b"co64" else 4
            for index in range(min(struct.unpack_from(">I", out, body + 4)[0], (end - body - 8) // wide)):
                spot = body + 8 + wide * index
                value = int.from_bytes(out[spot : spot + wide], "big")
                if value >= at:
                    out[spot : spot + wide] = ((value + by) % (1 << 8 * wide)).to_bytes(wide, "big")
        elif kind == b"iloc" and end - body >= 8:
            try:
                _shift_iloc(out, body, end, at, by)
            except (IndexError, OverflowError, struct.error):
                pass
    return bytes(out)


def _shift_iloc(out: bytearray, body: int, end: int, at: int, by: int) -> None:
    version = out[body]
    offset_size, length_size = out[body + 4] >> 4, out[body + 4] & 15
    base_size, index_size = out[body + 5] >> 4, out[body + 5] & 15 if version else 0
    wide = 2 if version < 2 else 4
    position = body + 6
    count = int.from_bytes(out[position : position + wide], "big")
    position += wide
    for _ in range(count):
        if position >= end:
            return
        position += wide
        method = 0
        if version:
            method = int.from_bytes(out[position : position + 2], "big") & 15
            position += 2
        position += 2
        base = int.from_bytes(out[position : position + base_size], "big") if base_size else 0
        if base_size and method == 0 and base >= at:
            out[position : position + base_size] = (base + by).to_bytes(base_size, "big")
        position += base_size
        extents = int.from_bytes(out[position : position + 2], "big")
        position += 2
        for _ in range(extents):
            if position >= end:
                return
            position += index_size
            if offset_size:
                offset = int.from_bytes(out[position : position + offset_size], "big")
                if method == 0 and not base and offset >= at:
                    out[position : position + offset_size] = (offset + by).to_bytes(offset_size, "big")
            position += offset_size + length_size


def insert(data: bytes, at: int, blob: bytes, into: int | None = None, offsets: bool = True) -> bytes:
    """Insert `blob` at `at`, correcting the sizes of the boxes around it and, if asked, the file offsets."""
    out = bytes(_grow(data, at, len(blob), into))
    out = out[:at] + blob + out[at:]
    return shift_offsets(out, at, len(blob)) if offsets else out


def mutate(data: bytes, rng: random.Random) -> tuple[bytes, str]:
    """One random change. Returns (new bytes, what was done)."""
    boxes = list(walk(data))
    if not boxes:
        return data, "nothing"
    kind = rng.choice(("header", "start", "body", "size", "type", "cut", "copy", "copy", "swap",
                       "insert", "insert", "insert", "overwrite", "overwrite", "nudge", "junk"))
    path, start, body, end = rng.choice(boxes)
    name = b"/".join(path).decode("latin-1")
    out = bytearray(data)
    if kind == "header":
        spot = rng.randrange(start, body)
        out[spot] = rng.randrange(256) if rng.random() < 0.5 else out[spot] ^ (1 << rng.randrange(8))
        return bytes(out), f"header byte of {name}"
    if kind == "start" and end > body:
        spot = rng.randrange(body, min(end, body + 12))
        out[spot] = rng.choice((0, 1, 2, 3, 0xFF, rng.randrange(256)))
        return bytes(out), f"early byte of {name}"
    if kind == "body":
        plain = [box for box in boxes if box[0][-1] != b"mdat" and box[0][-1] not in CONTAINERS and box[3] > box[2]]
        if plain:
            path, start, body, end = rng.choice(plain)
            spot = rng.randrange(body, end)
            for index in range(rng.choice((1, 1, 1, 2, 4))):
                if spot + index < end:
                    out[spot + index] = rng.randrange(256)
            return bytes(out), "bytes inside " + b"/".join(path).decode("latin-1")
    if kind == "size":
        size = end - start
        value = rng.choice((0, 1, 7, 8, 9, size - 1, size + 1, size - 4, size + 4, size + 8, size - 8, size * 2,
                            rng.randrange(1 << 32), len(data) - start, 0xFFFFFFFF))
        struct.pack_into(">I", out, start, value & 0xFFFFFFFF)
        return bytes(out), f"size of {name}"
    if kind == "type":
        if rng.random() < 0.6:
            out[start + 4 : start + 8] = rng.choice(POOL)
        else:
            out[start + 4 + rng.randrange(4)] ^= 0x20
        return bytes(out), f"type of {name}"
    if kind == "cut":
        spot = rng.randrange(start, end + 1) if rng.random() < 0.6 else rng.randrange(1, len(data))
        return data[:spot], "cut short"
    if kind == "copy":
        small = [box for box in boxes if box[3] - box[1] < 4000]
        if small:
            path, start, body, end = rng.choice(small)
            blob = data[start:end]
            mode = rng.randrange(3)
            label = "a second copy of " + b"/".join(path).decode("latin-1")
            if mode == 0:
                return data[:end] + blob + data[end:], label + ", nothing corrected"
            parents = [box for box in boxes if box[0] == path[:-1] and box[2] <= start and end <= box[3]]
            into = parents[0][1] if parents else None
            return insert(data, end, blob, into, offsets=mode == 2), label + (", sizes corrected" if mode == 1 else ", all corrected")
    if kind == "swap":
        for _ in range(20):
            path, start, body, end = rng.choice(boxes)
            after = [box for box in boxes if box[0][:-1] == path[:-1] and box[1] == end]
            if after and end - start < 100_000 and after[0][3] - after[0][1] < 100_000:
                return data[:start] + data[end : after[0][3]] + data[start:end] + data[after[0][3] :], "two boxes swapped"
    if kind == "insert":
        code = rng.choice(POOL) if rng.random() < 0.85 else bytes(rng.randrange(256) for _ in range(4))
        payload = rng.choice((INSERT, bytes(4) + INSERT, bytes(8) + INSERT, INSERT + b"\x00", bytes(rng.randrange(80)) + INSERT,
                              b"\x00\x00\x00\x01" + INSERT, bytes(4) + struct.pack(">I", 1) + _box(rng.choice(POOL), INSERT)))
        blob = _box(code, payload)
        roll = rng.random()
        holders = [box for box in boxes if box[0][-1] in CONTAINERS or box[0][-1] in (b"meta", b"stsd", b"iinf", b"iref", b"dref")]
        if roll < 0.15 or not holders:
            path, start, body, end = rng.choice([box for box in boxes if len(box[0]) == 1])
            at, into, where = rng.choice((start, end)), None, "at the top level"
        elif roll < 0.75:
            holder = rng.choice(holders)
            inside = [box[1] for box in boxes if box[0][:-1] == holder[0] and holder[2] <= box[1] and box[3] <= holder[3]]
            at, into, where = rng.choice(inside + [holder[3]]), holder[1], "inside " + b"/".join(holder[0]).decode("latin-1")
        else:
            at, into, where = end, start, "appended inside " + name
        corrected = rng.random() < 0.7
        return insert(data, at, blob, into, offsets=corrected), (
            f"a new {code!r} box {where}" + (", offsets corrected" if corrected else ", offsets left stale"))
    if kind == "overwrite":
        plain = [box for box in boxes if box[0][-1] != b"mdat" and box[0][-1] not in CONTAINERS and box[3] - box[2] >= 4]
        if plain:
            path, start, body, end = rng.choice(plain)
            count = min(len(INSERT), end - body)
            spot = rng.randrange(body, end - count + 1)
            out[spot : spot + count] = INSERT[:count]
            return bytes(out), "text over the numbers in " + b"/".join(path).decode("latin-1")
    if kind == "nudge":
        spot = rng.randrange(max(1, len(out) - 4))
        value = (struct.unpack_from(">I", out, spot)[0] + rng.choice((-9, -8, -1, 1, 8, 9, 16))) % (1 << 32)
        struct.pack_into(">I", out, spot, value)
        return bytes(out), "a number nudged"
    spot = rng.randrange(len(out))
    out[spot:spot] = struct.pack(">I4s", rng.choice((0, 1, 7, 8, 9, 16)), rng.choice((b"free", b"udta", b"junk", b"uuid")))
    return bytes(out), "a broken box header inserted"


def clean_photo(data: bytes) -> bytes | None:
    try:
        return heif.plan(data).build(data)
    except (Refuse, Damaged):
        return None


def clean_video(data: bytes) -> bytes | None:
    def read(at: int, count: int) -> bytes:
        return data[at : at + count]

    try:
        plan, _info = video.plan(read, len(data))
        return b"".join(block for _, block in plan.blocks(read))
    except (Refuse, Damaged):
        return None


def where(data: bytes, text: bytes) -> str:
    """The box a surviving string sits in."""
    at = data.find(text)
    best = "outside every box"
    for path, start, _body, end in walk(data):
        if start <= at < end:
            best = b"/".join(path).decode("latin-1")
    return best


def run(data: bytes, cleaner, planted: list[bytes], rounds: int, seed: int) -> tuple[int, int, list[tuple[int, str, str]]]:
    """Returns (files tried, files cleaned, [(round, what was done, where the text survived)])."""
    rng = random.Random(seed)
    watched = planted + [INSERT]
    tried = cleaned = 0
    failures = []
    for number in range(rounds):
        changed, steps = data, []
        for _ in range(rng.choice((1, 1, 1, 2, 2, 3))):
            changed, step = mutate(changed, rng)
            steps.append(step)
        tried += 1
        result = cleaner(changed)
        if result is None:
            continue
        cleaned += 1
        left = [item for item in watched if item in result]
        if left:
            failures.append((number, "; ".join(steps), where(result, left[0])))
    return tried, cleaned, failures


def cases(folder) -> list[tuple[str, bytes, object, list[bytes]]]:
    """(name, file bytes, cleaner, planted strings) for every format the machine can build."""
    import fixtures

    extra = fixtures.SECRETS + [b"GPS(", b"+48.8584", b"+27.7172", b"Samsung", b"2024:03:14"]
    fixtures.make_sneaky_video(folder / "s.mov")
    fixtures.make_video(folder / "c.mp4", apple=False, gps_track=True)
    found = [("mov", folder / "s.mov", clean_video), ("mp4", folder / "c.mp4", clean_video)]
    if fixtures.heic_supported():
        fixtures.make_heic(folder / "a.heic")
        found.append(("heic", folder / "a.heic", clean_photo))
    if fixtures.avif_supported():
        fixtures.make_avif(folder / "a.avif")
        found.append(("avif", folder / "a.avif", clean_photo))
    return [(name, path.read_bytes(), cleaner, markers(path.read_bytes(), extra)) for name, path, cleaner in found]


if __name__ == "__main__":
    import pathlib
    import tempfile

    sys.path.insert(0, str(pathlib.Path(__file__).parent))
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    only = sys.argv[2:]
    totals = [0, 0, 0]
    for name, data, cleaner, planted in cases(pathlib.Path(tempfile.mkdtemp())):
        if only and name not in only:
            continue
        tried, cleaned, failures = run(data, cleaner, planted, rounds, seed=20261209)
        print(f"{name}: {tried} mutated files, {cleaned} cleaned, {len(failures)} kept a planted string")
        for number, steps, place in failures[:20]:
            print(f"    round {number}: in {place} after: {steps}")
        totals = [totals[0] + tried, totals[1] + cleaned, totals[2] + len(failures)]
    print(f"total: {totals[0]} mutated files, {totals[1]} cleaned, {totals[2]} kept a planted string")
