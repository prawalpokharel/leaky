"""Strict reading and rebuilding of MP4 and MOV videos.

Only picture and sound tracks are kept, and only when every table that
describes them parses exactly. Every other track (subtitles, text, chapters,
timecode, data, hints) is left out together with its samples. See `boxfile`
for the rule the rebuild follows. Videos stored in fragments are refused.
"""

from __future__ import annotations

import struct
import sys
from array import array
from bisect import bisect_right
from dataclasses import dataclass, field

from leaky import icc, paramsets
from leaky.boxfile import (
    BLOCK, Box, Counter, Damaged, Plan, Refuse, children, fix_brands, name_of, plain_setting, uint, walk_top,
)
from leaky.heif import _av1_config, _hevc_config, _parameter_set

MAJOR_BRANDS = {
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1", b"qt  ",
    b"M4V ", b"M4A ", b"M4VH", b"M4VP", b"3gp4", b"3gp5", b"3gp6", b"3g2a", b"mmp4", b"MSNV", b"XAVC", b"f4v ",
}
BRANDS = MAJOR_BRANDS | {b"iso7", b"iso8", b"iso9", b"hvc1", b"hev1", b"mp71", b"dash", b"3gp7", b"av01", b"niko", b"CAEP"}
TOP_KNOWN = {
    b"ftyp", b"styp", b"moov", b"mdat", b"moof", b"mfra", b"meta", b"free", b"skip",
    b"wide", b"uuid", b"sidx", b"ssix", b"pnot", b"udta", b"prft",
}
FRAGMENTS = {b"moof", b"styp", b"sidx", b"ssix", b"mfra", b"prft"}
UNUSED = {b"free", b"skip", b"wide"}
VIDEO_CODECS = {
    b"avc1", b"avc3", b"hvc1", b"hev1", b"av01", b"mp4v", b"jpeg", b"mjpa",
    b"apch", b"apcn", b"apcs", b"apco", b"ap4h",
}
AUDIO_CODECS = {
    b"mp4a", b"alac", b"lpcm", b"sowt", b"twos", b"in24", b"in32", b"fl32", b"fl64",
    b"ulaw", b"alaw", b"ac-3", b"ec-3", b"samr",
}
MAX_MOOV = 256 * 1024 * 1024
MAX_SAMPLES = 2_000_000
MAX_SCALE = 0x7FFFFFFF          # ticks per second
MAX_SECONDS = 30 * 86400        # longer than any recording
ONE = 0x10000
# The eight ways a picture can be turned or mirrored. Nothing else belongs in a display matrix.
TURNS = {
    (ONE, 0, 0, ONE), (0, ONE, -ONE, 0), (-ONE, 0, 0, -ONE), (0, -ONE, ONE, 0),
    (-ONE, 0, 0, ONE), (ONE, 0, 0, -ONE), (0, ONE, ONE, 0), (0, -ONE, -ONE, 0),
}
# Formats whose samples have a frame leaky can check without decoding.
FRAMED = {
    b"avc1", b"avc3", b"hvc1", b"hev1", b"av01", b"jpeg", b"mjpa", b"apch", b"apcn", b"apcs", b"apco", b"ap4h", b"mp4a",
}
TRACK_NOTES = {
    b"text": "a text track (drones and action cameras store a GPS trail in one)",
    b"sbtl": "a subtitle track (drones and action cameras store a GPS trail in one)",
    b"subt": "a subtitle track (drones and action cameras store a GPS trail in one)",
    b"clcp": "a caption track",
    b"tmcd": "a timecode track (it can hold the time of day of the recording)",
    b"meta": "a data track that runs alongside the video "
             "(phones and action cameras use it for a moment-by-moment GPS trail)",
    b"hint": "a streaming hint track",
}


@dataclass
class Info:
    label: str = "MP4 video"
    width: int | None = None
    height: int | None = None
    kept: list[bytes] = field(default_factory=list)        # handler types of the tracks kept
    numbers: set[int] = field(default_factory=set)         # track numbers seen
    unframed: int = 0                                       # kept tracks whose samples have no checkable frame
    scale: int = 1                                          # the movie's ticks per second
    length: int = 0                                         # the movie's length in those ticks
    checks: list[tuple[bytes, int, array, array]] = field(default_factory=list)   # codec, prefix, starts, sizes
    previews: list[tuple[int, int]] = field(default_factory=list)   # first sample of each text track


def _only(found: list[Box], kind: bytes, what: str) -> Box:
    matches = [box for box in found if box.kind == kind]
    if len(matches) != 1:
        raise Refuse(f"a track in it has {'no' if not matches else 'more than one'} {what}")
    return matches[0]


def _table(blob: bytes, box: Box, entry: int, versions: tuple[int, ...] = (0,)) -> int:
    """Check a plain numeric table: version, count, then `count` entries. Returns the count."""
    if box.size < 8 or blob[box.body] not in versions or any(blob[box.body + 1 : box.body + 4]):
        raise Refuse(f'its "{name_of(box.kind)}" table is in a layout leaky has no checklist for')
    count = uint(blob, box.body + 4, 4)
    if box.size != 8 + count * entry:
        raise Refuse(f'its "{name_of(box.kind)}" table is not the size it says')
    return count


def _numbers(blob: bytes, start: int, count: int, code: str) -> array:
    values = array(code)
    values.frombytes(blob[start : start + count * values.itemsize])
    if sys.byteorder == "little":
        values.byteswap()
    return values


def _unused(blob: bytes, box: Box, base: int, out: Plan) -> None:
    out.header(box, base)
    if any(blob[box.body : box.end]):
        out.notes.append(f"{box.size} bytes of leftover data in unused space")


def _drop(box: Box, base: int, out: Plan, where: str) -> None:
    if box.kind not in (b"udta", b"meta"):       # those two are read and reported elsewhere
        out.notes.append(f'a data block named "{name_of(box.kind)}" {where} ({box.size} bytes)')
    out.drop(box, base)


def _clock(blob: bytes, box: Box, base: int, out: Plan, sizes: tuple[int, int],
           zero: list[tuple[int, int, int]], keep_times: bool, flags: int = 0,
           fixed: tuple[tuple[int, int, bytes], ...] = ()) -> None:
    """Rewrite a header box that starts with two clock values.

    `zero` lists the unused fields as (start, end, shift in the long layout).
    `fixed` lists fields that have one right value, as (start, shift, value).
    """
    if box.size < 4 or blob[box.body] not in (0, 1):
        raise Refuse("a header in it is a version leaky has no checklist for")
    version = blob[box.body]
    if box.size != sizes[version]:
        raise Refuse("a header in it is not the size it should be")
    body = bytearray(blob[box.body : box.end])
    body[1:3] = bytes(2)
    body[3] &= flags
    wide = 8 if version else 4
    if not keep_times:
        body[4 : 4 + 2 * wide] = bytes(2 * wide)
    for start, end, shift in zero:
        shift = shift if version else 0
        body[start + shift : end + shift] = bytes(end - start)
    for start, shift, value in fixed:
        shift = shift if version else 0
        body[start + shift : start + shift + len(value)] = value
    out.header(box, base)
    out.put(base + box.body, bytes(body))


def _handler(blob: bytes, box: Box, base: int, out: Plan, allowed: set[bytes]) -> None:
    out.header(box, base)
    body = bytearray(box.size)
    if blob[box.body + 4 : box.body + 8] in (b"mhlr", b"dhlr"):
        body[4:8] = blob[box.body + 4 : box.body + 8]
    if blob[box.body + 8 : box.body + 12] in allowed:
        body[8:12] = blob[box.body + 8 : box.body + 12]
    out.put(base + box.body, bytes(body))


def _span(blob: bytes, box: Box, sizes: tuple[int, int]) -> tuple[int, int]:
    """The (ticks per second, length) of a movie or media header, held to what a recording can be."""
    if box.size < 4 or blob[box.body] not in (0, 1) or box.size != sizes[blob[box.body]]:
        raise Refuse("a header in it is not the size it should be")
    long = blob[box.body] == 1
    at = box.body + (20 if long else 12)
    scale = uint(blob, at, 4)
    length = uint(blob, at + 4, 8 if long else 4)
    if not 1 <= scale <= MAX_SCALE:
        raise Refuse("a clock in it ticks at a rate no recording uses")
    if length != (1 << (64 if long else 32)) - 1 and length > scale * MAX_SECONDS:
        raise Refuse("it claims to be longer than any recording")
    return scale, length


def _matrix(blob: bytes, at: int, shifts: set[int]) -> None:
    """A display matrix may only turn or mirror the picture."""
    a, b, u, c, d, v, x, y, w = struct.unpack_from(">9i", blob, at)
    if (u, v, w) != (0, 0, 0x40000000) or (a, b, c, d) not in TURNS or x not in shifts or y not in shifts:
        raise Refuse("its rotation settings hold something other than a rotation")


def _descriptor(blob: bytes, position: int, end: int, tag: int) -> tuple[int, int]:
    """Read one MPEG-4 descriptor header. Returns (payload start, payload end)."""
    if position >= end or blob[position] != tag:
        raise Refuse("its sound settings are not in a known layout")
    position += 1
    size = 0
    for _ in range(4):
        if position >= end:
            raise Refuse("its sound settings are cut short")
        byte = blob[position]
        position += 1
        size = (size << 7) | (byte & 0x7F)
        if not byte & 0x80:
            break
    else:
        raise Refuse("its sound settings have a broken size")
    if position + size > end:
        raise Refuse("its sound settings do not add up")
    return position, position + size


_SOUND_KINDS = {1, 2, 3, 4, 5, 6, 17, 23, 29}      # the AAC family


def _esds(blob: bytes, box: Box, base: int, out: Plan, video: bool) -> None:
    """Check an MPEG-4 settings block and blank the fields that are only hints."""
    if box.size < 4 or any(blob[box.body : box.body + 4]):
        raise Refuse("its sound settings are not in a known layout")
    start, end = _descriptor(blob, box.body + 4, box.end, 3)
    if end != box.end or end - start < 3 or blob[start + 2] & 0xE0:
        raise Refuse("its sound settings are not in a known layout")
    config, config_end = _descriptor(blob, start + 3, end, 4)
    if config_end - config < 13:
        raise Refuse("its sound settings are cut short")
    kind = blob[config]
    # The byte after the format code is three fields: the stream type (6 bits: 4 is
    # picture, 5 is sound), an "upstream" flag that is always 0 in a stored file, and
    # one reserved bit. The standard sets the reserved bit to 1; Apple's writers leave
    # it at 0. Both are accepted and the bit is copied as it is.
    stream, upstream = blob[config + 1] >> 2, blob[config + 1] >> 1 & 1
    if kind not in ((0x20, 0x6C) if video else (0x40, 0x66, 0x67, 0x68, 0x69, 0x6B)) \
            or stream != (4 if video else 5) or upstream:
        raise Refuse("its sound settings are not in a known layout")
    position = config + 13
    if position < config_end:
        detail, detail_end = _descriptor(blob, position, config_end, 5)
        note = blob[detail:detail_end]
        if detail_end != config_end:
            raise Refuse("its sound settings hold more than settings")
        if video:
            if len(note) > 256 or b"\x00\x00\x01\xb2" in note or note[:3] != b"\x00\x00\x01":
                raise Refuse("its decoder settings hold extra notes where only picture settings belong")
        else:
            # object type (5 bits), sample-rate code (4), channel layout (4), then a few option bits
            first = int.from_bytes(note[:2], "big") if len(note) >= 2 else 0
            if kind != 0x40 or not 2 <= len(note) <= 10 or first >> 11 not in _SOUND_KINDS \
                    or (first >> 7) & 15 > 12 or not (first >> 3) & 15:
                raise Refuse("its sound settings hold more than settings")
    sync, sync_end = _descriptor(blob, config_end, end, 6)
    if sync_end != end or sync_end - sync != 1 or blob[sync] != 2:
        raise Refuse("its sound settings are not in a known layout")
    out.keep(base + box.start, base + box.end)
    out.put(base + start, bytes(2))                   # stream number: always 0 in a file
    out.put(base + config + 2, bytes(11))             # buffer size and bit-rate hints


def _without_notes(body: bytes) -> bytes | None:
    """An HEVC settings block with its lists of encoder notes (SEI) taken out.

    Returns None when there are none, or when the block is not laid out well
    enough to do it safely; the caller then checks the block as it is.
    """
    if len(body) < 23:
        return None
    kept, position, lists = b"", 23, 0
    for _ in range(body[22]):
        if position + 3 > len(body):
            return None
        end = position + 3
        for _ in range(int.from_bytes(body[position + 1 : position + 3], "big")):
            if end + 2 > len(body):
                return None
            end += 2 + int.from_bytes(body[end : end + 2], "big")
        if end > len(body):
            return None
        if body[position] & 0x3F not in (39, 40):
            kept += body[position:end]
            lists += 1
        position = end
    spare = len(body) - 23 - len(kept)
    if position != len(body) or spare < 8:
        return None
    return body[:22] + bytes([lists]) + kept


def _avc_config(blob: bytes, box: Box) -> int:
    """Check an H.264 decoder setup block. Returns the size of the length prefix."""
    if box.size < 7 or blob[box.body] != 1:
        raise Refuse("its decoder settings are not in a known layout")
    position = box.body + 5
    chroma = 1
    for kind, mask, most, limit in ((7, 0x1F, 4, 1024), (8, 0xFF, 16, 512), (13, 0xFF, 4, 256)):
        if kind == 13:
            if position == box.end:
                break
            position += 3
        count = uint(blob, position, 1) & mask
        position += 1
        if count > most or (not count and kind != 13):
            raise Refuse("its decoder settings hold extra notes where only picture settings belong")
        for _ in range(count):
            length = uint(blob, position, 2)
            position += 2
            if not 2 <= length <= 4096 or position + length > box.end or blob[position] & 0x9F != kind:
                raise Refuse("its decoder settings hold extra notes where only picture settings belong")
            unit = blob[position : position + length]
            plain = _parameter_set(unit, limit)[1:]
            if kind == 7:
                if unit[1:4] != blob[box.body + 1 : box.body + 4]:
                    raise Refuse("its decoder settings contradict each other")
                chroma = paramsets.avc_sps(plain)
            elif kind == 8:
                paramsets.avc_pps(plain, chroma)
            position += length
    if position != box.end:
        raise Refuse("its decoder settings have extra bytes")
    return (blob[box.body + 4] & 3) + 1


def _colour(blob: bytes, box: Box, base: int, out: Plan) -> bool:
    model = blob[box.body : box.body + 4]
    if model == b"nclx" and plain_setting(b"nclx", blob, box):
        return True
    if model == b"nclc" and box.size == 10 and all(value <= 255 for value in struct.unpack_from(">3H", blob, box.body + 4)):
        return True
    if model in (b"prof", b"rICC"):
        cleaned = icc.scrub(blob[box.body + 4 : box.end])
        if cleaned is not None:
            out.header(box, base)
            out.put(base + box.body, model + cleaned)
            return False
    raise Refuse("")


_AUDIO_FIXED = {b"dac3": 3, b"frma": 4, b"enda": 2, b"pcmC": 6}
_CONFIG = {b"avcC": (b"avc1", b"avc3"), b"hvcC": (b"hvc1", b"hev1"), b"av1C": (b"av01",)}


def _small(blob: bytes, part: Box, video: bool) -> bool:
    """True when a small settings box inside a format description holds only plausible values."""
    kind, body = part.kind, blob[part.body : part.end]
    if video:
        if kind in (b"pasp", b"clap", b"mdcv", b"clli"):
            return plain_setting(kind, blob, part)
        if kind == b"fiel":
            return len(body) == 2 and body[0] in (1, 2) and body[1] in (0, 1, 6, 9, 14)
        if kind == b"gama":
            return len(body) == 4 and ONE <= int.from_bytes(body, "big") <= 4 * ONE
        return False
    if _AUDIO_FIXED.get(kind) != len(body):
        return False
    if kind == b"frma":
        return body in AUDIO_CODECS
    if kind == b"enda":
        return body in (b"\x00\x00", b"\x00\x01")
    if kind == b"pcmC":
        return not any(body[:4]) and body[4] <= 1 and body[5] in (8, 16, 24, 32, 64)
    return True


def _entry_parts(blob: bytes, start: int, end: int, base: int, out: Plan, counter: Counter, video: bool,
                 codec: bytes, nested: bool = False) -> int:
    """The settings boxes inside one sample description. Returns the size of the length prefix, if any."""
    if end - start >= 4 and not any(blob[end - 4 : end]):
        try:
            children(blob, start, end, counter)
        except Refuse:
            end -= 4            # QuickTime ends the list with four zero bytes
    prefix = 0
    seen: set[bytes] = set()
    for part in children(blob, start, end, counter):
        kind = part.kind
        try:
            copy = True
            if kind in UNUSED:
                _unused(blob, part, base, out)
                continue
            if kind in seen:
                if kind in _CONFIG or kind in (b"esds", b"wave"):
                    raise Refuse("a track has two sets of decoder settings where one is allowed")
                raise Refuse("")
            seen.add(kind)
            if video and kind in _CONFIG:
                if codec not in _CONFIG[kind]:
                    raise Refuse("a track's decoder settings do not match its format")
                if kind == b"avcC":
                    prefix = _avc_config(blob, part)
                elif kind == b"hvcC":
                    slim = _without_notes(blob[part.body : part.end])
                    if slim is None:
                        prefix = _hevc_config(blob, part)
                    else:
                        # The encoder's own notes (x265 writes its version and settings here)
                        # are not picture settings. The block is written again without them,
                        # and the room they took becomes unused space, so nothing moves.
                        spare = part.size - len(slim)
                        fresh = (len(slim) + 8).to_bytes(4, "big") + b"hvcC" + slim
                        prefix = _hevc_config(fresh, Box(b"hvcC", 0, 8, len(fresh)))
                        out.put(base + part.start, fresh + spare.to_bytes(4, "big") + b"free")
                        out.notes.append("notes the encoder left in the decoder settings")
                        copy = False
                else:
                    _av1_config(blob, part)
            elif video and kind == b"colr":
                copy = _colour(blob, part, base, out)
            elif kind == b"esds" and codec in (b"mp4v", b"mp4a"):
                _esds(blob, part, base, out, video)
                copy = False
            elif kind == b"btrt" and part.size == 12:         # bit-rate hints: nothing needs them
                out.header(part, base)
                copy = False
            elif not video and kind == b"wave" and not nested:
                out.header(part, base)
                _entry_parts(blob, part.body, part.end, base, out, counter, False, codec, True)
                copy = False
            elif not video and kind == b"chan":
                if part.size != 16 or any(blob[part.body : part.body + 4]) or any(blob[part.body + 8 : part.end]):
                    raise Refuse("")
            elif not video and kind == b"alac" and codec == b"alac":
                depth, channels = blob[part.body + 9], blob[part.body + 13]
                if part.size != 28 or any(blob[part.body : part.body + 4]) or blob[part.body + 8] \
                        or uint(blob, part.body + 4, 4) > 65536 or depth not in (16, 20, 24, 32) or not 1 <= channels <= 8 \
                        or uint(blob, part.body + 16, 4) > 1 << 24 or uint(blob, part.body + 24, 4) > 768000:
                    raise Refuse("")
            elif not video and kind == b"mp4a":
                if part.size != 4 or any(blob[part.body : part.end]):
                    raise Refuse("")
            elif not video and kind == bytes(4):
                if part.size:
                    raise Refuse("")
            elif not _small(blob, part, video):
                raise Refuse("")
            if copy:
                out.keep(base + part.start, base + part.end)
        except Refuse as problem:
            if str(problem):
                raise
            out.notes.append(f'a settings block named "{name_of(kind)}" in a track that leaky does not know ({part.size} bytes)')
            out.drop(part, base)
    needed = [kind for kind, codecs in _CONFIG.items() if codec in codecs]
    if not nested and ((needed and needed[0] not in seen) or (codec == b"mp4v" and b"esds" not in seen)):
        raise Refuse("a track has no decoder settings")
    return prefix


def _descriptions(blob: bytes, box: Box, base: int, out: Plan, counter: Counter, video: bool,
                  sources: int) -> tuple[int, bytes, int]:
    """Check and rewrite the list of sample descriptions. Returns (how many, the format, its length prefix)."""
    if box.size < 8 or any(blob[box.body : box.body + 4]):
        raise Refuse("a track's format list is in a layout leaky has no checklist for")
    declared = uint(blob, box.body + 4, 4)
    entries = children(blob, box.body + 8, box.end, counter)
    if declared != len(entries) or not entries or len(entries) > 8:
        raise Refuse("a track's format list does not add up")
    framing: set[tuple[bytes, int]] = set()
    out.header(box, base)
    out.keep(base + box.body, base + box.body + 8)
    for entry in entries:
        if entry.kind not in (VIDEO_CODECS if video else AUDIO_CODECS):
            raise Refuse(f'it uses the format "{name_of(entry.kind)}", which leaky has no checklist for')
        fixed = 78 if video else 28
        if entry.size < fixed:
            raise Refuse("a track's format description is cut short")
        body = bytearray(blob[entry.body : entry.body + fixed])
        if not 1 <= uint(blob, entry.body + 6, 2) <= sources:
            raise Refuse("a track's format description points at a missing source")
        body[0:6] = bytes(6)
        if video:
            if body[76:78] != b"\xff\xff":
                raise Refuse("a track carries its own colour table, which leaky has no checklist for")
            if not 1 <= uint(blob, entry.body + 24, 2) <= 16384 or not 1 <= uint(blob, entry.body + 26, 2) <= 16384 \
                    or uint(blob, entry.body + 74, 2) not in (0, 1, 8, 16, 24, 32, 40):
                raise Refuse("a track's format description is not in a known layout")
            body[8:24] = bytes(16)        # version, vendor code, quality hints
            body[28:36] = b"\x00\x48\x00\x00" * 2     # the standard 72 dots per inch
            body[36:40] = bytes(4)
            body[40:42] = b"\x00\x01"                  # one frame per sample
            body[42:74] = bytes(32)       # the encoder's name
        else:
            version = uint(blob, entry.body + 8, 2)
            if version not in (0, 1, 2):
                raise Refuse("a sound track is a version leaky has no checklist for")
            body[10:16] = bytes(6)        # revision and vendor code
            fixed += (0, 16, 36)[version]
            if entry.size < fixed:
                raise Refuse("a track's format description is cut short")
            extra = blob[entry.body + 28 : entry.body + fixed]
            if version == 1 and any(value > 1 << 20 for value in struct.unpack(">4I", extra)):
                raise Refuse("a sound track's settings are not plausible")
            if version == 2:
                size, rate, channels, always, bits, _flags, packet, frames = struct.unpack(">IdIIIIII", extra)
                if size != 72 or not 1 <= rate <= 768000 or not 1 <= channels <= 64 or always != 0x7F000000 \
                        or bits > 64 or packet > 1 << 20 or frames > 1 << 20:
                    raise Refuse("a sound track's settings are not plausible")
            if uint(blob, entry.body + 16, 2) > 64 or uint(blob, entry.body + 18, 2) > 64:
                raise Refuse("a sound track's settings are not plausible")
            body[22:24] = bytes(2)        # packet size: always 0
            body += extra
        out.header(entry, base)
        out.put(base + entry.body, bytes(body))
        framing.add((entry.kind, _entry_parts(blob, entry.body + fixed, entry.end, base, out, counter, video, entry.kind)))
    if len(framing) != 1:
        raise Refuse("a track switches format part-way, which leaky has no checklist for")
    codec, prefix = framing.pop()
    return len(entries), codec, prefix


def _ranges(blob: bytes, parts: list[Box], descriptions: int | None,
            detail: tuple[array, array] | None = None) -> list[tuple[int, int]]:
    """Where a track's samples are in the file, as merged (start, end) ranges.

    With `detail`, the start and size of every single sample are appended to its two arrays.
    """
    sizes_box = _only(parts, b"stsz", "sample-size table")
    groups_box = _only(parts, b"stsc", "sample-grouping table")
    offsets = [box for box in parts if box.kind in (b"stco", b"co64")]
    if len(offsets) != 1:
        raise Refuse("a track in it has no single sample-position table")
    if sizes_box.size < 12 or any(blob[sizes_box.body : sizes_box.body + 4]):
        raise Refuse("a track's sample-size table is in a layout leaky has no checklist for")
    uniform = uint(blob, sizes_box.body + 4, 4)
    samples = uint(blob, sizes_box.body + 8, 4)
    if samples > MAX_SAMPLES:
        raise Refuse("it has more samples than leaky is willing to read")
    if sizes_box.size != 12 + (0 if uniform else 4 * samples):
        raise Refuse("a track's sample-size table is not the size it says")
    sizes = None if uniform else _numbers(blob, sizes_box.body + 12, samples, "I")
    wide = offsets[0].kind == b"co64"
    chunks = _table(blob, offsets[0], 8 if wide else 4)
    if chunks > MAX_SAMPLES:
        raise Refuse("it has more samples than leaky is willing to read")
    places = _numbers(blob, offsets[0].body + 8, chunks, "Q" if wide else "I")
    runs = _table(blob, groups_box, 12)
    table = _numbers(blob, groups_box.body + 8, runs * 3, "I")
    ranges: list[tuple[int, int]] = []
    sample = 0
    for run in range(runs):
        first, per_chunk, description = table[run * 3 : run * 3 + 3]
        last = table[run * 3 + 3] if run + 1 < runs else chunks + 1
        if first < 1 or last <= first or last > chunks + 1 or (run == 0 and first != 1) or not per_chunk:
            raise Refuse("a track's sample-grouping table does not add up")
        if descriptions is not None and not 1 <= description <= descriptions:
            raise Refuse("a track's samples point at a missing format description")
        if sample + (last - first) * per_chunk > samples:
            raise Refuse("a track's sample tables do not agree with each other")
        for chunk in range(first - 1, last - 1):
            length = uniform * per_chunk if sizes is None else sum(sizes[sample : sample + per_chunk])
            start = places[chunk]
            if detail is not None:
                at = start
                for index in range(sample, sample + per_chunk):
                    one = uniform if sizes is None else sizes[index]
                    detail[0].append(at)
                    detail[1].append(one)
                    at += one
            sample += per_chunk
            if length:
                if ranges and ranges[-1][1] == start:
                    ranges[-1] = (ranges[-1][0], start + length)
                else:
                    ranges.append((start, start + length))
    if sample != samples or (chunks and not runs):
        raise Refuse("a track's sample tables do not agree with each other")
    ranges.sort()
    for (_a, end), (start, _b) in zip(ranges, ranges[1:]):
        if end > start:
            raise Refuse("two samples in it claim the same bytes")
    return ranges


def _roll(blob: bytes, box: Box, samples: int) -> bool:
    """True for the standard pair of tables that marks where sound decoding may start."""
    if box.size < 12 or blob[box.body + 4 : box.body + 8] not in (b"roll", b"prol"):
        return False
    count = uint(blob, box.body + (12 if box.kind == b"sgpd" else 8), 4) if box.size >= 16 else -1
    if box.kind == b"sbgp":
        if any(blob[box.body : box.body + 4]) or box.size != 12 + 8 * uint(blob, box.body + 8, 4):
            return False
        table = _numbers(blob, box.body + 12, 2 * uint(blob, box.body + 8, 4), "I")
        return sum(table[0::2]) <= samples and all(index <= 1 for index in table[1::2])
    return blob[box.body : box.body + 4] == b"\x01\x00\x00\x00" and uint(blob, box.body + 8, 4) == 2 \
        and count == 1 and box.size == 18 and uint(blob, box.end - 2, 2) >= 0xFFF0


def _sample_table(blob: bytes, box: Box, base: int, out: Plan, counter: Counter, video: bool,
                  sources: int, info: Info) -> list[tuple[int, int]]:
    parts = children(blob, box.body, box.end, counter)
    out.header(box, base)
    descriptions, codec, prefix = _descriptions(
        blob, _only(parts, b"stsd", "format list"), base, out, counter, video, sources)
    detail = (array("Q"), array("I")) if codec in FRAMED else None
    ranges = _ranges(blob, parts, descriptions, detail)
    if detail is not None:
        info.checks.append((codec, prefix, detail[0], detail[1]))
    else:
        info.unframed += 1
    samples = uint(blob, _only(parts, b"stsz", "sample-size table").body + 8, 4)
    seen: set[bytes] = {b"stsd"}
    groups = [part for part in parts if part.kind in (b"sbgp", b"sgpd")]
    rolls = {part.kind for part in groups} if len(groups) == 2 and all(_roll(blob, part, samples) for part in groups) else set()
    if len(rolls) != 2:
        rolls = set()
    for part in parts:
        kind = part.kind
        if kind == b"stsd":
            continue
        if kind in UNUSED:
            _unused(blob, part, base, out)
            continue
        if kind in seen and kind in (b"stts", b"ctts", b"stss", b"stps", b"stsc", b"stsz", b"stco", b"co64"):
            raise Refuse("a track in it has the same table twice")
        seen.add(kind)
        if kind in (b"stsz", b"stsc", b"stco", b"co64"):
            pass                                    # checked in _ranges
        elif kind in (b"stts", b"ctts"):
            count = _table(blob, part, 8, (0, 1) if kind == b"ctts" else (0,))
            table = _numbers(blob, part.body + 8, count * 2, "I")
            if sum(table[0::2]) != samples:
                raise Refuse("a track's timing table does not match its samples")
        elif kind in (b"stss", b"stps"):
            count = _table(blob, part, 4)
            table = _numbers(blob, part.body + 8, count, "I")
            if any(b <= a for a, b in zip(table, table[1:])) or (count and (table[0] < 1 or table[-1] > samples)):
                raise Refuse("a track's key-frame table does not match its samples")
        elif kind == b"sbgp" and _roll(blob, part, samples) and b"sbgp" in rolls:
            pass
        elif kind == b"sgpd" and _roll(blob, part, samples) and b"sgpd" in rolls:
            pass
        else:
            _drop(part, base, out, "inside a track")
            continue
        out.keep(base + part.start, base + part.end)
    if b"stts" not in seen:
        raise Refuse("a track in it has no timing table")
    return ranges


def _sources(blob: bytes, box: Box, base: int, out: Plan, counter: Counter) -> int:
    """The "where is the media" box. Returns how many sources it lists."""
    out.header(box, base)
    count = 0
    for part in children(blob, box.body, box.end, counter):
        if part.kind in UNUSED:
            _unused(blob, part, base, out)
            continue
        if part.kind != b"dref" or count:
            _drop(part, base, out, "inside a track")
            continue
        if part.size < 8 or any(blob[part.body : part.body + 4]):
            raise Refuse("a track's source list is in a layout leaky has no checklist for")
        entries = children(blob, part.body + 8, part.end, counter)
        if uint(blob, part.body + 4, 4) != len(entries) or not entries:
            raise Refuse("a track's source list does not add up")
        out.header(part, base)
        out.keep(base + part.body, base + part.body + 8)
        for entry in entries:
            if entry.kind not in (b"url ", b"alis", b"urn ") or entry.size < 4:
                raise Refuse("a track's source list holds something leaky has no checklist for")
            if not blob[entry.body + 3] & 1:
                raise Refuse("its picture or sound is stored in another file")
            if any(blob[entry.body + 4 : entry.end]):
                out.notes.append("a stored file name or path")
            out.header(entry, base)
            out.put(base + entry.body, b"\x00\x00\x00\x01")
        count = len(entries)
    if not count:
        raise Refuse("a track in it does not say where its media is")
    return count


def _track(blob: bytes, trak: Box, base: int, out: Plan, counter: Counter, keep_times: bool,
           info: Info) -> tuple[list[tuple[int, int]], bool]:
    """Plan one track. Returns (its sample ranges, True if the track is kept)."""
    parts = children(blob, trak.body, trak.end, counter)
    media = _only(parts, b"mdia", "media description")
    inside = children(blob, media.body, media.end, counter)
    handler = _only(inside, b"hdlr", "type")
    if handler.size < 24:
        raise Refuse("a track's type is cut short")
    kind = blob[handler.body + 8 : handler.body + 12]
    details = _only(inside, b"minf", "media description")
    detail_parts = children(blob, details.body, details.end, counter)
    if kind not in (b"vide", b"soun"):
        out.notes.append(TRACK_NOTES.get(kind, f'a track of type "{name_of(kind)}" that is neither picture nor sound'))
        out.drop(trak, base)
        try:
            table = _only(detail_parts, b"stbl", "sample table")
            ranges = _ranges(blob, children(blob, table.body, table.end, Counter()), None)
        except Refuse:
            ranges = []
        if ranges and kind in (b"text", b"sbtl", b"subt"):
            info.previews.append(ranges[0])
        return ranges, False

    video = kind == b"vide"
    info.kept.append(kind)
    out.header(trak, base)
    span = _span(blob, _only(inside, b"mdhd", "clock"), (24, 36))
    _only(parts, b"tkhd", "header")
    for part in parts:
        if part.kind == b"tkhd":
            _clock(blob, part, base, out, (84, 96), [(16, 20, 8), (24, 32, 12), (38, 40, 12)], keep_times, 0x0F)
            long = blob[part.body] == 1
            number = uint(blob, part.body + (20 if long else 12), 4)
            length = uint(blob, part.body + (28 if long else 20), 8 if long else 4)
            layer, group, volume = struct.unpack_from(">hHH", blob, part.end - 52)
            if not 1 <= number <= 0xFFFF or number in info.numbers:
                raise Refuse("its tracks are numbered in a way no recorder numbers them")
            info.numbers.add(number)
            if length != (1 << (64 if long else 32)) - 1 and length > max(info.length, info.scale * MAX_SECONDS):
                raise Refuse("a track claims to be longer than any recording")
            if not -64 <= layer <= 64 or group > 255 or volume not in (0, 0x0100):
                raise Refuse("a track's header is not in a known layout")
            wide, high = struct.unpack_from(">ii", blob, part.end - 8)
            if not 0 <= wide <= 16384 * ONE or not 0 <= high <= 16384 * ONE or (not video and (wide or high)):
                raise Refuse("a track's picture size is not plausible")
            _matrix(blob, part.end - 44, {0, wide, high})
            width, height = wide >> 16, high >> 16
            if video and width and height and (info.width or 0) < width:
                info.width, info.height = width, height
        elif part.kind == b"edts":
            out.header(part, base)
            lists = 0
            for edit in children(blob, part.body, part.end, counter):
                if edit.kind == b"elst":
                    # each entry: how long to play, from where in the track, at normal speed
                    lists += 1
                    long = edit.size >= 8 and blob[edit.body] == 1
                    count = uint(blob, edit.body + 4, 4) if edit.size >= 8 else 99
                    step = 20 if long else 12
                    if lists > 1 or blob[edit.body] > 1 or any(blob[edit.body + 1 : edit.body + 4]) \
                            or not 1 <= count <= 8 or edit.size != 8 + count * step:
                        raise Refuse("a track's edit list is not in a known layout")
                    for at in range(edit.body + 8, edit.end, step):
                        play = uint(blob, at, 8 if long else 4)
                        begin = int.from_bytes(blob[at + step - 4 - (8 if long else 4) : at + step - 4], "big", signed=True)
                        if play > max(info.length, info.scale * MAX_SECONDS) or not -1 <= begin <= span[1] \
                                or blob[at + step - 4 : at + step] != b"\x00\x01\x00\x00":
                            raise Refuse("a track's edit list holds values no recording has")
                    out.keep(base + edit.start, base + edit.end)
                    continue
                if edit.kind in UNUSED:
                    _unused(blob, edit, base, out)
                else:
                    _drop(edit, base, out, "inside a track")
        elif part.kind == b"mdia":
            pass
        elif part.kind in UNUSED:
            _unused(blob, part, base, out)
        else:
            _drop(part, base, out, "inside a track")

    out.header(media, base)
    _only(inside, b"mdhd", "clock")
    for part in inside:
        if part.kind == b"mdhd":
            _clock(blob, part, base, out, (24, 36), [(22, 24, 12)], keep_times)
        elif part.kind == b"hdlr":
            _handler(blob, part, base, out, {b"vide", b"soun"})
        elif part.kind == b"minf":
            pass
        elif part.kind in UNUSED:
            _unused(blob, part, base, out)
        else:
            _drop(part, base, out, "inside a track")

    out.header(details, base)
    sources = _sources(blob, _only(detail_parts, b"dinf", "source list"), base, out, counter)
    table = _only(detail_parts, b"stbl", "sample table")
    ranges = _sample_table(blob, table, base, out, counter, video, sources, info)
    seen: set[bytes] = set()
    for part in detail_parts:
        if part.kind in (b"dinf", b"stbl"):
            continue
        if part.kind in UNUSED:
            _unused(blob, part, base, out)
        elif part.kind == b"vmhd" and video and part.size == 12 and b"head" not in seen:
            seen.add(b"head")
            out.header(part, base)
            out.put(base + part.body, bytes([0, 0, 0, 1]) + bytes(8))
        elif part.kind == b"smhd" and not video and part.size == 8 and b"head" not in seen:
            seen.add(b"head")
            out.header(part, base)
            out.put(base + part.body, bytes(8))
        elif part.kind == b"hdlr" and part.size >= 24 and b"hdlr" not in seen:
            seen.add(b"hdlr")
            _handler(blob, part, base, out, {b"alis", b"url "})
        else:
            _drop(part, base, out, "inside a track")
    return ranges, True


def plan(read, size: int, keep_times: bool = False) -> tuple[Plan, Info]:
    """Work out the cleaned version of a video. Raises Refuse or Damaged."""
    counter = Counter()
    out = Plan()
    info = Info()
    top, out.size = walk_top(read, size, TOP_KNOWN, counter)
    kinds = [box.kind for box in top]
    if b"moov" not in kinds:
        raise Damaged("it is missing the index of its contents")
    if set(kinds) & FRAGMENTS:
        raise Refuse("it is stored in fragments (a streaming layout), which leaky cannot clean")
    if kinds.count(b"moov") != 1:
        raise Refuse("it has two indexes where one is allowed")
    if kinds[0] != b"ftyp" or top[0].size > 4096:
        raise Refuse("it does not start with a file-type header")
    if out.size < size:
        out.notes.append(f"{size - out.size} bytes of extra data after the video ends")
    payloads: list[Box] = []
    index = None
    for box in top:
        if box.kind == b"ftyp":
            blob = read(box.start, box.end - box.start)
            if blob[box.body - box.start : box.body - box.start + 4] not in MAJOR_BRANDS:
                raise Refuse("it is a kind of video file leaky has no checklist for")
            if blob[box.body - box.start : box.body - box.start + 4] == b"qt  ":
                info.label = "QuickTime video (MOV)"
            fix_brands(blob, Box(box.kind, 0, box.body - box.start, len(blob)), out, BRANDS, box.start)
        elif box.kind == b"moov":
            index = box
        elif box.kind == b"mdat":
            out.header(box)
            payloads.append(box)
        elif box.kind in UNUSED:
            out.header(box)
        else:
            _drop(box, 0, out, "outside the video")
    if index.end - index.start > MAX_MOOV:
        raise Refuse("its index is larger than leaky is willing to read")
    blob = read(index.start, index.end - index.start)
    if len(blob) != index.end - index.start:
        raise Damaged("it stops before the end of its contents")
    base = index.start
    moov = Box(b"moov", 0, index.body - index.start, len(blob))
    out.header(moov, base)
    parts = children(blob, moov.body, moov.end, counter)
    main = _only(parts, b"mvhd", "main header")
    info.scale, info.length = _span(blob, main, (100, 112))
    _matrix(blob, main.end - 64, {0})
    kept: list[tuple[int, int]] = []
    dropped: list[tuple[int, int]] = []
    for part in parts:
        if part.kind == b"mvhd":
            pass
        elif part.kind == b"trak":
            ranges, keep = _track(blob, part, base, out, counter, keep_times, info)
            (kept if keep else dropped).extend(ranges)
        elif part.kind == b"mvex":
            raise Refuse("it is stored in fragments (a streaming layout), which leaky cannot clean")
        elif part.kind in UNUSED:
            _unused(blob, part, base, out)
        else:
            _drop(part, base, out, "in the video's index")
    if not info.kept:
        raise Refuse("it has no picture or sound track")
    _clock(blob, main, base, out, (100, 112), [(26, 36, 12), (72, 96, 12)], keep_times, 0, (
        (20, 12, b"\x00\x01\x00\x00"),                     # normal speed
        (24, 12, b"\x01\x00"),                              # full volume
        (96, 12, struct.pack(">I", max(info.numbers) + 1)),  # the next free track number
    ))

    kept.sort()
    merged: list[tuple[int, int]] = []
    for start, end in kept:
        if merged and start < merged[-1][1]:
            raise Refuse("two tracks in it claim the same bytes")
        if merged and start == merged[-1][1]:
            merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    starts = [start for start, _ in merged]
    for start, end in dropped:
        at = bisect_right(starts, start)
        if (at and merged[at - 1][1] > start) or (at < len(merged) and merged[at][0] < end):
            raise Refuse("a track that would be kept shares bytes with one that would be removed")
    payloads.sort(key=lambda box: box.body)
    edges = [box.body for box in payloads]
    for start, end in merged:
        at = bisect_right(edges, start) - 1
        if at < 0 or end > payloads[at].end:
            if end > out.size:
                raise Damaged("it stops before the end of the video")
            raise Refuse("a track points at bytes that are not picture or sound data")
        out.keep(start, end)

    # Every byte of the media data should belong to exactly one track, or be zero. Tables
    # that are slightly off would otherwise make "sound" out of a subtitle's bytes. Loose
    # bytes are tolerated (and left out) only when every kept sample can be checked.
    claims = sorted(merged + dropped)
    starts = [start for start, _ in claims]
    loose = 0
    for box in payloads:
        at = bisect_right(starts, box.body) - 1
        mine = [claim for claim in claims[max(at, 0):bisect_right(starts, box.end)] if claim[1] > box.body and claim[0] < box.end]
        if not mine:
            if box.size:
                out.notes.append(f"a block of media data that no track uses ({box.size} bytes)")
            out.put(box.start + 4, b"free")
            continue
        position = box.body
        for start, end in mine + [(box.end, box.end)]:
            loose += _stray(read, position, min(start, box.end))
            position = max(position, end)
    if loose:
        if info.unframed:
            raise Refuse("its media data holds bytes that belong to no track")
        out.notes.append(f"{loose} bytes in the media data that belong to no track")
    for codec, prefix, places, sizes in info.checks:
        if codec != b"mp4a" or loose:
            _framed(read, codec, prefix, places, sizes)
    return out, info


def _stray(read, start: int, end: int) -> int:
    """How many non-zero bytes there are in a stretch no track claims."""
    count = 0
    while start < end:
        stop = min(end, start + BLOCK)
        piece = read(start, stop - start)
        if len(piece) != stop - start:
            raise Damaged("it stops before the end of the video")
        count += len(piece) - piece.count(0)
        start = stop
    return count


def _framed(read, codec: bytes, prefix: int, starts: array, sizes: array) -> None:
    """Check that every picture sample has the frame its format requires.

    This reads a few bytes per sample, not the picture itself. It catches
    tables that point at the wrong place, not data hidden inside a picture.
    """
    wrong = Refuse("a picture track points at bytes that are not pictures")
    for start, size in zip(starts, sizes):
        if not size:
            continue
        end = start + size
        if codec == b"mp4a":
            # an AAC frame opens with a mono, stereo or filler element
            first = read(start, 1)
            if not first or not (first[0] & 0xFE in (0x00, 0x20) or first[0] & 0xE0 == 0xC0):
                raise Refuse("a sound track points at bytes that are not sound")
        elif codec in (b"jpeg", b"mjpa"):
            if size < 4 or read(start, 2) != b"\xff\xd8":
                raise wrong
        elif codec[:2] == b"ap":
            if size < 8 or read(start + 4, 4) != b"icpf":
                raise wrong
        elif codec == b"av01":
            position = start
            while position < end:
                head = read(position, 11)
                if not head or head[0] & 0x81 or not head[0] & 0x02:
                    raise wrong
                at = 2 if head[0] & 0x04 else 1
                length = 0
                for index in range(8):
                    if at >= len(head):
                        raise wrong
                    length |= (head[at] & 0x7F) << (7 * index)
                    at += 1
                    if not head[at - 1] & 0x80:
                        break
                else:
                    raise wrong
                position += at + length
            if position != end:
                raise wrong
        else:
            hevc = codec in (b"hvc1", b"hev1")
            least = 2 if hevc else 1
            position = start
            while position < end:
                head = read(position, prefix + least)
                length = int.from_bytes(head[:prefix], "big")
                if len(head) != prefix + least or length < least or position + prefix + length > end or head[prefix] & 0x80:
                    raise wrong
                if hevc and (head[prefix] >> 1 > 40 or not head[prefix + 1] & 7):
                    raise wrong
                if not hevc and not 1 <= head[prefix] & 31 <= 23:
                    raise wrong
                position += prefix + length
