"""HEIC/HEIF/AVIF photos and MP4/MOV videos. Both use the same box layout.

Cleaning never moves a byte. Each thing to remove is overwritten where it
sits, with blanks of the same length, so every offset in the file is still
right and the picture or video data is untouched. Data after the last box is
cut off.

Reading builds a "plan": the list of overwrites that cleaning will apply.
Only boxes on the allow-lists below are left alone. Every other box is
blanked, whether leaky knows what it is or not.
"""

from __future__ import annotations

import os
import re
import struct
from collections.abc import Iterator

from leaky import heif, icc, video
from leaky.boxfile import Damaged, Refuse
from leaky.errors import LeakyError
from leaky.raw import Raw

HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis"}
MAC_EPOCH = 2082844800  # seconds between 1904 and 1970
EMPTY_XMP = (
    b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
    b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta>'
)

# Box types that may start a file. A broken box of one of these types means
# the file was cut short. Anything else after the last good box is extra data.
_TOP_KNOWN = {
    b"ftyp", b"styp", b"moov", b"mdat", b"moof", b"mfra", b"meta", b"free", b"skip",
    b"wide", b"uuid", b"sidx", b"ssix", b"pnot", b"udta", b"prft",
}
_TOP_KEEP = {b"ftyp", b"styp", b"moov", b"mdat", b"moof", b"mfra", b"meta", b"sidx", b"ssix", b"prft"}
_UNUSED = {b"free", b"skip", b"wide"}
_MOOV_KEEP = {b"mvhd", b"trak", b"mvex", b"iods"}
_TRAK_KEEP = {b"tkhd", b"edts", b"mdia", b"tref", b"tapt", b"load"}
_MDIA_KEEP = {b"mdhd", b"hdlr", b"minf", b"elng"}
_MINF_KEEP = {b"vmhd", b"smhd", b"hmhd", b"nmhd", b"sthd", b"gmhd", b"dinf", b"stbl", b"hdlr"}
_MOOF_KEEP = {b"mfhd", b"traf"}
_META_KEEP = {b"hdlr", b"pitm", b"iloc", b"iinf", b"iref", b"iprp", b"idat", b"dinf", b"grpl"}

# Labels that encoders write by default. They are blanked like any other, but
# they say nothing about the person, so they are not counted as a finding.
_STOCK_LABELS = {
    "", "videohandler", "soundhandler", "datahandler", "subtitlehandler", "metadatahandler",
    "core media video", "core media audio", "core media data handler", "core media metadata",
    "core media time code", "core media text", "core media closed caption",
    "apple video media handler", "apple sound media handler", "apple alias data handler",
    "iso media file produced by google inc.", "gpac iso video handler", "gpac iso audio handler",
    "mainconcept video media handler", "pict", "h.264", "hevc", "avc coding", "jpeg", "h.265",
    "mp4a", "url", "alis", "libheif", "apple prores 422", "photo - jpeg",
}

Patch = tuple[int, object, str]      # offset, bytes (or a count of zero bytes), kind


def boxes(data: bytes, start: int, end: int) -> Iterator[tuple[bytes, int, int, int]]:
    """Yield (type, box start, payload start, box end)."""
    position = start
    while position + 8 <= end:
        size, kind = struct.unpack_from(">I4s", data, position)
        header = 8
        if size == 1:
            if position + 16 > end:
                return
            (size,) = struct.unpack_from(">Q", data, position + 8)
            header = 16
        elif size == 0:
            size = end - position
        if size < header or position + size > end:
            return
        yield kind, position, position + header, position + size
        position += size


def _cstring(data: bytes, position: int, end: int) -> tuple[bytes, int]:
    stop = data.find(b"\x00", position, end)
    if stop < 0:
        return data[position:end], end
    return data[position:stop], stop + 1


def _uint(data: bytes, position: int, size: int) -> int:
    return int.from_bytes(data[position : position + size], "big") if size else 0


def _text(value: bytes) -> str:
    text = value.decode("utf-8", "replace").strip("\x00 \n")
    return "".join(ch for ch in text if ch.isprintable())


def _label(value: bytes) -> str:
    """A handler or encoder name. QuickTime puts a length byte in front."""
    if value and value[0] == len(value) - 1:
        value = value[1:]
    elif value and value[0] < len(value) and value[0] and not 32 <= value[0] < 127:
        value = value[1 : 1 + value[0]]
    return _text(value)


def _kind(kind: bytes) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in kind.decode("latin-1"))


def _blank(raw: Raw, offset: int, start: int, body: int, end: int) -> None:
    """Plan to turn a box into unused space."""
    raw.plan.append((offset + start + 4, b"free", "block"))
    if end > body:
        raw.plan.append((offset + body, end - body, "block"))


def _unused(data: bytes, offset: int, start: int, body: int, end: int, raw: Raw) -> None:
    if any(data[body:end]):
        raw.extras.append(f"{end - body} bytes of leftover data in unused space")
        raw.plan.append((offset + body, end - body, "block"))


# ---------------------------------------------------------------- top level

def _walk_top(read, size: int) -> tuple[list[tuple[bytes, int, int, int]], int, str]:
    """List the top-level boxes. Returns (boxes, end of the last good box, problem)."""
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
            if kind in _TOP_KNOWN and length >= head:
                return found, position, "it stops before the end of its contents"
            break
        found.append((kind, position, position + head, position + length))
        position += length
        if len(found) > 200_000:        # more parts than any real file has
            break
    return found, position, ""


# ------------------------------------------------------------- HEIC / AVIF

def _heif_scan(data: bytes) -> tuple[Raw, list[list[tuple[int, int]]], list[list[tuple[int, int]]]]:
    """Read a HEIC or AVIF. Returns (raw, exif item extents, xmp item extents)."""
    label = "AVIF photo" if data[8:12] in (b"avif", b"avis") else "HEIC photo"
    raw = Raw("heif", label)
    exif_items: list[list[tuple[int, int]]] = []
    xmp_items: list[list[tuple[int, int]]] = []
    top, good_end, raw.damaged = _walk_top(lambda at, count: data[at : at + count], len(data))
    raw.end = good_end
    meta = next((box for box in top if box[0] == b"meta"), None)
    if not raw.damaged and (meta is None or not top or top[0][0] != b"ftyp"):
        raw.damaged = "it is missing the index of its contents"
    if raw.damaged:
        return raw, exif_items, xmp_items
    if good_end < len(data):
        raw.extras.append(f"{len(data) - good_end} bytes of extra data after the picture ends")
    for kind, start, body, end in top:
        if kind in _UNUSED:
            _unused(data, 0, start, body, end, raw)
        elif kind == b"moov":
            _moov(data[body:end], body, raw)
        elif kind not in _TOP_KEEP:
            raw.extras.append(f'a data block named "{_kind(kind)}" that a picture does not need ({end - body} bytes)')
            _blank(raw, 0, start, body, end)

    children: dict[bytes, tuple[int, int, int]] = {}
    for kind, start, body, end in boxes(data, meta[2] + 4, meta[3]):
        if kind in _UNUSED:
            _unused(data, 0, start, body, end, raw)
        elif kind not in _META_KEEP:
            raw.extras.append(f'a data block named "{_kind(kind)}" that a picture does not need ({end - body} bytes)')
            _blank(raw, 0, start, body, end)
        else:
            children.setdefault(kind, (start, body, end))
    if b"hdlr" in children:
        _, body, end = children[b"hdlr"]
        name = _label(data[body + 24 : end])
        if any(data[body + 24 : end]):
            raw.plan.append((body + 24, end - body - 24, "block"))
            if name.lower() not in _STOCK_LABELS:
                raw.text.append(("Label", name))

    kinds: dict[int, str] = {}
    if b"iinf" in children:
        _, body, end = children[b"iinf"]
        skip = 6 if data[body] == 0 else 8
        for kind, _start, entry, entry_end in boxes(data, body + skip, end):
            if kind != b"infe":
                continue
            version = data[entry]
            if version < 2:
                continue
            id_size = 2 if version == 2 else 4
            item = _uint(data, entry + 4, id_size)
            item_type = data[entry + 4 + id_size + 2 : entry + 4 + id_size + 6]
            name_at = entry + 4 + id_size + 6
            name, after = _cstring(data, name_at, entry_end)
            if name.strip():
                raw.plan.append((name_at, b" " * len(name), "block"))
                if _text(name).lower() not in _STOCK_LABELS:
                    raw.text.append(("Item label", _text(name)))
            if item_type == b"Exif":
                kinds[item] = "exif"
            elif item_type == b"mime":
                content, _ = _cstring(data, after, entry_end)
                kinds[item] = "xmp" if (b"xml" in content or b"rdf" in content) else "other"
            elif item_type == b"uri ":
                kinds[item] = "other"
    idat = children.get(b"idat")
    if b"iloc" in children:
        _, body, end = children[b"iloc"]
        version = data[body]
        offset_size, length_size = data[body + 4] >> 4, data[body + 4] & 15
        base_size, index_size = data[body + 5] >> 4, data[body + 5] & 15
        if version not in (1, 2):
            index_size = 0
        position = body + 6
        count_size = 2 if version < 2 else 4
        count = _uint(data, position, count_size)
        position += count_size
        for _ in range(count):
            if position + 8 > end:
                raw.damaged = "its index of contents is cut short"
                break
            item = _uint(data, position, count_size)
            position += count_size
            method = 0
            if version in (1, 2):
                method = _uint(data, position, 2) & 15
                position += 2
            position += 2
            base = _uint(data, position, base_size)
            position += base_size
            extent_count = _uint(data, position, 2)
            position += 2
            extents = []
            for _ in range(extent_count):
                position += index_size
                offset = _uint(data, position, offset_size)
                position += offset_size
                length = _uint(data, position, length_size)
                position += length_size
                extents.append((base + offset, length))
            kind = kinds.get(item, "picture")
            if method == 1 and idat:
                extents = [(idat[1] + offset, length) for offset, length in extents]
            elif method != 0:
                if kind != "picture":
                    raw.blocked.append("metadata stored in a layout leaky does not know")
                continue
            fixed = []
            for offset, length in extents:
                if length == 0:
                    length = good_end - offset
                if offset < 0 or length < 0 or offset + length > good_end:
                    raw.damaged = "part of it points outside the file"
                    break
                fixed.append((offset, length))
            if raw.damaged:
                break
            if kind == "exif":
                exif_items.append(fixed)
            elif kind == "xmp":
                xmp_items.append(fixed)
            elif kind == "other":
                total = sum(length for _, length in fixed)
                if any(any(data[a : a + n]) for a, n in fixed):
                    raw.extras.append(f"an extra data item ({total} bytes)")
                    raw.plan.extend((a, n, "block") for a, n in fixed)
    elif kinds:
        raw.damaged = "it is missing the index of its contents"

    if b"iprp" in children:
        _, body, end = children[b"iprp"]
        for kind, _s, inner, inner_end in boxes(data, body, end):
            if kind != b"ipco":
                continue
            for prop, prop_start, prop_body, prop_end in boxes(data, inner, inner_end):
                if prop == b"ispe" and prop_end - prop_body >= 12:
                    width, height = struct.unpack_from(">II", data, prop_body + 4)
                    if raw.width is None or width * height > raw.width * (raw.height or 0):
                        raw.width, raw.height = width, height
                elif prop == b"colr" and data[prop_body : prop_body + 4] in (b"prof", b"rICC"):
                    profile = data[prop_body + 4 : prop_end]
                    raw.icc.append(profile)
                    cleaned = icc.scrub(profile)
                    if cleaned is None:
                        _blank(raw, 0, prop_start, prop_body, prop_end)
                    elif cleaned != profile:
                        raw.plan.append((prop_body + 4, cleaned, "block"))
                elif prop == b"udes":
                    raw.extras.append("a typed-in title, description or tags")
                    _blank(raw, 0, prop_start, prop_body, prop_end)
                elif prop in _UNUSED:
                    _unused(data, 0, prop_start, prop_body, prop_end, raw)

    for extents in exif_items:
        blob = b"".join(data[offset : offset + length] for offset, length in extents)
        if len(blob) >= 4:
            (skip,) = struct.unpack_from(">I", blob)
            raw.exif.append(blob[4 + skip :] if 4 + skip < len(blob) else b"")
    for extents in xmp_items:
        raw.xmp.append(b"".join(data[offset : offset + length] for offset, length in extents))
    return raw, exif_items, xmp_items


def read_heif(data: bytes) -> Raw:
    """Read a HEIC or AVIF. The loose reader finds what there is to show, the
    strict one (`heif.plan`) decides whether the file can be vouched for."""
    raw = _heif_scan(data)[0]
    raw.plan = []
    raw.extras = []
    raw.text = []
    if raw.damaged:
        return raw
    try:
        strict = heif.plan(data)
    except Damaged as problem:
        raw.damaged = str(problem)
        return raw
    except Refuse as problem:
        raw.unsure = str(problem)
        return raw
    raw.extras = list(dict.fromkeys(strict.notes))
    raw.text = strict.text
    found = raw.extras or raw.text or raw.xmp or any(raw.exif)
    if not found and strict.changes(lambda at, count: data[at : at + count], len(data)):
        raw.extras.append("bytes outside the picture data that a cleaned copy would not contain")
    return raw


def clean_heif(data: bytes, new_exif: bytes | None) -> bytes:
    try:
        return heif.plan(data, new_exif).build(data)
    except Damaged as problem:
        raise LeakyError(f"This photo is damaged: {problem}.") from None
    except Refuse as problem:
        raise LeakyError(f"leaky cannot vouch for this photo: {problem}.") from None


# ------------------------------------------------------------------- video

_ISO6709 = re.compile(r"([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?")


def _ilst(data: bytes, start: int, end: int, keys: list[str], raw: Raw) -> None:
    for kind, _s, body, box_end in boxes(data, start, end):
        index = struct.unpack(">I", kind)[0]
        if keys and 1 <= index <= len(keys):
            name = keys[index - 1]
        else:
            name = kind.decode("latin-1")
        for inner, _is, inner_body, inner_end in boxes(data, body, box_end):
            if inner != b"data" or inner_end - inner_body < 8:
                continue
            (code,) = struct.unpack_from(">I", data, inner_body)
            value = data[inner_body + 8 : inner_end]
            if code in (1, 2):
                shown = _text(value)
            elif code == 23 and len(value) == 4:
                shown = f"{struct.unpack('>f', value)[0]:g}"
            elif code in (13, 14, 27):
                shown = f"a picture ({len(value)} bytes)"
            else:
                shown = f"{len(value)} bytes of data"
            if shown:
                raw.text.append((name, shown))


def _meta(data: bytes, body: int, end: int, raw: Raw) -> None:
    before = len(raw.text)
    if data[body + 4 : body + 8] not in (b"hdlr", b"keys", b"ilst", b"mhdr"):
        body += 4      # MP4 puts a 4-byte version in front, QuickTime does not
    keys: list[str] = []
    children = list(boxes(data, body, end))
    for kind, _s, inner, inner_end in children:
        if kind == b"keys" and inner_end - inner >= 8:
            (count,) = struct.unpack_from(">I", data, inner + 4)
            position = inner + 8
            for _ in range(min(count, 10000)):
                if position + 8 > inner_end:
                    break
                (size,) = struct.unpack_from(">I", data, position)
                if size < 8:
                    break
                keys.append(_text(data[position + 8 : position + size]))
                position += size
    for kind, _s, inner, inner_end in children:
        if kind == b"ilst":
            _ilst(data, inner, inner_end, keys, raw)
    if len(raw.text) == before and any(data[body:end]):
        raw.text.append(("tag block", f"{end - body} bytes of data"))


def _udta(data: bytes, body: int, end: int, raw: Raw) -> None:
    before = len(raw.text)
    for kind, _s, inner, inner_end in boxes(data, body, end):
        size = inner_end - inner
        if kind == b"meta":
            _meta(data, inner, inner_end, raw)
        elif kind[:1] == b"\xa9" and size >= 4:
            (length,) = struct.unpack_from(">H", data, inner)
            if 4 + length <= size:
                value = _text(data[inner + 4 : inner + 4 + length])
            else:
                value = _text(data[inner:inner_end])
            raw.text.append((kind.decode("latin-1"), value or f"{size} bytes of data"))
        elif kind == b"loci" and size >= 20:
            _name, position = _cstring(data, inner + 6, inner_end)
            position += 1
            if position + 12 <= inner_end:
                lon, lat, alt = struct.unpack_from(">iii", data, position)
                raw.text.append(("loci", f"{lat / 65536:+.5f}{lon / 65536:+.5f}{alt / 65536:+.1f}/"))
        elif kind == b"name" and size:
            raw.text.append(("Track name", _text(data[inner:inner_end]) or f"{size} bytes of data"))
        elif kind not in _UNUSED or any(data[inner:inner_end]):
            raw.text.append((f"user-data block {_kind(kind)!r}", f"{size} bytes of data"))
    if len(raw.text) == before and any(data[body:end]):
        raw.text.append(("user-data block", f"{end - body} bytes of data"))


def _times(data: bytes, body: int, offset: int, raw: Raw) -> None:
    """Record the creation/modification clocks of a header box and how to zero them."""
    width = 8 if data[body] == 1 else 4
    for index in range(2):
        position = body + 4 + index * width
        value = _uint(data, position, width)
        if value:
            raw.times.append(value - MAC_EPOCH)
            raw.plan.append((offset + position, b"\x00" * width, "time"))


def _handler(data: bytes, body: int, end: int, offset: int, raw: Raw) -> bytes:
    """Blank a handler's free-text name. Returns the handler type."""
    if end - body > 24 and any(data[body + 24 : end]):
        name = _label(data[body + 24 : end])
        raw.plan.append((offset + body + 24, end - body - 24, "block"))
        if name.lower() not in _STOCK_LABELS:
            raw.text.append(("Track label", name))
    return data[body + 8 : body + 12]


def _stbl(data: bytes, body: int, end: int, offset: int, raw: Raw, handler: bytes) -> None:
    for kind, _s, inner, inner_end in boxes(data, body, end):
        if kind == b"stsd" and handler == b"vide":
            # each video sample entry holds a 32-byte encoder name
            position = inner + 8
            while position + 86 <= inner_end:
                (size,) = struct.unpack_from(">I", data, position)
                if size < 86 or position + size > inner_end:
                    break
                if any(data[position + 20 : position + 24]):       # four-letter code of the encoder's maker
                    raw.plan.append((offset + position + 20, 4, "block"))
                name_at = position + 50
                if any(data[name_at : name_at + 32]):
                    name = _label(data[name_at : name_at + 32])
                    raw.plan.append((offset + name_at, 32, "block"))
                    if name.lower() not in _STOCK_LABELS:
                        raw.text.append(("encoder", name))
                position += size
        elif kind in (b"stco", b"co64") and inner_end - inner >= 8:
            width = 4 if kind == b"stco" else 8
            (count,) = struct.unpack_from(">I", data, inner + 4)
            count = min(count, (inner_end - inner - 8) // width)
            if count:
                last = _uint(data, inner + 8 + (count - 1) * width, width)
                raw.highest = max(raw.highest, last)
        elif kind in _UNUSED:
            _unused(data, offset, _s, inner, inner_end, raw)


def _dinf(data: bytes, body: int, end: int, offset: int, raw: Raw) -> None:
    for kind, _s, inner, inner_end in boxes(data, body, end):
        if kind != b"dref" or inner_end - inner < 8:
            continue
        for _entry, _es, entry_body, entry_end in boxes(data, inner + 8, inner_end):
            payload = data[entry_body + 4 : entry_end]
            if not any(payload):
                continue
            if data[entry_body + 3] & 1:        # the media is inside this file
                raw.extras.append("a stored file name or path")
                raw.plan.append((offset + entry_body + 4, len(payload), "block"))
            else:
                note = "a link to another file on the computer it was made on"
                raw.extras.append(note)
                raw.blocked.append(note)


def _track(data: bytes, body: int, end: int, offset: int, raw: Raw) -> None:
    for kind, start, inner, inner_end in boxes(data, body, end):
        if kind == b"tkhd":
            _times(data, inner, offset, raw)
            if inner_end - inner >= 8:
                width, height = struct.unpack_from(">II", data, inner_end - 8)
                if width and height and (raw.width or 0) < (width >> 16):
                    raw.width, raw.height = width >> 16, height >> 16
        elif kind == b"udta":
            _udta(data, inner, inner_end, raw)
            _blank(raw, offset, start, inner, inner_end)
        elif kind == b"meta":
            _meta(data, inner, inner_end, raw)
            _blank(raw, offset, start, inner, inner_end)
        elif kind == b"mdia":
            handler = b""
            media = list(boxes(data, inner, inner_end))
            for deep, deep_start, deep_body, deep_end in media:
                if deep == b"mdhd":
                    _times(data, deep_body, offset, raw)
                elif deep == b"hdlr":
                    handler = _handler(data, deep_body, deep_end, offset, raw)
                    if handler == b"meta":
                        note = (
                            "a data track that runs alongside the video "
                            "(phones and action cameras use it for a moment-by-moment GPS trail)"
                        )
                        raw.extras.append(note)
                        raw.blocked.append(note)
                elif deep in _UNUSED:
                    _unused(data, offset, deep_start, deep_body, deep_end, raw)
                elif deep not in _MDIA_KEEP:
                    raw.extras.append(f'a data block named "{_kind(deep)}" inside a track')
                    _blank(raw, offset, deep_start, deep_body, deep_end)
            for deep, _ds, deep_body, deep_end in media:
                if deep != b"minf":
                    continue
                for part, part_start, part_body, part_end in boxes(data, deep_body, deep_end):
                    if part == b"stbl":
                        _stbl(data, part_body, part_end, offset, raw, handler)
                    elif part == b"hdlr":
                        _handler(data, part_body, part_end, offset, raw)
                    elif part == b"dinf":
                        _dinf(data, part_body, part_end, offset, raw)
                    elif part in _UNUSED:
                        _unused(data, offset, part_start, part_body, part_end, raw)
                    elif part not in _MINF_KEEP:
                        raw.extras.append(f'a data block named "{_kind(part)}" inside a track')
                        _blank(raw, offset, part_start, part_body, part_end)
        elif kind in _UNUSED:
            _unused(data, offset, start, inner, inner_end, raw)
        elif kind not in _TRAK_KEEP:
            raw.extras.append(f'a data block named "{_kind(kind)}" inside a track')
            _blank(raw, offset, start, inner, inner_end)


def _moov(data: bytes, offset: int, raw: Raw) -> None:
    for kind, start, body, end in boxes(data, 0, len(data)):
        if kind == b"mvhd":
            _times(data, body, offset, raw)
        elif kind == b"udta":
            _udta(data, body, end, raw)
            _blank(raw, offset, start, body, end)
        elif kind == b"meta":
            _meta(data, body, end, raw)
            _blank(raw, offset, start, body, end)
        elif kind == b"trak":
            _track(data, body, end, offset, raw)
        elif kind in _UNUSED:
            _unused(data, offset, start, body, end, raw)
        elif kind not in _MOOV_KEEP:
            raw.extras.append(f'a data block named "{_kind(kind)}" ({end - body} bytes)')
            _blank(raw, offset, start, body, end)


def _loose_video(path: str) -> Raw:
    raw = Raw("video", "Video")
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        def read(at: int, count: int) -> bytes:
            handle.seek(at)
            return handle.read(count)

        top, good_end, raw.damaged = _walk_top(read, size)
        kinds = [kind for kind, _, _, _ in top]
        if not raw.damaged and b"moov" not in kinds:
            raw.damaged = "it is missing the index of its contents"
        if raw.damaged:
            return raw
        highest = 0
        for kind, start, body, end in top:
            length = end - body
            if kind == b"ftyp":
                brand = read(body, 4)
                raw.label = "QuickTime video (MOV)" if brand == b"qt  " else "MP4 video"
            elif kind == b"moov":
                if length > 512 * 1024 * 1024:
                    raw.damaged = "its index is larger than leaky can read"
                    return raw
                _moov(read(body, length), body, raw)
                highest = max(highest, raw.highest)
            elif kind == b"moof" and length <= 64 * 1024 * 1024:
                inside = read(body, length)
                for part, part_start, part_body, part_end in boxes(inside, 0, len(inside)):
                    if part not in _MOOF_KEEP:
                        raw.extras.append(f'a data block named "{_kind(part)}" inside a video fragment')
                        _blank(raw, body, part_start, part_body, part_end)
            elif kind in _UNUSED:
                if length and (length > 64 * 1024 * 1024 or any(read(body, length))):
                    raw.extras.append(f"{length} bytes of leftover data in unused space")
                    raw.plan.append((body, length, "block"))
            elif kind == b"meta" and length <= 64 * 1024 * 1024:
                _meta(read(body, length), 0, length, raw)
                _blank(raw, 0, start, body, end)
            elif kind == b"udta" and length <= 64 * 1024 * 1024:
                _udta(read(body, length), 0, length, raw)
                _blank(raw, 0, start, body, end)
            elif kind == b"uuid" and length >= 16:
                payload = read(body + 16, min(length - 16, 64 * 1024 * 1024))
                if b"<x:xmpmeta" in payload or b"<rdf:RDF" in payload:
                    raw.xmp.append(payload)
                else:
                    raw.extras.append(f"an app-specific data block ({length} bytes)")
                _blank(raw, 0, start, body, end)
            elif kind not in _TOP_KEEP:
                raw.extras.append(f'a data block named "{_kind(kind)}" ({length} bytes)')
                _blank(raw, 0, start, body, end)
        raw.end = good_end
        if highest >= good_end:
            raw.damaged = "it stops before the end of the video"
            return raw
        if good_end < size:
            raw.extras.append(f"{size - good_end} bytes of extra data after the video ends")
    return raw


def read_video(path: str) -> Raw:
    """Read a video. The loose reader finds what there is to show, the strict
    one (`video.plan`) decides whether the file can be vouched for."""
    raw = _loose_video(path)
    if not raw.damaged:
        _strict_video(path, raw)
    return raw


def _reader(handle):
    def read(at: int, count: int) -> bytes:
        handle.seek(at)
        return handle.read(count)
    return read


def _strict_video(path: str, raw: Raw) -> None:
    """Let the strict reader decide what a cleaned copy would hold."""
    size = os.path.getsize(path)
    raw.extras, raw.blocked, raw.plan = [], [], []
    with open(path, "rb") as handle:
        read = _reader(handle)
        try:
            strict, info = video.plan(read, size)
        except Damaged as problem:
            raw.damaged = str(problem)
            return
        except Refuse as problem:
            raw.unsure = str(problem)
            return
        raw.label = info.label
        if info.width:
            raw.width, raw.height = info.width, info.height
        raw.extras = list(dict.fromkeys(strict.notes))
        for start, end in info.previews:
            sample = read(start, min(end - start, 4096))
            length = int.from_bytes(sample[:2], "big")
            words = _text(sample[2 : 2 + length])
            if words:
                raw.text.append(("Text track", words[:120]))
        found = raw.extras or raw.text or raw.times or raw.xmp
        if not found and strict.changes(read, size):
            raw.extras.append("bytes outside the picture and sound that a cleaned copy would not contain")


def clean_video(source: str, target: str, keep_times: bool) -> None:
    """Write the cleaned copy of `source` to `target`."""
    size = os.path.getsize(source)
    with open(source, "rb") as handle:
        read = _reader(handle)
        try:
            strict, _info = video.plan(read, size, keep_times)
            with open(target, "wb") as out:
                for _position, block in strict.blocks(read):
                    out.write(block)
        except Damaged as problem:
            raise LeakyError(f"This video is damaged: {problem}.") from None
        except Refuse as problem:
            raise LeakyError(f"leaky cannot vouch for this video: {problem}.") from None


def parse_iso6709(text: str) -> tuple[float, float, float | None] | None:
    match = _ISO6709.search(text)
    if not match:
        return None
    lat, lon = float(match.group(1)), float(match.group(2))
    if abs(lat) > 90:       # the ±DDMM.MMMM form
        return None
    alt = float(match.group(3)) if match.group(3) else None
    return lat, lon, alt
