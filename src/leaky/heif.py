"""Strict reading and rebuilding of HEIC, HEIF and AVIF photos.

Only a narrow, fully checked layout is accepted: one picture index (`meta`)
whose every entry, property and reference is on the lists below. Anything
else raises `Refuse`, and the photo is then neither cleaned nor called clean.
See `boxfile` for the rule the rebuild follows.
"""

from __future__ import annotations

import struct

from leaky import icc, paramsets
from leaky.boxfile import (
    Box, Counter, Damaged, Plan, Refuse, children, fix_brands, name_of, plain_setting, uint, unescape, walk_top,
)
from leaky.exif import EXIF_HEADER, build_exif

MAJOR_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis"}
BRANDS = MAJOR_BRANDS | {
    b"mif2", b"miaf", b"MiHB", b"MiHE", b"MiPr", b"MiHA", b"MA1B", b"MA1A", b"iso8", b"isom",
    b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"1pic", b"hevm", b"hevs", b"tmap",
}
TOP_KNOWN = {b"ftyp", b"meta", b"mdat", b"free", b"skip", b"wide", b"moov", b"uuid", b"udta", b"moof"}
UNUSED = {b"free", b"skip", b"wide"}
EMPTY_XMP = (
    b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
    b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta>'
)
XMP_TYPE = b"application/rdf+xml"
REFERENCES = {b"dimg", b"thmb", b"auxl", b"cdsc"}
ALPHA = {b"urn:mpeg:hevc:2015:auxid:1", b"urn:mpeg:mpegB:cicp:systems:auxiliary:alpha"}
STOCK_LABELS = {"", "color", "alpha", "pict", "libheif", "hevc image", "image", "exif", "xmp", "grid", "av1 image", "picture"}
# HEVC unit types that are part of the picture itself.
_HEVC_PICTURE = set(range(0, 10)) | set(range(16, 22)) | {32, 33, 34, 35, 36, 37}
# AV1 unit types that are part of the picture itself.
_AV1_PICTURE = {1, 2, 3, 4, 6, 7, 8}


def _full(data: bytes, box: Box, versions: tuple[int, ...] = (0,), flags: int | None = 0) -> int:
    """Check a box's version and flags. Returns the version."""
    if box.size < 4:
        raise Refuse(f'its "{name_of(box.kind)}" part is cut short')
    version = data[box.body]
    if version not in versions or (flags is not None and uint(data, box.body + 1, 3) != flags):
        raise Refuse(f'its "{name_of(box.kind)}" part is a version leaky has no checklist for')
    return version


def _exact(box: Box, size: int) -> None:
    if box.size != size:
        raise Refuse(f'its "{name_of(box.kind)}" part is not the size it should be')


def _parameter_set(unit: bytes, limit: int) -> bytes:
    """Basic checks every decoder parameter set must pass. Returns it without escape bytes."""
    plain = unescape(unit)
    if plain is None or len(unit) > limit or not unit[-1]:
        raise Refuse("its decoder settings hold more than picture settings")
    return plain


# Apple's writers follow the alpha label of an HEVC layer with one fixed 16-byte
# note that says how see-through values are stored (0 is clear, 255 is solid).
ALPHA_HEVC = b"urn:mpeg:hevc:2015:auxid:1"
ALPHA_HEVC_INFO = bytes.fromhex("0000000c000000084e01a5040001fe40")


def _same_tier(inner: bytes, outer: bytes) -> bool:
    """The profile, tier and level in a parameter set repeat the block header.

    Some writers leave the six constraint bytes of the header at zero.
    """
    return inner == outer or (inner[:5] == outer[:5] and inner[11] == outer[11] and outer[5:11] == bytes(6))


def _hevc_config(data: bytes, box: Box) -> int:
    """Check an HEVC decoder setup block. Returns the size of the length prefix.

    The parameter sets cannot be rewritten, so they are held to what can be
    checked without decoding: one list per kind, small sizes, valid escaping,
    and the profile, level, chroma format and bit depth they start with must
    repeat what the block's own header says.
    """
    position = box.body + 22
    if box.size < 23 or data[box.body] != 1:
        raise Refuse("its decoder settings are not in a known layout")
    head = data[box.body : box.body + 22]
    if head[13] & 0xF0 != 0xF0 or head[15] & 0xFC != 0xFC or head[16] & 0xFC != 0xFC or head[17] & 0xF8 != 0xF8 \
            or head[18] & 0xF8 != 0xF8:
        raise Refuse("its decoder settings are not in a known layout")
    arrays = data[position]
    position += 1
    seen: set[int] = set()
    for _ in range(arrays):
        kind = uint(data, position, 1) & 0x3F
        count = uint(data, position + 1, 2)
        position += 3
        if kind not in (32, 33, 34) or kind in seen or not 1 <= count <= 4:
            raise Refuse("its decoder settings hold extra notes where only picture settings belong")
        seen.add(kind)
        for _ in range(count):
            length = uint(data, position, 2)
            position += 2
            if not 3 <= length <= 4096 or position + length > box.end:
                raise Refuse("its decoder settings are not the size they should be")
            if data[position] >> 1 != kind or data[position + 1] != 1:
                raise Refuse("its decoder settings are mislabelled")
            plain = _parameter_set(data[position : position + length], {32: 128, 33: 1024, 34: 512}[kind])[2:]
            if kind == 32:
                if len(plain) < 16 or not _same_tier(plain[4:16], head[1:13]):
                    raise Refuse("its decoder settings contradict each other")
                paramsets.hevc_vps(plain)
            elif kind == 33:
                if len(plain) < 14 or not _same_tier(plain[1:13], head[1:13]):
                    raise Refuse("its decoder settings contradict each other")
                chroma, width, height, luma, other = paramsets.hevc_sps(plain)
                if chroma != head[16] & 3 or (luma, other) != (head[17] & 7, head[18] & 7) or not width or not height:
                    raise Refuse("its decoder settings contradict each other")
            else:
                paramsets.hevc_pps(plain)
            position += length
    if position != box.end or seen != {32, 33, 34}:
        raise Refuse("its decoder settings have extra bytes")
    return (data[box.body + 21] & 3) + 1


def _leb(data: bytes, position: int, end: int) -> tuple[int, int]:
    value = 0
    for index in range(8):
        if position >= end:
            raise Refuse("its picture data is cut short")
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << (7 * index)
        if not byte & 0x80:
            return value, position
    raise Refuse("its picture data has a broken size")


def _av1_units(blob: bytes, allowed: set[int]) -> tuple[bytes, int]:
    """Check that a blob is a run of AV1 units. Units not in `allowed` become padding."""
    out = bytearray(blob)
    position = 0
    replaced = 0
    while position < len(blob):
        head = blob[position]
        if head & 0x81 or not head & 0x02:
            raise Refuse("its picture data is not in the layout its type says")
        kind = (head >> 3) & 15
        start = position
        position += 2 if head & 0x04 else 1
        size, position = _leb(blob, position, len(blob))
        if position + size > len(blob):
            raise Refuse("its picture data is not in the layout its type says")
        if kind not in allowed:
            if kind != 15 or any(blob[position : position + size]):
                replaced += 1
            out[start] = (head & 0x87) | (15 << 3)
            out[position : position + size] = bytes(size)
        position += size
    return bytes(out), replaced


def _av1_config(data: bytes, box: Box) -> None:
    if box.size < 4 or data[box.body] != 0x81:
        raise Refuse("its decoder settings are not in a known layout")
    _fixed, replaced = _av1_units(data[box.body + 4 : box.end], {1})
    if replaced or box.size > 4 + 512:
        raise Refuse("its decoder settings hold extra notes where only picture settings belong")


def _hevc_units(blob: bytes, prefix: int) -> tuple[bytes, int]:
    """Check that a blob is a run of HEVC units. Units that are not picture data become filler."""
    out = bytearray(blob)
    position = 0
    replaced = 0
    while position < len(blob):
        if position + prefix > len(blob):
            raise Refuse("its picture data is not in the layout its type says")
        length = int.from_bytes(blob[position : position + prefix], "big")
        position += prefix
        if length < 2 or position + length > len(blob):
            raise Refuse("its picture data is not in the layout its type says")
        if blob[position] & 0x80 or not blob[position + 1] & 7:
            raise Refuse("its picture data is not in the layout its type says")
        kind = blob[position] >> 1
        if kind not in _HEVC_PICTURE:
            if length < 3:
                raise Refuse("its picture data is not in the layout its type says")
            filler = bytes([38 << 1, 1]) + b"\xff" * (length - 3) + b"\x80"
            if blob[position : position + length] != filler:
                replaced += 1
                out[position : position + length] = filler
        position += length
    return bytes(out), replaced


class _Item:
    def __init__(self, number: int, kind: bytes, content: bytes) -> None:
        self.number = number
        self.kind = kind
        self.content = content
        self.method = 0
        self.extents: list[tuple[int, int]] = []      # absolute start, length
        self.properties: list[tuple[int, bool]] = []  # 1-based index, essential


def plan(data: bytes, new_exif: bytes | None = None) -> Plan:
    """Work out the cleaned version of a HEIC or AVIF. Raises Refuse or Damaged."""
    counter = Counter()
    out = Plan()
    top, out.size = walk_top(lambda at, count: data[at : at + count], len(data), TOP_KNOWN, counter)
    if not top or top[0].kind != b"ftyp" or data[top[0].body : top[0].body + 4] not in MAJOR_BRANDS:
        raise Damaged("it is missing its file-type header")
    if out.size < len(data):
        out.notes.append(f"{len(data) - out.size} bytes of extra data after the picture ends")
    fix_brands(data, top[0], out, BRANDS)
    meta = None
    payloads: list[Box] = []
    for box in top[1:]:
        if box.kind == b"meta" and meta is None:
            meta = box
        elif box.kind == b"mdat":
            out.header(box)
            payloads.append(box)
        elif box.kind in UNUSED:
            out.header(box)
            if any(data[box.body : box.end]):
                out.notes.append(f"{box.size} bytes of leftover data in unused space")
        elif box.kind in (b"moov", b"moof"):
            raise Refuse("it is an animation or a burst, which leaky has no checklist for")
        else:
            out.notes.append(f'a data block named "{name_of(box.kind)}" that a picture does not need ({box.size} bytes)')
            out.drop(box)
    if meta is None:
        raise Damaged("it is missing the index of its contents")
    _full(data, meta)
    out.header(meta)
    out.keep(meta.body, meta.body + 4)

    parts: dict[bytes, Box] = {}
    for box in children(data, meta.body + 4, meta.end, counter):
        if box.kind in (b"hdlr", b"pitm", b"iloc", b"iinf", b"iref", b"iprp", b"idat", b"dinf", b"grpl"):
            if box.kind in parts:
                raise Refuse(f'it has two "{name_of(box.kind)}" parts where one is allowed')
            parts[box.kind] = box
        elif box.kind in UNUSED:
            out.header(box)
            if any(data[box.body : box.end]):
                out.notes.append(f"{box.size} bytes of leftover data in unused space")
        else:
            out.notes.append(f'a data block named "{name_of(box.kind)}" that a picture does not need ({box.size} bytes)')
            out.drop(box)
    for needed in (b"hdlr", b"pitm", b"iloc", b"iinf", b"iprp"):
        if needed not in parts:
            raise Refuse("its index of contents is incomplete")

    # handler: must say "picture". The free-text name after it is not copied.
    box = parts[b"hdlr"]
    _full(data, box)
    if box.size < 24 or data[box.body + 8 : box.body + 12] != b"pict":
        raise Refuse("its index does not describe a picture")
    out.header(box)
    out.put(box.body + 8, b"pict")
    label = data[box.body + 24 : box.end].split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
    if any(data[box.body + 4 : box.body + 8]) or any(data[box.body + 12 : box.end]):
        if label.lower() not in STOCK_LABELS or any(data[box.body + 4 : box.body + 8]) or any(data[box.body + 12 : box.body + 24]):
            out.text.append(("Label", label or "hidden bytes in the index header"))

    # the list of items
    box = parts[b"iinf"]
    version = _full(data, box, (0, 1))
    width = 2 if version == 0 else 4
    declared = uint(data, box.body + 4, width)
    entries = children(data, box.body + 4 + width, box.end, counter)
    if declared != len(entries) or not entries:
        raise Refuse("its list of contents does not add up")
    out.header(box)
    out.keep(box.body, box.body + 4 + width)
    items: dict[int, _Item] = {}
    for entry in entries:
        if entry.kind != b"infe":
            raise Refuse("its list of contents holds something that is not an entry")
        version = _full(data, entry, (2, 3), None)
        if uint(data, entry.body + 1, 3) & ~1:
            raise Refuse("its list of contents uses options leaky has no checklist for")
        width = 2 if version == 2 else 4
        if entry.size < 4 + width + 6 + 1:
            raise Refuse("its list of contents is cut short")
        number = uint(data, entry.body + 4, width)
        position = entry.body + 4 + width
        if uint(data, position, 2):
            raise Refuse("it has protected (encrypted) contents")
        kind = data[position + 2 : position + 6]
        rest = data[position + 6 : entry.end]
        name, _, after = rest.partition(b"\x00")
        content = b""
        if kind == b"mime":
            content, _, after = after.partition(b"\x00")
            if content != XMP_TYPE:
                raise Refuse("it holds an attachment of a type leaky has no checklist for")
        elif kind not in (b"hvc1", b"av01", b"grid", b"Exif"):
            raise Refuse(f'it holds an item of type "{name_of(kind)}", which leaky has no checklist for')
        if number in items or number == 0:
            raise Refuse("its list of contents names the same item twice")
        if number > 0xFFFF or len(items) >= 4096:
            raise Refuse("its list of contents is numbered in a way no camera numbers it")
        items[number] = _Item(number, kind, content)
        shown = name.decode("utf-8", "replace").strip()
        if shown.lower() not in STOCK_LABELS or any(after):
            out.text.append(("Item label", shown or "hidden bytes after an item's name"))
        out.header(entry)
        out.keep(entry.body, position + 6)
        if kind == b"mime":
            out.put(position + 7, XMP_TYPE)       # empty name, then the content type

    primary = parts[b"pitm"]
    version = _full(data, primary, (0, 1))
    _exact(primary, 6 if version == 0 else 8)
    chosen = uint(data, primary.body + 4, primary.size - 4)
    if chosen not in items or items[chosen].kind not in (b"hvc1", b"av01", b"grid"):
        raise Refuse("its main picture is missing")
    out.keep(primary.start, primary.end)

    # where each item's bytes are
    box = parts[b"iloc"]
    version = _full(data, box, (0, 1, 2))
    if box.size < 8:
        raise Refuse("its index of contents is cut short")
    offset_size, length_size = data[box.body + 4] >> 4, data[box.body + 4] & 15
    base_size, index_size = data[box.body + 5] >> 4, data[box.body + 5] & 15
    if version == 0 and index_size:
        raise Refuse("its index of contents uses options leaky has no checklist for")
    for size in (offset_size, length_size, base_size, index_size):
        if size not in (0, 4, 8):
            raise Refuse("its index of contents uses sizes leaky has no checklist for")
    if not length_size or (not offset_size and not base_size):
        raise Refuse("its index of contents leaves out where things are")
    position = box.body + 6
    width = 2 if version < 2 else 4
    count = uint(data, position, width)
    position += width
    idat = parts.get(b"idat")
    seen: set[int] = set()
    for _ in range(count):
        counter.take()
        number = uint(data, position, width)
        position += width
        method = 0
        if version:
            method = uint(data, position, 2)
            position += 2
        if uint(data, position, 2):
            raise Refuse("part of the picture is stored in another file")
        position += 2
        base = uint(data, position, base_size) if base_size else 0
        position += base_size
        extents = uint(data, position, 2)
        position += 2
        if number not in items or number in seen or not extents:
            raise Refuse("its index of contents does not match its list of contents")
        seen.add(number)
        item = items[number]
        if method not in (0, 1) or (method == 1 and idat is None):
            raise Refuse("its index of contents uses options leaky has no checklist for")
        item.method = method
        for _ in range(extents):
            counter.take()
            if index_size and uint(data, position, index_size):
                raise Refuse("its index of contents uses options leaky has no checklist for")
            position += index_size
            offset = base + (uint(data, position, offset_size) if offset_size else 0)
            position += offset_size
            length = uint(data, position, length_size)
            position += length_size
            if not length:
                raise Refuse("its index of contents leaves out how long something is")
            if method == 1:
                offset += idat.body
                inside = offset + length <= idat.end
            else:
                inside = any(payload.body <= offset and offset + length <= payload.end for payload in payloads)
            if not inside:
                if offset + length > out.size:
                    raise Damaged("part of it points outside the file")
                raise Refuse("its index of contents points at something that is not picture data")
            item.extents.append((offset, length))
    if position != box.end or seen != set(items):
        raise Refuse("its index of contents does not match its list of contents")
    out.keep(box.start, box.end)
    spans = sorted(extent for item in items.values() for extent in item.extents)
    for (a, length), (b, _) in zip(spans, spans[1:]):
        if a + length > b:
            raise Refuse("two items in it claim the same bytes")
    if idat is not None:
        out.header(idat)

    # links between items
    links: dict[tuple[bytes, int], list[int]] = {}
    if b"iref" in parts:
        box = parts[b"iref"]
        version = _full(data, box, (0, 1))
        width = 2 if version == 0 else 4
        out.header(box)
        out.keep(box.body, box.body + 4)
        for link in children(data, box.body + 4, box.end, counter):
            if link.kind not in REFERENCES or link.size < width + 2:
                raise Refuse("it links its items in a way leaky has no checklist for")
            targets = uint(data, link.body + width, 2)
            if not targets or link.size != width + 2 + targets * width:
                raise Refuse("its links between items do not add up")
            numbers = []
            for index in range(targets + 1):
                at = link.body + (0 if index == 0 else 2 + index * width)
                numbers.append(uint(data, at, width))
                if numbers[-1] not in items:
                    raise Refuse("it links to an item that does not exist")
            if len(set(numbers)) != len(numbers) or (link.kind, numbers[0]) in links:
                raise Refuse("its links between items do not add up")
            links[(link.kind, numbers[0])] = numbers[1:]
            out.keep(link.start, link.end)

    # every item must be part of the main picture, or be attached to it
    reached = {chosen} | set(links.get((b"dimg", chosen), []))
    growing = True
    while growing:
        growing = False
        for (kind, source), targets in links.items():
            if kind != b"dimg" and source not in reached and set(targets) <= reached:
                if (kind == b"cdsc") != (items[source].kind in (b"Exif", b"mime")):
                    raise Refuse("it links its items in a way leaky has no checklist for")
                reached |= {source} | set(links.get((b"dimg", source), []))
                growing = True
    for (kind, source), targets in links.items():
        if source not in reached or not set(targets) <= reached:
            raise Refuse("it holds a picture or block that is not part of the main picture")
        if kind == b"dimg" and (items[source].kind != b"grid" or any(items[t].kind not in (b"hvc1", b"av01") for t in targets)):
            raise Refuse("it links its items in a way leaky has no checklist for")
    if set(items) - reached:
        raise Refuse("it holds a picture or block that is not part of the main picture")

    if b"grpl" in parts:
        box = parts[b"grpl"]
        out.header(box)
        for group in children(data, box.body, box.end, counter):
            if group.kind != b"altr" or group.size < 12 or (group.size - 12) % 4:
                raise Refuse("it groups its items in a way leaky has no checklist for")
            _full(data, group)
            if uint(data, group.body + 8, 4) != (group.size - 12) // 4 or group.size > 12 + 4 * 16:
                raise Refuse("its groups of items do not add up")
            if not 0 < uint(data, group.body + 4, 4) <= 0xFFFF or uint(data, group.body + 4, 4) in items:
                raise Refuse("its groups of items are numbered in a way no camera numbers them")
            for at in range(group.body + 12, group.end, 4):
                if uint(data, at, 4) not in items:
                    raise Refuse("it groups an item that does not exist")
            out.keep(group.start, group.end)

    if b"dinf" in parts:      # may only say "the data is in this file"
        box = parts[b"dinf"]
        usual = struct.pack(">I4sII", 28, b"dref", 0, 1) + struct.pack(">I4sI", 12, b"url ", 1)
        if data[box.body : box.end] == usual:
            out.keep(box.start, box.end)
        else:
            out.notes.append("a stored link or file path")
            out.drop(box)

    # properties
    box = parts[b"iprp"]
    out.header(box)
    properties: list[Box] = []
    usable: list[bool] = []
    associations = 0
    used: set[int] = set()
    drafts: list[Plan] = []
    inner = children(data, box.body, box.end, counter)
    if [part.kind for part in inner].count(b"ipco") != 1:
        raise Refuse("its picture settings are incomplete")
    for part in inner:
        if part.kind == b"ipco":
            out.header(part)
            for prop in children(data, part.body, part.end, counter):
                properties.append(prop)
                drafts.append(Plan())
                usable.append(_property(data, prop, drafts[-1]))
        elif part.kind == b"ipma":
            associations += 1
        elif part.kind in UNUSED:
            out.header(part)
            if any(data[part.body : part.end]):
                out.notes.append(f"{part.size} bytes of leftover data in unused space")
        else:
            out.notes.append(f'a data block named "{name_of(part.kind)}" that a picture does not need ({part.size} bytes)')
            out.drop(part)
    if associations != 1:
        raise Refuse("its picture settings are incomplete")
    for part in inner:
        if part.kind != b"ipma":
            continue
        version = _full(data, part, (0, 1), None)
        flags = uint(data, part.body + 1, 3)
        if flags & ~1:
            raise Refuse("its picture settings use options leaky has no checklist for")
        position = part.body + 8
        for _ in range(uint(data, part.body + 4, 4)):
            counter.take()
            width = 2 if version == 0 else 4
            number = uint(data, position, width)
            position += width
            if number not in items or items[number].properties:
                raise Refuse("its picture settings do not match its list of contents")
            for _ in range(uint(data, position, 1)):
                value = uint(data, position + 1, 2 if flags & 1 else 1)
                position += 2 if flags & 1 else 1
                essential = bool(value >> (15 if flags & 1 else 7))
                index = value & (0x7FFF if flags & 1 else 0x7F)
                if index > len(properties) or (index and any(index == other for other, _ in items[number].properties)):
                    raise Refuse("its picture settings do not add up")
                if index and not usable[index - 1]:
                    if essential:
                        raise Refuse("its picture depends on a setting leaky has no checklist for")
                    out.put(position + 1, bytes(2 if flags & 1 else 1))      # point at nothing
                elif index:
                    used.add(index)
                    items[number].properties.append((index, essential))
            position += 1
            if len(items[number].properties) > 32:
                raise Refuse("its picture settings do not add up")
            if not items[number].properties:
                items[number].properties.append((0, False))
        if position != part.end:
            raise Refuse("its picture settings do not add up")
        out.keep(part.start, part.end)
    for index, prop in enumerate(properties, 1):
        draft = drafts[index - 1]
        if usable[index - 1] and index not in used:
            out.notes.append(f'a picture setting named "{name_of(prop.kind)}" that no picture uses ({prop.size} bytes)')
            out.drop(prop)
            continue
        out.copies += draft.copies
        out.writes += draft.writes
        out.notes += draft.notes

    # the items' bytes
    first_exif = True
    for item in items.values():
        blob = b"".join(data[offset : offset + length] for offset, length in item.extents)
        kinds: dict[bytes, Box] = {}
        labels: set[bytes] = set()
        for index, _ in item.properties:
            if not index:
                continue
            prop = properties[index - 1]
            # A picture may have two colour settings: one profile and one set of colour codes.
            label = prop.kind
            if prop.kind == b"colr":
                label += b"codes" if data[prop.body : prop.body + 4] == b"nclx" else b"profile"
            if label in labels:
                raise Refuse("a picture in it has the same setting twice")
            labels.add(label)
            kinds.setdefault(prop.kind, prop)
        if item.kind in (b"Exif", b"mime") and kinds:
            raise Refuse("its picture settings do not match its list of contents")
        if item.kind == b"Exif":
            tiff = new_exif if (first_exif and new_exif) else build_exif({})
            first_exif = False
            fixed = struct.pack(">I", 6) + EXIF_HEADER + tiff
            if len(fixed) > len(blob):
                fixed = struct.pack(">I", 6) + EXIF_HEADER + build_exif({})
            if len(fixed) > len(blob):
                fixed = b""
            fixed = fixed.ljust(len(blob), b"\x00")
        elif item.kind == b"mime":
            fixed = EMPTY_XMP.ljust(len(blob), b" ") if len(EMPTY_XMP) <= len(blob) else b" " * len(blob)
        elif item.kind == b"grid":
            if len(blob) not in (8, 12) or blob[0] or blob[1] & ~1 or len(blob) != (12 if blob[1] & 1 else 8):
                raise Refuse("its tile layout is not in a known form")
            wide = 4 if blob[1] & 1 else 2
            shape = (int.from_bytes(blob[4 : 4 + wide], "big"), int.from_bytes(blob[4 + wide :], "big"))
            tiles = links.get((b"dimg", item.number), [])
            if b"ispe" not in kinds or (blob[2] + 1) * (blob[3] + 1) != len(tiles) \
                    or shape != struct.unpack(">II", data[kinds[b"ispe"].body + 4 : kinds[b"ispe"].end]):
                raise Refuse("its tile layout does not add up")
            fixed = blob
        elif item.kind == b"hvc1":
            if b"hvcC" not in kinds or b"ispe" not in kinds:
                raise Refuse("a picture in it has no decoder settings")
            fixed, replaced = _hevc_units(blob, _hevc_config(data, kinds[b"hvcC"]))
            if replaced:
                out.notes.append("notes from the encoder stored beside the picture data")
        else:
            if b"av1C" not in kinds or b"ispe" not in kinds:
                raise Refuse("a picture in it has no decoder settings")
            fixed, replaced = _av1_units(blob, _AV1_PICTURE)
            if replaced:
                out.notes.append("notes from the encoder stored beside the picture data")
        position = 0
        for offset, length in item.extents:
            piece = fixed[position : position + length]
            position += length
            if piece == data[offset : offset + length]:
                out.keep(offset, offset + length)
            else:
                out.put(offset, piece)
    if new_exif and first_exif:
        raise Refuse("there is no metadata block in this photo to keep the requested fields in")

    covered = sorted((offset, offset + length) for item in items.values() for offset, length in item.extents)
    for payload in payloads + ([idat] if idat is not None else []):
        position = payload.body
        loose = 0
        for start, end in covered:
            if start >= payload.end or end <= payload.body:
                continue
            loose += sum(1 for byte in data[position:start] if byte)
            position = max(position, end)
        loose += sum(1 for byte in data[position : payload.end] if byte)
        if loose:
            out.notes.append(f"{loose} bytes of data that belong to no picture")
    return out


def _property(data: bytes, prop: Box, out: Plan) -> bool:
    """Copy one picture setting if it is on the list and well formed. Returns True if kept."""
    kind = prop.kind
    try:
        if kind in (b"ispe", b"pixi"):
            if not plain_setting(kind, data, prop):
                raise Refuse("")
        elif kind == b"hvcC":
            _hevc_config(data, prop)
        elif kind == b"av1C":
            _av1_config(data, prop)
        elif kind == b"colr":
            model = data[prop.body : prop.body + 4]
            if model == b"nclx":
                if not plain_setting(b"nclx", data, prop):
                    raise Refuse("")
            elif model in (b"prof", b"rICC"):
                cleaned = icc.scrub(data[prop.body + 4 : prop.end])
                if cleaned is None:
                    raise Refuse("")
                out.header(prop)
                out.put(prop.body, model + cleaned)
                return True
            else:
                raise Refuse("")
        elif kind in (b"irot", b"imir"):
            _exact(prop, 1)
            if data[prop.body] > (3 if kind == b"irot" else 1):
                raise Refuse("")
        elif kind in (b"clap", b"pasp", b"clli", b"mdcv"):
            if not plain_setting(kind, data, prop):
                raise Refuse("")
        elif kind == b"auxC":
            _full(data, prop)
            label = data[prop.body + 4 : prop.end]
            if label not in {name + b"\x00" for name in ALPHA} and label != ALPHA_HEVC + b"\x00" + ALPHA_HEVC_INFO:
                raise Refuse("")
        elif kind in UNUSED:
            out.header(prop)
            if any(data[prop.body : prop.end]):
                out.notes.append(f"{prop.size} bytes of leftover data in unused space")
            return False
        else:
            raise Refuse("")
    except Refuse:
        if kind in (b"udes", b"altt"):
            out.notes.append("a typed-in title, description or tags")
        elif kind == b"crtt":
            out.notes.append("a creation time")
        elif kind == b"colr":
            out.notes.append("a block labelled as a colour profile that is not one")
        else:
            out.notes.append(f'a picture setting named "{name_of(kind)}" that leaky does not know ({prop.size} bytes)')
        out.drop(prop)
        return False
    out.keep(prop.start, prop.end)
    return True
