"""Readers and lossless cleaners for JPEG, PNG, WebP and TIFF.

JPEG, PNG and WebP are cleaned by copying the file block by block and leaving
out the blocks that describe the photo. The picture data is never decoded or
re-compressed, so the cleaned image is pixel-for-pixel the same.
"""

from __future__ import annotations

import binascii
import io
import struct
import zlib

from leaky import icc, iptc
from leaky.errors import LeakyError
from leaky.exif import EXIF_HEADER, parse_tiff, strip_exif_header
from leaky.raw import Raw

XMP_HEADER = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_HEADER = b"http://ns.adobe.com/xmp/extension/\x00"
_MAX_TEXT = 4 * 1024 * 1024


def _size(count: int) -> str:
    if count < 1024:
        return f"{count} bytes"
    if count < 1024 * 1024:
        return f"{count / 1024:.0f} KB"
    return f"{count / 1024 / 1024:.1f} MB"


# --------------------------------------------------------------------- JPEG
#
# Only blocks on this list are ever copied into a cleaned JPEG, and each one is
# checked first. Anything else, known or unknown, is left out.

_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
ICC_HEADER = b"ICC_PROFILE\x00"


def _jpeg_segments(data: bytes) -> tuple[list[tuple[int, int, int]], int, bool]:
    """Return [(marker, start, end)], the offset past the end marker, and
    whether the file was read all the way to that end marker."""
    segments: list[tuple[int, int, int]] = []
    total = len(data)
    position = 2
    while position < total:
        if data[position] != 0xFF:
            position = data.find(b"\xff", position)
            if position < 0:
                break
            continue
        while position < total and data[position] == 0xFF:
            position += 1
        if position >= total:
            break
        marker = data[position]
        start = position - 1
        position += 1
        if marker == 0xD9:
            segments.append((marker, start, position))
            return segments, position, True
        if marker in (0x00, 0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
            continue
        if position + 2 > total:
            break
        (length,) = struct.unpack_from(">H", data, position)
        end = position + length
        if length < 2 or end > total:
            break
        if marker == 0xDA:
            while True:
                end = data.find(b"\xff", end)
                if end < 0 or end + 1 >= total:
                    return segments, total, False
                following = data[end + 1]
                if following == 0x00 or 0xD0 <= following <= 0xD7:
                    end += 2
                elif following == 0xFF:
                    end += 1
                else:
                    break
        segments.append((marker, start, end))
        position = end
    return segments, total, False


def _table_length(marker: int, payload: bytes) -> int | None:
    """How many bytes of a picture table are real. None means malformed."""
    if marker in _SOF:
        if len(payload) < 6:
            return None
        need = 6 + 3 * payload[5]
        return need if need <= len(payload) else None
    if marker == 0xDA:
        if not payload:
            return None
        need = 1 + 2 * payload[0] + 3
        return need if need <= len(payload) else None
    if marker in (0xDD, 0xDC):
        return 2 if len(payload) >= 2 else None
    if marker == 0xCC:
        return len(payload) - len(payload) % 2
    position = 0
    while position < len(payload):
        if marker == 0xDB:
            precision, slot = payload[position] >> 4, payload[position] & 15
            size = 1 + 64 * (precision + 1)
            if precision > 1 or slot > 3:
                break
        else:   # 0xC4, Huffman tables
            if payload[position] >> 4 > 1 or payload[position] & 15 > 3 or position + 17 > len(payload):
                break
            size = 17 + sum(payload[position + 1 : position + 17])
        if position + size > len(payload):
            break
        position += size
    return position or None


_JPEG_TABLES = _SOF | {0xC4, 0xCC, 0xDA, 0xDB, 0xDC, 0xDD}
_ARITHMETIC = {0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


_PROGRESSIVE = (0xC2, 0xC6, 0xCA, 0xCE)


def _jpeg_tables(data: bytes, segments: list[tuple[int, int, int]]) -> tuple[dict[int, bytes], int] | None:
    """Decide what to write for each table block. Returns ({block start: payload}, stray bytes).

    A quantisation, Huffman or arithmetic table is written only if a later
    scan uses it. Returns None when a table is malformed.
    """
    pieces: dict[int, list[list]] = {}        # block start -> [[bytes, used], ...]
    current: dict[tuple, list] = {}
    frame: dict[int, int] = {}
    kind_of_frame = 0
    scanned: set[int] = set()
    stray = 0
    for marker, start, _end in segments:
        if marker not in _JPEG_TABLES:
            continue
        (length,) = struct.unpack_from(">H", data, start + 2)
        payload = data[start + 4 : start + 2 + length]
        real = _table_length(marker, payload)
        if real is None:
            return None
        stray += len(payload) - real
        payload = payload[:real]
        pieces[start] = []
        if marker in (0xDB, 0xC4, 0xCC):
            position = 0
            while position < len(payload):
                if marker == 0xDB:
                    size = 1 + 64 * ((payload[position] >> 4) + 1)
                    key = ("Q", payload[position] & 15)
                elif marker == 0xC4:
                    size = 17 + sum(payload[position + 1 : position + 17])
                    key = ("H", payload[position] >> 4, payload[position] & 15)
                else:
                    size = 2
                    key = ("A", payload[position] >> 4, payload[position] & 15)
                    if key[1] > 1 or key[2] > 3:
                        key = ("unused", position)
                item = [payload[position : position + size], False]
                pieces[start].append(item)
                current[key] = item
                position += size
            continue
        pieces[start].append([payload, True])
        if marker in _SOF:
            if kind_of_frame or len(payload) != 6 + 3 * payload[5] or payload[5] not in (1, 3, 4):
                return None             # one frame per picture, with one, three or four channels
            kind_of_frame = marker
            frame = {payload[6 + 3 * index]: payload[8 + 3 * index] for index in range(payload[5])}
        elif marker == 0xDA:
            count = payload[0]
            first = payload[1 + 2 * count]
            for index in range(count):
                component, tables = payload[1 + 2 * index], payload[2 + 2 * index]
                if component not in frame or (kind_of_frame not in _PROGRESSIVE and component in scanned):
                    return None         # a scan of a channel the picture does not have, or a second copy of one
                scanned.add(component)
                wanted = [("Q", frame.get(component, -1))]
                family = "A" if kind_of_frame in _ARITHMETIC else "H"
                if kind_of_frame in _PROGRESSIVE:                      # progressive: one kind per scan
                    wanted.append((family, 0, tables >> 4) if first == 0 else (family, 1, tables & 15))
                else:
                    wanted += [(family, 0, tables >> 4), (family, 1, tables & 15)]
                for key in wanted:
                    if key in current:
                        current[key][1] = True
    out: dict[int, bytes] = {}
    for start, items in pieces.items():
        out[start] = b"".join(item[0] for item in items if item[1])
        stray += sum(len(item[0]) for item in items if not item[1])
    return out, stray


def _jpeg_icc(data: bytes, segments: list[tuple[int, int, int]]) -> tuple[bytes | None, list[tuple[int, int]]]:
    """Join the colour profile pieces. Returns (profile or None, [(start, end) of each piece's data])."""
    pieces: dict[int, tuple[int, int]] = {}
    expected = None
    for marker, start, end in segments:
        if marker != 0xE2 or data[start + 4 : start + 16] != ICC_HEADER or end - start < 18:
            continue
        number, count = data[start + 16], data[start + 17]
        if expected is None:
            expected = count
        if count != expected or number in pieces or not 1 <= number <= count:
            return None, []
        pieces[number] = (start + 18, end)
    if not pieces or len(pieces) != expected:
        return None, []
    spans = [pieces[number] for number in sorted(pieces)]
    return b"".join(data[a:b] for a, b in spans), spans


def read_jpeg(data: bytes) -> Raw:
    raw = Raw("jpeg", "JPEG photo")
    segments, image_end, complete = _jpeg_segments(data)
    extended: dict[bytes, list[tuple[int, bytes]]] = {}
    seen: set[int] = set()
    stray = 0
    has_icc_block = False
    for marker, start, end in segments:
        length = struct.unpack_from(">H", data, start + 2)[0] if marker != 0xD9 else 2
        payload = data[start + 4 : start + 2 + length]
        seen.add(marker)
        if marker in _JPEG_TABLES:
            if marker in _SOF and len(payload) >= 5:
                raw.height, raw.width = struct.unpack_from(">HH", payload, 1)
        elif marker == 0xD9:
            pass
        elif marker == 0xE1 and payload.startswith(EXIF_HEADER):
            raw.exif.append(payload[6:])
        elif marker == 0xE1 and payload.startswith(XMP_HEADER):
            raw.xmp.append(payload[len(XMP_HEADER):])
        elif marker == 0xE1 and payload.startswith(XMP_EXT_HEADER):
            body = payload[len(XMP_EXT_HEADER):]
            if len(body) >= 40:
                (offset,) = struct.unpack_from(">I", body, 36)
                extended.setdefault(body[:32], []).append((offset, body[40:]))
        elif marker == 0xED and payload.startswith(b"Photoshop 3.0\x00"):
            block = iptc.photoshop_resources(payload[14:]).get(0x0404)
            if block:
                raw.iptc.append(block)
            else:
                raw.extras.append(f"a Photoshop data block ({_size(len(payload))})")
        elif marker == 0xFE:
            text = payload.decode("utf-8", "replace").strip("\x00 \n")
            raw.text.append(("Comment", text or f"{len(payload)} bytes"))
        elif marker == 0xE0 and payload.startswith(b"JFXX"):
            raw.extras.append("a second small preview picture (JFXX block)")
        elif marker == 0xE0 and payload.startswith(b"JFIF\x00"):
            if len(payload) > 14:
                raw.extras.append("a small preview picture or extra bytes inside the JFIF header")
        elif marker == 0xE2 and payload.startswith(ICC_HEADER):
            has_icc_block = True
        elif marker == 0xE2 and payload.startswith(b"MPF\x00"):
            raw.extras.append("an index of extra pictures stored after the main one (MPF)")
        elif marker == 0xEB and b"jumb" in payload[:32]:
            raw.extras.append("a content-credentials record (C2PA)")
        elif marker == 0xEE and payload.startswith(b"Adobe"):
            if len(payload) > 12:
                stray += len(payload) - 12
        elif 0xE0 <= marker <= 0xEF:
            name = payload[:24].split(b"\x00", 1)[0].decode("ascii", "replace")
            name = "".join(ch for ch in name if ch.isprintable())[:20]
            described = f' named "{name}"' if name else ""
            raw.extras.append(f"an app-specific data block{described} ({_size(len(payload))})")
        else:
            raw.extras.append(f"an unusual data block (type 0x{marker:02X}, {_size(len(payload))})")
    planned = _jpeg_tables(data, segments)
    if planned is None:
        raw.damaged = "one of its picture tables is broken"
    else:
        stray += planned[1]
    if has_icc_block:
        profile, _ = _jpeg_icc(data, segments)
        raw.icc.append(profile if profile is not None else b"")
    for parts in extended.values():
        raw.xmp.append(b"".join(chunk for _, chunk in sorted(parts)))
    if stray:
        raw.extras.append(f"{_size(stray)} of stray data or unused tables tucked in among the picture's own tables")
    trailing = len(data) - image_end
    if trailing > 0 and data[image_end:].strip(b"\x00"):
        raw.extras.append(
            f"{_size(trailing)} of extra data after the picture ends "
            "(often a depth map, a second image or a short video)"
        )
    if not raw.damaged:
        if not complete:
            raw.damaged = "it stops before the end of the picture"
        elif not (seen & _SOF) or 0xDA not in seen:
            raw.damaged = "it has no picture data leaky understands"
    return raw


def clean_jpeg(data: bytes, new_exif: bytes | None) -> bytes:
    segments, _, complete = _jpeg_segments(data)
    if not complete:
        raise LeakyError("This JPEG stops before the end of the picture.")

    def block(marker: int, payload: bytes) -> bytes:
        return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload

    out = io.BytesIO()
    out.write(b"\xff\xd8")
    jfif = next(
        (data[s + 4 : e] for m, s, e in segments if m == 0xE0 and data[s + 4 : s + 9] == b"JFIF\x00"),
        None,
    )
    if jfif is not None and len(jfif) >= 14:
        units = jfif[7] if jfif[7] <= 2 else 0
        out.write(block(0xE0, b"JFIF\x00\x01\x01" + bytes([units]) + jfif[8:12] + b"\x00\x00"))
    if new_exif:
        out.write(block(0xE1, EXIF_HEADER + new_exif))
    profile, spans = _jpeg_icc(data, segments)
    cleaned_profile = icc.scrub(profile) if profile is not None else None
    if cleaned_profile is not None:
        position = 0
        for number, (a, b) in enumerate(spans, 1):
            piece = cleaned_profile[position : position + (b - a)]
            position += b - a
            out.write(block(0xE2, ICC_HEADER + bytes([number, len(spans)]) + piece))
    adobe = next(
        (data[s + 4 : e] for m, s, e in segments if m == 0xEE and data[s + 4 : s + 9] == b"Adobe"), None
    )
    if adobe is not None and len(adobe) >= 12:
        # only the colour-transform code matters to a decoder; the rest is written fresh
        out.write(block(0xEE, b"Adobe\x00\x64" + bytes(4) + bytes([adobe[11] if adobe[11] <= 2 else 0])))
    planned = _jpeg_tables(data, segments)
    if planned is None:
        raise LeakyError("One of this JPEG's picture tables is broken.")
    for marker, start, end in segments:
        if marker not in _JPEG_TABLES:
            continue
        (length,) = struct.unpack_from(">H", data, start + 2)
        if planned[0][start]:
            out.write(block(marker, planned[0][start]))
        out.write(data[start + 2 + length : end])      # the compressed picture after a scan header
    out.write(b"\xff\xd9")
    return out.getvalue()


# ---------------------------------------------------------------------- PNG

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_PNG_PROFILE_NAME = b"ICC profile"
_PLAIN_PROFILE_NAMES = {"icc profile", "icc", "photoshop icc profile", "profile", "srgb", "display p3", ""}
_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_PNG_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}


def _png_chunks(data: bytes) -> tuple[list[tuple[bytes, int, int]], int, str]:
    chunks = []
    position = 8
    problem = "it stops before the end of the picture"
    while position + 12 <= len(data):
        (length,) = struct.unpack_from(">I", data, position)
        kind = data[position + 4 : position + 8]
        end = position + 12 + length
        if end > len(data):
            break
        (crc,) = struct.unpack_from(">I", data, end - 4)
        if zlib.crc32(data[position + 4 : end - 4]) & 0xFFFFFFFF != crc:
            problem = "part of it fails its own error check"
            break
        chunks.append((kind, position, end))
        position = end
        if kind == b"IEND":
            problem = ""
            break
    kinds = {kind for kind, _, _ in chunks}
    if not problem and not {b"IHDR", b"IDAT"} <= kinds:
        problem = "it has no picture data"
    return chunks, position, problem


def _inflate(blob: bytes, limit: int = _MAX_TEXT) -> bytes:
    try:
        return zlib.decompressobj().decompress(blob, limit)
    except zlib.error:
        return b""


def _png_profile(body: bytes) -> tuple[str, bytes | None]:
    """Name and contents of a PNG colour-profile chunk."""
    if b"\x00" not in body[:80]:
        return "", None
    name, rest = body.split(b"\x00", 1)
    if rest[:1] != b"\x00":
        return name.decode("latin-1"), None
    return name.decode("latin-1"), _inflate(rest[1:], 32 * 1024 * 1024)


def _raw_profile(text: str) -> bytes:
    """ImageMagick stores binary blocks as: name, length, then hex digits."""
    lines = text.strip().split("\n", 2)
    if len(lines) < 3:
        return b""
    try:
        return binascii.unhexlify("".join(lines[2].split()))
    except (binascii.Error, ValueError):
        return b""


def _png_rows(width: int, height: int, bits: int, interlaced: bool) -> int:
    """How many bytes the picture is once unpacked (each row has one filter byte)."""
    if not interlaced:
        return height * (1 + (width * bits + 7) // 8)
    total = 0
    for x0, y0, dx, dy in ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)):
        columns, rows = (width - x0 + dx - 1) // dx, (height - y0 + dy - 1) // dy
        if columns > 0 and rows > 0:
            total += rows * (1 + (columns * bits + 7) // 8)
    return total


def _zlib_exact(bodies: list[bytes], expected: int) -> list[bytes] | None:
    """Return the compressed picture with nothing after its end.

    `bodies` are the pieces of one compressed stream. Returns them unchanged
    when the stream unpacks to exactly `expected` bytes and ends with the last
    piece, a trimmed or re-packed version when there is extra data, and None
    when the stream is broken or too short.
    """
    engine = zlib.decompressobj()
    produced = 0
    for index, body in enumerate(bodies):
        pending = body
        try:
            while pending and not engine.eof:
                produced += len(engine.decompress(pending, 1 << 20))
                pending = engine.unconsumed_tail
                if produced > expected + (1 << 20):
                    return None
        except zlib.error:
            return None
        if engine.eof:
            if produced < expected:
                return None
            if produced == expected:
                tail = len(engine.unused_data)
                if index == len(bodies) - 1 and not tail:
                    return bodies
                kept = bodies[:index] + [body[: len(body) - tail]]
                return [piece for piece in kept if piece]
            try:
                whole = zlib.decompressobj().decompress(b"".join(bodies), expected)
            except zlib.error:
                return None
            return [zlib.compress(whole, 9)]
    return None


def _png_plan(data: bytes, chunks: list[tuple[bytes, int, int]]) -> tuple[list[tuple[bytes, bytes]], str]:
    """The chunks a cleaned PNG is made of, as (type, body). Returns (chunks, problem)."""
    def body_of(item: tuple[bytes, int, int]) -> bytes:
        return data[item[1] + 8 : item[2] - 4]

    if not chunks or chunks[0][0] != b"IHDR" or chunks[0][2] - chunks[0][1] != 25:
        return [], "it does not start with a picture header"
    header = body_of(chunks[0])
    width, height, depth, colour, packing, filtering, interlace = struct.unpack(">IIBBBBB", header)
    if (colour not in _PNG_CHANNELS or depth not in _PNG_DEPTHS[colour] or packing or filtering
            or interlace > 1 or not width or not height):
        return [], "its picture header is not valid"
    bits = depth * _PNG_CHANNELS[colour]
    top = (1 << depth) - 1
    out: list[tuple[bytes, bytes]] = [(b"IHDR", header)]
    seen: set[bytes] = set()
    palette = 0

    # animation: all of it or none of it
    frames: list[tuple[bytes, list[bytes]]] = []       # frame control, its picture pieces
    count = next((body_of(item) for item in chunks if item[0] == b"acTL"), None)
    first_picture = next((index for index, item in enumerate(chunks) if item[0] == b"IDAT"), len(chunks))
    animated = count is not None and len(count) == 8 and struct.unpack(">I", count[4:])[0] <= 0xFFFF
    animated = animated and [item[0] for item in chunks[:first_picture]].count(b"acTL") == 1
    if animated:
        number = 0
        for item in chunks:
            body = body_of(item)
            if item[0] == b"fcTL":
                if len(body) != 26:
                    animated = False
                    break
                order, w, h, x, y, _num, _den, dispose, blend = struct.unpack(">IIIIIHHBB", body)
                if order != number or not w or not h or x + w > width or y + h > height or dispose > 2 or blend > 1:
                    animated = False
                    break
                number += 1
                frames.append((body, []))
            elif item[0] == b"fdAT":
                if len(body) < 4 or not frames or struct.unpack(">I", body[:4])[0] != number:
                    animated = False
                    break
                number += 1
                frames[-1][1].append(body)
        if animated and len(frames) != struct.unpack(">I", count[:4])[0]:
            animated = False
    fixed_frames: dict[bytes, list[bytes]] = {}
    if animated:
        for control, parts in frames:
            if not parts:
                continue        # this frame is the main picture
            w, h = struct.unpack(">II", control[4:12])
            packed = _zlib_exact([part[4:] for part in parts], _png_rows(w, h, bits, bool(interlace)))
            if packed is None:
                animated = False
                break
            if len(packed) == len(parts):
                fixed_frames[control] = [part[:4] + piece for part, piece in zip(parts, packed)]
            else:
                fixed_frames[control] = [parts[0][:4] + b"".join(packed)]

    pictures = [body_of(item) for item in chunks if item[0] == b"IDAT"]
    packed = _zlib_exact(pictures, _png_rows(width, height, bits, bool(interlace)))
    if packed is None:
        return [], "its picture data is broken or cut short"
    written = False
    for item in chunks[1:]:
        kind, body = item[0], body_of(item)
        ok = False
        if kind == b"IDAT":
            if not written:
                out.extend((b"IDAT", piece) for piece in packed)
                written = True
            continue
        if kind == b"IEND":
            break
        if kind in (b"acTL", b"fcTL", b"fdAT"):
            if animated and kind == b"acTL" and not written:
                out.append((kind, body))
            elif animated and kind == b"fcTL":
                out.append((kind, body))
                out.extend((b"fdAT", piece) for piece in fixed_frames.get(body, []))
            continue
        if kind in seen or written:
            continue                # each setting once, and only before the picture
        if kind == b"PLTE":
            ok = colour == 3 and len(body) % 3 == 0 and 0 < len(body) <= 3 << depth
            palette = len(body) // 3 if ok else 0
        elif kind == b"tRNS":
            if colour == 3:
                ok = 0 < len(body) <= palette
            elif colour == 0:
                ok = len(body) == 2 and struct.unpack(">H", body)[0] <= top
            elif colour == 2:
                ok = len(body) == 6 and all(value <= top for value in struct.unpack(">HHH", body))
        elif kind == b"gAMA":
            ok = len(body) == 4 and 0 < struct.unpack(">I", body)[0] <= 10_000_000
        elif kind == b"cHRM":
            ok = len(body) == 32 and all(value <= 200_000 for value in struct.unpack(">8I", body))
        elif kind == b"sRGB":
            ok = len(body) == 1 and body[0] <= 3
        elif kind == b"sBIT":
            ok = len(body) == (3 if colour == 3 else _PNG_CHANNELS[colour]) and all(
                0 < value <= (8 if colour == 3 else depth) for value in body)
        elif kind == b"pHYs":
            ok = len(body) == 9 and body[8] <= 1 and all(value <= 100_000_000 for value in struct.unpack(">II", body[:8]))
        elif kind == b"cICP":
            ok = len(body) == 4 and body[2] == 0 and body[3] <= 1
        elif kind == b"iCCP":
            _, profile = _png_profile(body)
            cleaned = icc.scrub(profile) if profile else None
            if cleaned is not None:
                body = _PNG_PROFILE_NAME + b"\x00\x00" + zlib.compress(cleaned, 9)
                ok = True
        if ok:
            seen.add(kind)
            out.append((kind, body))
    if colour == 3 and b"PLTE" not in seen:
        return [], "it has no colour table"
    if colour == 3:
        # colours no pixel uses are not part of the picture: leave them out
        used = _png_colours(data)
        if used is None or used > palette:
            return [], "its pixels and its colour table do not match"
        used = used or palette
        for index, (kind, body) in enumerate(out):
            if kind == b"PLTE":
                out[index] = (kind, body[: 3 * used])
            elif kind == b"tRNS":
                out[index] = (kind, body[:used].rstrip(b"\xff"))
        out = [(kind, body) for kind, body in out if kind != b"tRNS" or body]
    out.append((b"IEND", b""))
    return out, ""


def _png_colours(data: bytes) -> int | None:
    """How many palette entries the pixels of a palette PNG reach.

    0 means "keep them all" (an animation). None means the picture does not decode.
    """
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as image:
            if getattr(image, "is_animated", False):
                return 0            # frames are blended on decoding, so the indexes cannot be read back
            image.load()
            return image.getextrema()[1] + 1 if image.mode == "P" else 0
    except Exception:       # Pillow raises many kinds of error for odd files
        return None


_PNG_STANDARD = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"pHYs", b"cICP",
    b"acTL", b"fcTL", b"fdAT", b"iCCP", b"eXIf", b"tIME", b"tEXt", b"zTXt", b"iTXt",
}


def read_png(data: bytes) -> Raw:
    raw = Raw("png", "PNG image")
    chunks, image_end, raw.damaged = _png_chunks(data)
    if not raw.damaged:
        raw.damaged = _png_plan(data, chunks)[1]
    for kind, start, end in chunks:
        body = data[start + 8 : end - 4]
        key = value = None
        if kind == b"IHDR" and len(body) >= 8:
            raw.width, raw.height = struct.unpack_from(">II", body)
        elif kind == b"eXIf":
            raw.exif.append(strip_exif_header(body))
        elif kind == b"tIME" and len(body) == 7:
            year, month, day, hour, minute, second = struct.unpack(">HBBBBB", body)
            raw.text.append(
                ("Last-modified time", f"{year:04d}:{month:02d}:{day:02d} {hour:02d}:{minute:02d}:{second:02d}")
            )
        elif kind == b"tEXt" and b"\x00" in body:
            key, value = body.split(b"\x00", 1)
        elif kind == b"zTXt" and b"\x00" in body:
            key, rest = body.split(b"\x00", 1)
            value = _inflate(rest[1:])
        elif kind == b"iTXt" and body.count(b"\x00") >= 3:
            key, rest = body.split(b"\x00", 1)
            compressed = rest[0] == 1
            _language, rest = rest[2:].split(b"\x00", 1)
            _translated, value = rest.split(b"\x00", 1)
            if compressed:
                value = _inflate(value)
        elif kind == b"iCCP":
            name, profile = _png_profile(body)
            raw.icc.append(profile or b"")
            if name.strip().lower() not in _PLAIN_PROFILE_NAMES:
                raw.text.append(("Colour profile label", name))
        elif kind not in _PNG_STANDARD:
            label = kind.decode("ascii", "replace")
            raw.extras.append(f'a data block named "{label}" that a picture does not need ({_size(len(body))})')
        if key is None or value is None:
            continue
        name = key.decode("latin-1").strip()
        text = value.decode("utf-8", "replace") if kind == b"iTXt" else value.decode("latin-1")
        lowered = name.lower()
        if lowered == "xml:com.adobe.xmp":
            raw.xmp.append(value)
        elif lowered.startswith("raw profile type"):
            blob = _raw_profile(text)
            if "xmp" in lowered:
                raw.xmp.append(blob)
            elif "iptc" in lowered or "8bim" in lowered:
                block = iptc.photoshop_resources(blob).get(0x0404, blob)
                raw.iptc.append(block)
            elif blob:
                raw.exif.append(strip_exif_header(blob))
        else:
            raw.text.append((name or "Text", text.strip() or f"{len(value)} bytes"))
    if len(data) - image_end > 0 and data[image_end:].strip(b"\x00") and not raw.damaged:
        raw.extras.append(f"{_size(len(data) - image_end)} of extra data after the picture ends")
    return raw


def _png_chunk(kind: bytes, body: bytes) -> bytes:
    crc = zlib.crc32(kind + body) & 0xFFFFFFFF
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)


def clean_png(data: bytes, new_exif: bytes | None) -> bytes:
    chunks, _, problem = _png_chunks(data)
    planned, problem = _png_plan(data, chunks) if not problem else ([], problem)
    if problem:
        raise LeakyError(f"This PNG is damaged: {problem}.")
    out = io.BytesIO()
    out.write(PNG_MAGIC)
    written = False
    for kind, body in planned:
        if kind == b"IDAT" and new_exif and not written:
            out.write(_png_chunk(b"eXIf", new_exif))
            written = True
        out.write(_png_chunk(kind, body))
    return out.getvalue()


# --------------------------------------------------------------------- WebP

_WEBP_PICTURE = {b"ALPH", b"VP8 ", b"VP8L"}


def _riff_chunks(data: bytes, start: int, end: int) -> tuple[list[tuple[bytes, int, int]], bool]:
    """Chunks between two offsets, and whether they fill the space exactly."""
    chunks = []
    position = start
    while position + 8 <= end:
        kind = data[position : position + 4]
        (length,) = struct.unpack_from("<I", data, position + 4)
        chunk_end = position + 8 + length
        if chunk_end > end:
            return chunks, False
        chunks.append((kind, position, chunk_end))
        position = chunk_end + (length & 1)
    return chunks, position >= end


def _webp_layout(data: bytes) -> tuple[list[tuple[bytes, int, int]], int, str]:
    (declared,) = struct.unpack_from("<I", data, 4)
    end = 8 + declared
    if declared < 4 or end > len(data):
        return [], len(data), "it stops before the end of the picture"
    chunks, whole = _riff_chunks(data, 12, end)
    if not whole:
        return chunks, end, "its internal layout is broken"
    kinds = {kind for kind, _, _ in chunks}
    if not kinds & {b"VP8 ", b"VP8L", b"ANMF"}:
        return chunks, end, "it has no picture data"
    return chunks, end, ""


def read_webp(data: bytes) -> Raw:
    raw = Raw("webp", "WebP image")
    chunks, end, raw.damaged = _webp_layout(data)
    for kind, start, chunk_end in chunks:
        body = data[start + 8 : chunk_end]
        if kind == b"VP8X" and len(body) >= 10:
            raw.width = 1 + int.from_bytes(body[4:7], "little")
            raw.height = 1 + int.from_bytes(body[7:10], "little")
            if len(body) > 10 or body[1:4] != b"\x00\x00\x00":
                raw.extras.append("stray data inside the picture's header")
        elif kind == b"VP8 " and raw.width is None and body[3:6] == b"\x9d\x01\x2a":
            width, height = struct.unpack_from("<HH", body, 6)
            raw.width, raw.height = width & 0x3FFF, height & 0x3FFF
        elif kind == b"VP8L" and raw.width is None and body[:1] == b"\x2f" and len(body) >= 5:
            (bits,) = struct.unpack_from("<I", body, 1)
            raw.width, raw.height = (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
        elif kind == b"EXIF":
            raw.exif.append(strip_exif_header(body))
        elif kind == b"XMP ":
            raw.xmp.append(body)
        elif kind == b"ICCP":
            raw.icc.append(body)
        elif kind == b"ANMF":
            inner, whole = _riff_chunks(data, start + 8 + 16, chunk_end)
            if len(body) < 16 or not whole:
                raw.damaged = raw.damaged or "one of its animation frames is broken"
            for inner_kind, _, _ in inner:
                if inner_kind not in _WEBP_PICTURE:
                    raw.extras.append("an unusual data block inside an animation frame")
        elif kind == b"ANIM":
            if len(body) > 6:
                raw.extras.append("stray data inside the animation header")
        elif kind not in _WEBP_PICTURE:
            label = kind.decode("ascii", "replace").strip()
            raw.extras.append(f'an unusual data block named "{label}" ({_size(len(body))})')
    if len(data) > end + 1 and data[end:].strip(b"\x00") and not raw.damaged:
        raw.extras.append(f"{_size(len(data) - end)} of extra data after the picture ends")
    return raw


def _webp_picture(parts: list[tuple[bytes, bytes]], width: int | None, height: int | None) -> list[tuple[bytes, bytes]] | None:
    """The chunks that make one still picture: an optional alpha layer and one image. None if broken."""
    image = next(((kind, body) for kind, body in parts if kind in (b"VP8 ", b"VP8L")), None)
    if image is None:
        return None
    kind, body = image
    if kind == b"VP8 ":
        if len(body) < 10 or body[0] & 1 or body[3:6] != b"\x9d\x01\x2a":
            return None
        if 10 + (int.from_bytes(body[:3], "little") >> 5) > len(body):
            return None
        own = struct.unpack_from("<HH", body, 6)
        width, height = width or own[0] & 0x3FFF, height or own[1] & 0x3FFF
    elif len(body) < 5 or body[0] != 0x2F or body[4] >> 5:
        return None
    out = []
    alpha = next((part for part in parts if part[0] == b"ALPH"), None)
    if alpha is not None and kind == b"VP8 " and parts.index(alpha) < parts.index(image) and alpha[1]:
        layer = alpha[1]
        method = layer[0] & 3
        if layer[0] >> 6 or method > 1 or (method == 0 and len(layer) != 1 + (width or 0) * (height or 0)):
            return None
        out.append(alpha)
    out.append(image)
    if not _webp_decodes(out, width or 0, height or 0):
        return None                      # a picture or see-through layer that does not decode is not one
    return out


def _webp_decodes(parts: list[tuple[bytes, bytes]], width: int, height: int) -> bool:
    """True when these chunks really decode to a picture (with its see-through layer, if it has one)."""
    from PIL import Image

    body = b"WEBP"
    layered = parts[0][0] == b"ALPH"
    if layered:
        if not width or not height:
            return False
        body += b"VP8X" + struct.pack("<I", 10) + bytes([0x10, 0, 0, 0]) \
            + (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
    for kind, part in parts:
        body += kind + struct.pack("<I", len(part)) + part + (b"\x00" if len(part) & 1 else b"")
    try:
        with Image.open(io.BytesIO(b"RIFF" + struct.pack("<I", len(body)) + body)) as image:
            image.load()
            return image.format == "WEBP" and (not layered or image.mode == "RGBA")
    except Exception:       # Pillow raises many kinds of error for odd files
        return False


def clean_webp(data: bytes, new_exif: bytes | None) -> bytes:
    chunks, _, problem = _webp_layout(data)
    if problem:
        raise LeakyError(f"This WebP is damaged: {problem}.")

    def chunk(kind: bytes, body: bytes) -> bytes:
        return kind + struct.pack("<I", len(body)) + body + (b"\x00" if len(body) & 1 else b"")

    parts = [(kind, data[start + 8 : end]) for kind, start, end in chunks]
    header = next((body for kind, body in parts if kind == b"VP8X" and len(body) >= 10), None)
    profile = next((body for kind, body in parts if kind == b"ICCP"), None)
    profile = icc.scrub(profile) if profile is not None and header is not None else None
    animated = header is not None and bool(header[0] & 0x02) and any(kind == b"ANMF" for kind, _ in parts)
    body = io.BytesIO()
    pictures: list[tuple[bytes, bytes]] = []
    if animated:
        timing = next((part for kind, part in parts if kind == b"ANIM" and len(part) >= 6), None)
        if timing is None:
            raise LeakyError("This WebP is damaged: its animation has no header.")
        pictures.append((b"ANIM", timing[:6]))
        for kind, part in parts:
            if kind != b"ANMF":
                continue
            if len(part) < 16 or part[15] >> 2:
                raise LeakyError("This WebP is damaged: one of its animation frames is broken.")
            inner, whole = _riff_chunks(part, 16, len(part))
            frame = _webp_picture([(k, part[s + 8 : e]) for k, s, e in inner],
                                  1 + int.from_bytes(part[6:9], "little"), 1 + int.from_bytes(part[9:12], "little"))
            if not whole or frame is None:
                raise LeakyError("This WebP is damaged: one of its animation frames is broken.")
            pictures.append((b"ANMF", part[:16] + b"".join(chunk(k, v) for k, v in frame)))
    else:
        size = (1 + int.from_bytes(header[4:7], "little"), 1 + int.from_bytes(header[7:10], "little")) if header else (None, None)
        still = _webp_picture(parts, *size)
        if still is None:
            raise LeakyError("This WebP is damaged: its picture data is not valid.")
        pictures = still
    if header is not None:
        flags = (0x02 if animated else 0) | (header[0] & 0x10)
        if not animated and pictures[0][0] != b"ALPH" and pictures[-1][0] == b"VP8 ":
            flags &= ~0x10
        if profile is not None:
            flags |= 0x20
        if new_exif:
            flags |= 0x08
        body.write(chunk(b"VP8X", bytes([flags, 0, 0, 0]) + header[4:10]))
        if profile is not None:
            body.write(chunk(b"ICCP", profile))
    for kind, part in pictures:
        body.write(chunk(kind, part))
    if new_exif and header is not None:
        body.write(chunk(b"EXIF", new_exif))
    content = b"WEBP" + body.getvalue()
    return b"RIFF" + struct.pack("<I", len(content)) + content


# --------------------------------------------------------------------- TIFF

RAW_SUFFIXES = {".dng", ".cr2", ".nef", ".arw", ".orf", ".rw2", ".pef", ".srw"}


def read_tiff(data: bytes) -> Raw:
    raw = Raw("tiff", "TIFF image")
    raw.exif.append(data)
    parsed = parse_tiff(data)
    first = parsed["ifd0"]
    if parsed["bad"] or 0x0100 not in first:
        raw.damaged = "part of it points outside the file"
    else:
        offsets, counts = first.get(0x0111, first.get(0x0144)), first.get(0x0117, first.get(0x0145))
        offsets = offsets if isinstance(offsets, tuple) else (offsets,)
        counts = counts if isinstance(counts, tuple) else (counts,)
        if any(not isinstance(a, int) or not isinstance(b, int) or a + b > len(data)
               for a, b in zip(offsets, counts)):
            raw.damaged = "it stops before the end of the picture"
    profile = first.get(0x8773)
    if isinstance(profile, bytes):
        raw.icc.append(profile)
    width, height = first.get(0x0100), first.get(0x0101)
    if isinstance(width, int) and isinstance(height, int):
        raw.width, raw.height = width, height
    packet = first.get(0x02BC)
    if isinstance(packet, bytes) and packet.strip(b"\x00 "):
        raw.xmp.append(packet)
    block = first.get(0x83BB)
    if isinstance(block, tuple):      # some writers store IPTC as 32-bit numbers
        endian = "<" if data[:2] == b"II" else ">"
        block = struct.pack(endian + "I" * len(block), *block)
    if isinstance(block, bytes) and block.strip(b"\x00"):
        raw.iptc.append(block)
    photoshop = first.get(0x8649)
    if isinstance(photoshop, bytes):
        inner = iptc.photoshop_resources(photoshop).get(0x0404)
        if inner:
            raw.iptc.append(inner)
    return raw


def clean_tiff(source: str, new_exif: bytes | None) -> memoryview:
    """Re-save the pixels (losslessly) into a fresh TIFF with no extra tags."""
    from PIL import Image, ImageSequence, TiffImagePlugin

    lossless = {"raw", "tiff_lzw", "tiff_adobe_deflate", "tiff_deflate", "packbits", "group3", "group4"}
    try:
        with Image.open(source) as image:
            if image.format != "TIFF":
                raise LeakyError("This file did not open as a TIFF image.")
            compression = image.info.get("compression", "raw")
            if compression not in lossless:
                compression = "tiff_adobe_deflate"
            profile = image.info.get("icc_profile")
            dpi = image.info.get("dpi")
            shapes = []
            options: dict[str, object] = {"format": "TIFF", "compression": compression}
            profile = icc.scrub(profile) if profile else None
            if profile:
                options["icc_profile"] = profile
            if dpi:
                options["dpi"] = dpi
            out = io.BytesIO()
            pages = getattr(image, "n_frames", 1)
            if pages > 1000:
                raise LeakyError("This TIFF has more pages than leaky is willing to rewrite.")
            # one page in memory at a time
            writer = TiffImagePlugin.AppendingTiffWriter(out) if pages > 1 else None
            for index, frame in enumerate(ImageSequence.Iterator(image)):
                depth = frame.tag_v2.get(258, (1,))
                depth = depth if isinstance(depth, tuple) else (depth,)
                shapes.append((frame.size, tuple(depth), frame.tag_v2.get(339)))
                if frame.size[0] * frame.size[1] * max(1, sum(depth) // 8) > 256 * 1024 * 1024:
                    raise LeakyError(
                        "This TIFF is too large for leaky to rewrite in memory.",
                        "Open it in an image editor and export it as a JPEG or PNG, then clean that.",
                    )
                copy = frame.copy()
                copy.info = {}
                extra = {"exif": EXIF_HEADER + new_exif} if new_exif and index == 0 else {}
                copy.save(writer or out, **options, **extra)
                if writer is not None:
                    writer.newFrame()
                del copy
    except LeakyError:
        raise
    except Exception as error:  # Pillow raises many kinds of error for odd files
        raise LeakyError(
            "leaky could not rewrite this TIFF file.",
            "Open it in an image editor and export it as a JPEG or PNG, then clean that.",
        ) from error
    # Pillow reads some TIFFs at a lower precision than they are stored in. Check nothing was lost.
    out.seek(0)
    with Image.open(out) as check:
        after = []
        for frame in ImageSequence.Iterator(check):
            depth = frame.tag_v2.get(258, (1,))
            after.append((frame.size, tuple(depth) if isinstance(depth, tuple) else (depth,), frame.tag_v2.get(339)))
    if [(size, depth, kind or 1) for size, depth, kind in after] != [(size, depth, kind or 1) for size, depth, kind in shapes]:
        raise LeakyError(
            "leaky cannot rewrite this TIFF without lowering its quality (it stores more colour detail than "
            "leaky's image library can save). No file was written.",
            "Open it in an image editor, export a copy without metadata, and check that copy with leaky.",
        )
    return out.getbuffer()
