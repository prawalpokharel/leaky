"""Colour (ICC) profiles: keep the colour data, drop everything that is text.

A profile is kept because without it colours can look wrong. But a profile
also has free-text fields: a description, a copyright line, a device maker
and model, a creation date, and room for private tags. A profile made for one
particular monitor can carry that monitor's name and serial number.

`scrub` rewrites a profile in place, byte for byte the same length:

  * the tags that hold colour numbers are checked and kept;
  * the description and copyright are replaced with fixed text, unless they
    are one of the standard, widely shared values;
  * every other tag is removed from the table and its bytes are zeroed;
  * the header's date, maker, model, creator and ID are zeroed;
  * any byte that belongs to no kept tag is zeroed.

A block that does not parse as a profile is not kept at all.
"""

from __future__ import annotations

import re
import struct

# Tags that hold the numbers defining the colours. Calibration tables for one
# particular screen (vcgt), measurement notes (meas, view, tech) and every
# other tag are not copied.
_COLOUR_TAGS = {
    b"rXYZ", b"gXYZ", b"bXYZ", b"wtpt", b"chad",
    b"rTRC", b"gTRC", b"bTRC", b"kTRC", b"A2B0", b"A2B1", b"A2B2", b"B2A0",
    b"B2A1", b"B2A2", b"cicp",
}
_CLASSES = {b"scnr", b"mntr", b"prtr", b"link", b"spac", b"abst", b"nmcl"}
_SPACES = {b"XYZ ", b"Lab ", b"Luv ", b"YCbr", b"Yxy ", b"RGB ", b"GRAY", b"HSV ", b"HLS ", b"CMYK", b"CMY "}
_PLATFORMS = {b"APPL", b"MSFT", b"SGI ", b"SUNW", bytes(4)}
_D50 = bytes.fromhex("0000f6d6000100000000d32d")       # the one light source every profile is defined under
_PARA_COUNT = {0: 1, 1: 3, 2: 4, 3: 5, 4: 7}

GENERIC_NAME = "Colour profile"
GENERIC_COPYRIGHT = "No copyright information"

# Descriptions that name a public standard, not a person or a device.
_STANDARD_NAME = re.compile(
    r"(sRGB( IEC ?61966-2[.-]1)?( black scaled)?|sRGB built-in|sRGB2014|sRGB v4.*|c2|uRGB|"
    r"Display P3|DCI[- ]P3.{0,20}|Adobe RGB \(1998\)|Apple RGB|ColorMatch RGB|ProPhoto RGB|"
    r"ROMM[- ]RGB.{0,30}|Rec\.? ?(709|2020|601).{0,30}|ITU-R BT\.?(709|2020).{0,30}|"
    r"Generic (RGB|Gray|CMYK|Lab|XYZ)( Gamma [\d.]+)? Profile|Gray Gamma [\d.]+|"
    r"Dot Gain \d+%|e-sRGB|GIMP built-in sRGB|Colour profile|ICC profile|Profile)",
    re.IGNORECASE,
)
# Copyright lines of the organisations that publish the standard profiles.
_STANDARD_COPYRIGHT = re.compile(
    r"(copyright|\(c\)|©)?[ ,.]*(\(c\)|©)?[ ,.]*[\d ,-]*"
    r"(Apple( Computer)?|Hewlett-Packard|Adobe Systems|Google|Microsoft|"
    r"International Color Consortium|Eastman Kodak|No copyright information)"
    r"( Inc\.?| Company| Incorporated| Corporation|, Inc\.?)?[ ,.]*[\d ,-]*[ ,.]*"
    r"(all rights reserved\.?)?[ ,.]*(No copyright, use freely\.?)?",
    re.IGNORECASE,
)
_PUBLIC = re.compile(r"(no copyright, use freely|no copyright( information)?|public domain|CC0)[ .]*", re.IGNORECASE)
_FALLBACKS = {b"desc": (GENERIC_NAME, "Profile", ""), b"cprt": (GENERIC_COPYRIGHT, "No copyright", "")}


def _tags(blob: bytes) -> list[tuple[bytes, int, int]] | None:
    """Return the tag table, or None when the block is not a sound profile."""
    if len(blob) < 132 or blob[36:40] != b"acsp":
        return None
    (size,) = struct.unpack_from(">I", blob, 0)
    (count,) = struct.unpack_from(">I", blob, 128)
    if size < 132 or size > len(blob) or count > 256:
        return None
    table_end = 132 + 12 * count
    if table_end > size:
        return None
    tags = []
    for index in range(count):
        signature, offset, length = struct.unpack_from(">4sII", blob, 132 + 12 * index)
        if offset < table_end or length < 8 or offset + length > size:
            return None
        tags.append((signature, offset, length))
    return tags


def _read_text(blob: bytes, offset: int, length: int) -> str:
    kind = blob[offset : offset + 4]
    body = blob[offset : offset + length]
    try:
        if kind == b"desc" and length >= 12:
            (count,) = struct.unpack_from(">I", body, 8)
            return body[12 : 12 + min(count, length - 12)].split(b"\x00", 1)[0].decode("latin-1")
        if kind == b"text":
            return body[8:].split(b"\x00", 1)[0].decode("latin-1")
        if kind == b"mluc" and length >= 28:
            (records,) = struct.unpack_from(">I", body, 8)
            if records:
                size, start = struct.unpack_from(">II", body, 20)
                return body[start : start + size].decode("utf-16-be", "replace")
    except (struct.error, UnicodeDecodeError):
        pass
    return ""


def _text_tag(kind: bytes, text: str, length: int) -> bytes | None:
    """A text tag of exactly `length` bytes holding `text`, or None if it cannot fit."""
    plain = text.encode("ascii")
    if kind == b"desc":
        body = b"desc" + bytes(4) + struct.pack(">I", len(plain) + 1) + plain + b"\x00"
        body += bytes(4 + 4 + 2 + 1 + 67)       # empty Unicode and script-code parts
    elif kind == b"mluc":
        wide = text.encode("utf-16-be")
        body = b"mluc" + bytes(4) + struct.pack(">II", 1, 12) + b"enUS" + struct.pack(">II", len(wide), 28) + wide
    elif kind == b"text":
        body = b"text" + bytes(4) + plain + b"\x00"
    else:
        return None
    return body.ljust(length, b"\x00") if len(body) <= length else None


def _curve(blob: bytes) -> int | None:
    """Length of the curve at the start of `blob`, or None if it is not one."""
    kind = blob[:4]
    if kind == b"curv" and len(blob) >= 12:
        need = 12 + 2 * struct.unpack_from(">I", blob, 8)[0]
    elif kind == b"para" and len(blob) >= 12 and struct.unpack_from(">H", blob, 8)[0] in _PARA_COUNT:
        need = 12 + 4 * _PARA_COUNT[struct.unpack_from(">H", blob, 8)[0]]
    else:
        return None
    return need if need <= len(blob) else None


def _table_tag(blob: bytes) -> bytes | None:
    """A colour lookup table (old or new style) with only its real contents."""
    kind = blob[:4]
    if len(blob) < 32:
        return None
    inputs, outputs = blob[8], blob[9]
    if not 1 <= inputs <= 8 or not 1 <= outputs <= 8:
        return None
    if kind in (b"mft1", b"mft2"):
        cells = blob[10] ** inputs * outputs
        if kind == b"mft1":
            need = 48 + 256 * inputs + cells + 256 * outputs
        else:
            if len(blob) < 52:
                return None
            before, after = struct.unpack_from(">HH", blob, 48)
            need = 52 + 2 * (before * inputs + cells + after * outputs)
        return blob[:10] + blob[10:11] + b"\x00" + blob[12:need] if need <= len(blob) else None
    out = bytearray(len(blob))
    out[:10] = blob[:10]
    out[12:32] = blob[12:32]
    spans: list[tuple[int, int]] = [(0, 32)]
    first, matrix, middle, grid, last = struct.unpack_from(">IIIII", blob, 12)
    forward = kind == b"mAB "
    for offset, count in ((first, outputs if forward else inputs), (middle, 3), (last, inputs if forward else outputs)):
        position = offset
        for _ in range(count if offset else 0):
            if position > len(blob):
                return None
            size = _curve(blob[position:])
            if size is None:
                return None
            spans.append((position, position + size))
            position += size + (-size % 4)
    if matrix:
        spans.append((matrix, matrix + 48))
    if grid:
        if grid + 20 > len(blob) or blob[grid + 16] not in (1, 2):
            return None
        cells = outputs * blob[grid + 16]
        for points in blob[grid : grid + inputs]:
            cells *= points
            if cells > len(blob):
                return None
        out[grid : grid + inputs] = blob[grid : grid + inputs]
        out[grid + 16] = blob[grid + 16]
        spans.append((grid, grid + 20))
        spans.append((grid + 20, grid + 20 + cells))
    spans.sort()
    for (_a, end), (start, _b) in zip(spans, spans[1:]):
        if end > start:
            return None
    if spans[-1][1] > len(blob):
        return None
    for start, end in spans[1:]:
        if (start, end) != (grid, grid + 20):
            out[start:end] = blob[start:end]
    return bytes(out)


def _plausible_curve(blob: bytes, size: int) -> bool:
    """A tone curve is a gamma value, a few bounded parameters, or a table that only goes one way."""
    if blob[:4] == b"para":
        return all(abs(value) <= 16 << 16 for value in struct.unpack_from(f">{(size - 12) // 4}i", blob, 12))
    values = struct.unpack_from(f">{(size - 12) // 2}H", blob, 12)
    if len(values) == 1:
        return 26 <= values[0] <= 2560            # gamma 0.1 to 10
    rising = all(b >= a for a, b in zip(values, values[1:]))
    return len(values) <= 4096 and (rising or all(b <= a for a, b in zip(values, values[1:])))


def _colour_tag(blob: bytes) -> bytes | None:
    """The real contents of a numeric tag, or None if it is malformed, implausible or not numeric."""
    kind = blob[:4]
    if kind == b"XYZ ":
        if len(blob) < 20 or any(abs(value) > 2 << 16 for value in struct.unpack_from(">3i", blob, 8)):
            return None
        return blob[:4] + bytes(4) + blob[8:20]
    if kind in (b"curv", b"para"):
        size = _curve(blob)
        if size is None or not _plausible_curve(blob, size):
            return None
        return blob[:4] + bytes(4) + blob[8:size]
    if kind == b"sf32":
        if len(blob) < 44 or any(abs(value) > 4 << 16 for value in struct.unpack_from(">9i", blob, 8)):
            return None
        return blob[:4] + bytes(4) + blob[8:44]
    if kind == b"cicp":
        return blob[:4] + bytes(4) + blob[8:12] if len(blob) >= 12 and blob[11] <= 1 else None
    if kind in (b"mft1", b"mft2", b"mAB ", b"mBA "):
        return _table_tag(blob)
    return None


def describe(blob: bytes) -> tuple[str, str] | None:
    """(description, copyright) of a profile, or None if it is not a profile."""
    tags = _tags(blob)
    if tags is None:
        return None
    found = {b"desc": "", b"cprt": ""}
    for signature, offset, length in tags:
        if signature in found and not found[signature]:
            found[signature] = _read_text(blob, offset, length).strip()
    return found[b"desc"], found[b"cprt"]


def personal_details(blob: bytes) -> list[tuple[str, str]]:
    """What in this profile is worth telling the reader about."""
    tags = _tags(blob)
    if tags is None:
        return [("Colour profile", "a block labelled as a colour profile that is not one")]
    out = []
    name, owner = describe(blob) or ("", "")
    if name and not _STANDARD_NAME.fullmatch(name):
        out.append(("Colour profile name", name))
    if owner and not (_STANDARD_COPYRIGHT.fullmatch(owner) or _PUBLIC.fullmatch(owner)):
        out.append(("Colour profile copyright", owner))
    extra = sorted({sig.decode("latin-1") for sig, _, _ in tags if sig not in _COLOUR_TAGS | {b"desc", b"cprt"}})
    if extra:
        out.append(("Colour profile extras", f"{len(extra)} non-colour fields ({', '.join(extra[:6])})"))
    if any(blob[48:56]) and blob[48:52] not in (b"appl", b"APPL", b"none", b"ADBE", b"GOOG", b"IEC ", b"MSFT"):
        out.append(("Colour profile device", "a device maker and model code"))
    return out


def scrub(blob: bytes) -> bytes | None:
    """Return a same-length profile with every text field neutralised.

    Returns None when the block is not a sound profile. The caller then drops it.
    """
    tags = _tags(blob)
    if tags is None:
        return None
    (size,) = struct.unpack_from(">I", blob, 0)
    out = bytearray(len(blob))
    out[:128] = blob[:128]
    if blob[12:16] not in _CLASSES or blob[16:20] not in _SPACES or blob[20:24] not in (b"XYZ ", b"Lab ") \
            or blob[8] not in (2, 4, 5) or struct.unpack_from(">I", blob, 64)[0] > 3:
        return None
    out[4:8] = bytes(4)           # the software that made it
    out[10:12] = bytes(2)
    if blob[40:44] not in _PLATFORMS:
        out[40:44] = bytes(4)
    out[44:48] = bytes(4)         # flags
    out[56:64] = bytes(8)         # device attributes
    out[68:80] = _D50
    out[24:36] = bytes(12)        # creation date
    out[48:56] = bytes(8)         # device maker and model
    out[80:100] = bytes(20)       # creator and profile ID
    out[100:128] = bytes(28)      # reserved
    kept: list[tuple[bytes, int, int]] = []
    written: set[int] = set()
    for signature, offset, length in tags:
        if signature in (b"desc", b"cprt"):
            current = _read_text(blob, offset, length).strip()
            if signature == b"desc":
                standard = bool(_STANDARD_NAME.fullmatch(current))
            else:
                standard = bool(_STANDARD_COPYRIGHT.fullmatch(current) or _PUBLIC.fullmatch(current))
            kind = blob[offset : offset + 4]
            body = None
            if standard and current.isascii():
                body = _text_tag(kind, current, length)
            for fallback in _FALLBACKS[signature]:
                if body is None:
                    body = _text_tag(kind, fallback, length)
            if body is None:
                continue
            if offset not in written:
                out[offset : offset + length] = body
                written.add(offset)
            kept.append((signature, offset, length))
        elif signature in _COLOUR_TAGS:
            body = _colour_tag(blob[offset : offset + length])
            if body is None:
                return None         # a profile with a broken colour table is worse than none
            if offset not in written:
                out[offset : offset + len(body)] = body
                written.add(offset)
            kept.append((signature, offset, length))
    if not any(signature in _COLOUR_TAGS for signature, _, _ in kept):
        return None
    struct.pack_into(">I", out, 128, len(kept))
    for index, (signature, offset, length) in enumerate(kept):
        struct.pack_into(">4sII", out, 132 + 12 * index, signature, offset, length)
    del size
    return bytes(out)
