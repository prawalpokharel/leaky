"""IPTC-IIM records, the older caption/credit block used by news software."""

from __future__ import annotations

import struct

# record 2 dataset number -> short name
NAMES = {
    5: "title", 25: "keywords", 40: "instructions", 55: "date", 60: "time",
    65: "program", 80: "byline", 85: "byline_title", 90: "city",
    92: "sublocation", 95: "state", 100: "country_code", 101: "country",
    103: "job_id", 105: "headline", 110: "credit", 115: "source",
    116: "copyright", 118: "contact", 120: "caption", 122: "writer",
}


def photoshop_resources(block: bytes) -> dict[int, bytes]:
    """Split a Photoshop "8BIM" block into its numbered resources."""
    found: dict[int, bytes] = {}
    position = 0
    while position + 12 <= len(block):
        if block[position : position + 4] != b"8BIM":
            break
        (number,) = struct.unpack_from(">H", block, position + 4)
        name_length = block[position + 6]
        position += 6 + ((1 + name_length + 1) & ~1)
        if position + 4 > len(block):
            break
        (size,) = struct.unpack_from(">I", block, position)
        position += 4
        found[number] = block[position : position + size]
        position += (size + 1) & ~1
    return found


def parse_iim(stream: bytes) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    raw: list[tuple[int, int, bytes]] = []
    position = 0
    while position + 5 <= len(stream):
        if stream[position] != 0x1C:
            position += 1
            continue
        record, dataset, size = struct.unpack_from(">BBH", stream, position + 1)
        position += 5
        if size & 0x8000:
            break
        raw.append((record, dataset, stream[position : position + size]))
        position += size
    is_utf8 = any(r == 1 and d == 90 and v.startswith(b"\x1b%G") for r, d, v in raw)
    for record, dataset, value in raw:
        if record != 2 or dataset == 0:
            continue
        name = NAMES.get(dataset, f"field_{dataset}")
        if is_utf8:
            text = value.decode("utf-8", "replace")
        else:
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError:
                text = value.decode("latin-1")
        text = text.strip("\x00 ").strip()
        if text:
            fields.setdefault(name, []).append(text)
    return fields
