"""What a file reader hands to the analyser: the raw metadata blocks."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Raw:
    kind: str                      # jpeg, png, webp, tiff, heif, video
    label: str                     # shown to the reader, e.g. "JPEG photo"
    width: int | None = None
    height: int | None = None
    exif: list[bytes] = field(default_factory=list)   # TIFF blocks
    xmp: list[bytes] = field(default_factory=list)
    iptc: list[bytes] = field(default_factory=list)   # IIM streams
    text: list[tuple[str, str]] = field(default_factory=list)   # key, value
    extras: list[str] = field(default_factory=list)   # plain-English notes
    blocked: list[str] = field(default_factory=list)  # things clean cannot remove
    times: list[int] = field(default_factory=list)    # video clock values, unix seconds
    plan: list[tuple[int, bytes, str]] = field(default_factory=list)  # video patches
    icc: list[bytes] = field(default_factory=list)    # colour profiles, for reporting
    damaged: str = ""              # why the file could not be read to the end
    unsure: str = ""               # why leaky cannot vouch for this file (layout it has no checklist for)
    end: int = 0                   # where the real content ends (cut the file here)
    highest: int = 0               # video: the furthest point its sample tables refer to
