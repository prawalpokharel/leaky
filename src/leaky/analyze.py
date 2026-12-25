"""Turn raw metadata blocks into plain-English findings and a leak score."""

from __future__ import annotations

import io
import math
import os
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from leaky import formats, geo, icc, iptc, isobmff, xmp
from leaky.errors import LeakyError
from leaky.exif import TAG_ORIENTATION, build_exif, parse_tiff, thumbnail_bytes
from leaky.raw import Raw

SECTIONS = ["where", "when", "device", "software", "who", "ids", "thumbnail", "other"]
TITLES = {
    "where": "WHERE YOU WERE",
    "when": "WHEN",
    "device": "WHAT YOU SHOT IT WITH",
    "software": "SOFTWARE",
    "who": "WHO",
    "ids": "SERIAL NUMBERS AND IDS",
    "thumbnail": "HIDDEN PREVIEW PICTURE",
    "other": "ALSO INSIDE",
}

# Tags that only describe how the pixels are stored. They say nothing about
# the person, so they are neither reported nor removed.
_STRUCTURAL_IFD0 = {
    0x00FE, 0x00FF, 0x0100, 0x0101, 0x0102, 0x0103, 0x0106, 0x010A, 0x0111, 0x0112,
    0x0115, 0x0116, 0x0117, 0x0118, 0x0119, 0x011A, 0x011B, 0x011C, 0x0128,
    0x013D, 0x0140, 0x0141, 0x0142, 0x0143, 0x0144, 0x0145, 0x014A, 0x0152,
    0x0153, 0x0211, 0x0212, 0x0213, 0x0214, 0x8769, 0x8773, 0x8825,
}
_STRUCTURAL_EXIF = {0x9000, 0x9101, 0xA000, 0xA001, 0xA002, 0xA003, 0xA005}
_SETTINGS_EXIF = {
    0x829A, 0x829D, 0x8822, 0x8827, 0x8830, 0x8832, 0x9201, 0x9202, 0x9203, 0x9204,
    0x9205, 0x9207, 0x9208, 0x9209, 0x920A, 0xA20E, 0xA20F, 0xA210, 0xA215, 0xA217,
    0xA300, 0xA301, 0xA401, 0xA402, 0xA403, 0xA404, 0xA405, 0xA406, 0xA407, 0xA408,
    0xA409, 0xA40A, 0xA40C, 0xA432, 0x9102, 0x9214, 0xA460, 0x8833, 0x8834, 0x8831,
}


@dataclass
class Gps:
    lat: float
    lon: float
    altitude: float | None = None
    facing: float | None = None
    speed_kmh: float | None = None
    error_m: float | None = None


@dataclass
class Taken:
    when: datetime                 # the clock time written by the device
    offset_minutes: int | None     # minutes east of UTC, when known
    inferred: bool = False         # offset worked out from the GPS clock
    is_utc: bool = False


@dataclass
class Analysis:
    path: str
    raw: Raw
    file_size: int
    sections: dict[str, list[tuple[str, str]]] = field(
        default_factory=lambda: {name: [] for name in SECTIONS}
    )
    gps: Gps | None = None
    place: geo.Place | None = None
    taken: Taken | None = None
    thumbnail: bytes | None = None
    orientation: int = 1
    keepable: dict[str, str] = field(default_factory=dict)
    exif_tags: set[tuple[str, int]] = field(default_factory=set)
    score: int = 0
    breakdown: list[tuple[str, int]] = field(default_factory=list)
    damaged: str = ""              # set when the file could not be read to the end
    unsure: str = ""               # set when the layout is one leaky cannot vouch for
    unread: bool = False           # set when a metadata block is present but cannot be parsed

    def add(self, section: str, label: str, value: object) -> None:
        text = " ".join(str(value).split())
        if not text:
            return
        if len(text) > 160:
            text = text[:157] + "..."
        entry = (label, text)
        bucket = self.sections[section]
        if not any(l == label and text.lower() in v.lower() for l, v in bucket):
            bucket.append(entry)

    @property
    def level(self) -> str:
        if self.damaged:
            return "DAMAGED"
        if self.unsure:
            return "UNCHECKED"
        if self.score == 0:
            return "CLEAN"
        if self.score < 30:
            return "LOW"
        if self.score < 60:
            return "MEDIUM"
        return "HIGH"


# ---------------------------------------------------------------- detection

def sniff(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            head = handle.read(32)
    except FileNotFoundError:
        raise LeakyError(
            f"There is no file called {path!r}.",
            "Check the spelling, or drag the photo into the terminal window to paste its full path.",
        ) from None
    except IsADirectoryError:
        raise LeakyError(
            f"{path!r} is a folder.", f"To check every photo inside it, run: leaky scan {_quote(path)}"
        ) from None
    except PermissionError:
        raise LeakyError(
            f"Your computer would not let leaky open {path!r}.",
            "Check that you are allowed to read the file.",
        ) from None
    except OSError as error:
        raise LeakyError(f"{path!r} could not be opened ({error.strerror or error}).") from None
    if head[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if head[:8] == formats.PNG_MAGIC:
        return "png"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if head[4:8] == b"ftyp":
        brands = {head[8:12]} | {head[i : i + 4] for i in range(16, len(head) - 3, 4)}
        if head[8:12] in isobmff.HEIF_BRANDS or (brands & {b"heic", b"mif1", b"avif"} and head[8:12] not in (b"isom", b"mp42", b"qt  ")):
            return "heif"
        return "video"
    if head[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip"):
        return "video"
    if not head:
        raise LeakyError(f"{path!r} is an empty file.")
    raise LeakyError(
        f"leaky does not recognise {os.path.basename(path)!r} as a photo or video it can read.",
        "It reads JPEG, HEIC, PNG, TIFF, WebP and AVIF photos, and MP4 and MOV videos.",
    )


def _quote(path: str) -> str:
    return f'"{path}"' if re.search(r"[^\w./~-]", path) else path


def read_raw(path: str) -> Raw:
    kind = sniff(path)
    try:
        if kind == "video":
            return isobmff.read_video(path)
        with open(path, "rb") as handle:
            data = handle.read()
        reader = {
            "jpeg": formats.read_jpeg, "png": formats.read_png, "webp": formats.read_webp,
            "tiff": formats.read_tiff, "heif": isobmff.read_heif,
        }[kind]
        return reader(data)
    except LeakyError:
        raise
    except (OSError, ValueError, IndexError, KeyError, OverflowError, MemoryError, RecursionError, struct.error) as error:
        if os.environ.get("LEAKY_DEBUG"):
            raise
        raise LeakyError(
            f"{os.path.basename(path)!r} looks damaged, so leaky could not read it.",
            "Try opening it in a photo viewer. If it opens there, export a fresh copy and try again.",
        ) from error


# ------------------------------------------------------------------ helpers

def _clean_text(value: object) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return "".join(ch for ch in str(value) if ch.isprintable() or ch == " ").strip()


def _utf16(value: object) -> str:
    if isinstance(value, bytes):
        return _clean_text(value.decode("utf-16-le", "replace").split("\x00", 1)[0])
    return ""


def _user_comment(value: object) -> str:
    if not isinstance(value, bytes) or len(value) <= 8:
        return ""
    code, body = value[:8], value[8:]
    if code.startswith(b"UNICODE"):
        for encoding in ("utf-16-be", "utf-16-le"):
            text = body.decode(encoding, "replace")
            if sum(ch.isascii() for ch in text) >= len(text) * 0.6:
                return _clean_text(text.strip("\x00"))
        return ""
    return _clean_text(body.decode("utf-8", "replace").strip("\x00"))


def _degrees(value: object, ref: object) -> float | None:
    if not isinstance(value, tuple) or len(value) < 3 or any(part is None for part in value[:3]):
        return None
    number = value[0] + value[1] / 60 + value[2] / 3600
    if isinstance(ref, str) and ref[:1].upper() in ("S", "W"):
        number = -number
    return number


def _xmp_degrees(text: str) -> float | None:
    match = re.fullmatch(r"\s*(\d+),(\d+(?:\.\d+)?)(?:,(\d+(?:\.\d+)?))?\s*([NSEW])\s*", text)
    if match:
        number = int(match.group(1)) + float(match.group(2)) / 60 + float(match.group(3) or 0) / 3600
        return -number if match.group(4) in "SW" else number
    try:
        return float(text)
    except ValueError:
        return None


def _valid(lat: float | None, lon: float | None) -> bool:
    if lat is None or lon is None or math.isnan(lat) or math.isnan(lon):
        return False
    if abs(lat) > 90 or abs(lon) > 180:
        return False
    return not (abs(lat) < 1e-9 and abs(lon) < 1e-9)


def _number(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)) and not (isinstance(value, float) and math.isnan(value)):
        return float(value)
    return None


def _parse_exif_time(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    match = re.match(r"(\d{4})[:\-/](\d{2})[:\-/](\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?", text.strip())
    if not match:
        return None
    try:
        parts = [int(part) if part else 0 for part in match.groups()]
        return datetime(*parts) if parts[0] > 0 else None
    except ValueError:
        return None


def _parse_offset(text: object) -> int | None:
    if not isinstance(text, str):
        return None
    text = text.strip()
    if text.upper() == "Z":
        return 0
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text)
    if not match:
        return None
    minutes = int(match.group(2)) * 60 + int(match.group(3))
    return -minutes if match.group(1) == "-" else minutes


def _parse_iso_time(text: str) -> Taken | None:
    match = re.match(
        r"(\d{4})-(\d{2})(?:-(\d{2}))?(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?)?",
        text.strip(),
    )
    if not match:
        return None
    try:
        when = datetime(
            int(match.group(1)), int(match.group(2)), int(match.group(3) or 1),
            int(match.group(4) or 0), int(match.group(5) or 0), int(match.group(6) or 0),
        )
    except ValueError:
        return None
    return Taken(when, _parse_offset(match.group(7)))


def format_offset(minutes: int) -> str:
    sign = "+" if minutes >= 0 else "-"
    hours, rest = divmod(abs(minutes), 60)
    return f"UTC{sign}{hours:02d}:{rest:02d}"


def format_when(taken: Taken, now: datetime | None = None) -> str:
    when = taken.when
    hour = when.hour % 12 or 12
    text = f"{when:%A} {when.day} {when:%B %Y} at {hour}:{when:%M} {'am' if when.hour < 12 else 'pm'}"
    if taken.is_utc:
        text += " (UTC)"
    elif taken.offset_minutes is not None:
        text += f" ({format_offset(taken.offset_minutes)})"
    return text


def how_long_ago(taken: Taken, now: datetime | None = None) -> str:
    now = now or datetime.now()
    days = (now.date() - taken.when.date()).days
    if days < 0:
        return ""
    if days == 0:
        return "today"
    if days == 1:
        return "yesterday"
    if days < 60:
        return f"{days} days ago"
    months = int(days / 30.44)
    if months < 24:
        return f"about {months} months ago"
    years, extra = divmod(months, 12)
    return f"{years} years and {extra} months ago" if extra else f"{years} years ago"


# ----------------------------------------------------------------- analysis

def _from_exif(result: Analysis, blob: bytes, primary: bool) -> None:
    tiff = parse_tiff(blob)
    first, sub, gps_tags, second = tiff["ifd0"], tiff["exif"], tiff["gps"], tiff["ifd1"]
    if tiff["bad"] and result.raw.kind != "tiff":
        result.add("other", "Damaged block", "a metadata block that is partly unreadable")
    for name in ("ifd0", "exif", "gps", "ifd1", "interop"):
        result.exif_tags |= {(name, tag) for tag in tiff[name]}
    orientation = first.get(0x0112)
    if primary and isinstance(orientation, int) and 1 <= orientation <= 8:
        result.orientation = orientation

    make = _clean_text(first.get(0x010F, ""))
    model = _clean_text(first.get(0x0110, ""))
    if make or model:
        device = model if model.lower().startswith(make.lower()) or not make else f"{make} {model}".strip()
        result.add("device", "Camera or phone", device)
        result.keepable.setdefault("make", make)
        result.keepable.setdefault("model", model)
    lens_make = _clean_text(sub.get(0xA433, ""))
    lens = _clean_text(sub.get(0xA434, ""))
    if lens:
        result.add("device", "Lens", lens if not lens_make or lens.startswith(lens_make) else f"{lens_make} {lens}")
        result.keepable.setdefault("lens", lens)
    settings = []
    aperture, shutter = _number(sub.get(0x829D)), _number(sub.get(0x829A))
    iso, focal = sub.get(0x8827), _number(sub.get(0x920A))
    if isinstance(iso, tuple):
        iso = iso[0] if iso else None
    if aperture:
        settings.append(f"f/{aperture:g}")
    if shutter:
        settings.append(f"1/{round(1 / shutter)} s" if shutter < 1 else f"{shutter:g} s")
    if isinstance(iso, int) and iso:
        settings.append(f"ISO {iso}")
    if focal:
        settings.append(f"{focal:g} mm")
    if settings:
        result.add("device", "Settings", " · ".join(settings))
    elif any(tag in sub for tag in _SETTINGS_EXIF):
        result.add("device", "Settings", "exposure details recorded")

    for tag, label in ((0x0131, "Made or edited with"), (0x000B, "Processed with"), (0x013C, "Computer or device name")):
        result.add("software", label, _clean_text(first.get(tag, "")))

    artist = _clean_text(first.get(0x013B, ""))
    copyright_ = _clean_text(first.get(0x8298, ""))
    result.add("who", "Photographer", artist)
    result.add("who", "Copyright", copyright_)
    result.add("who", "Camera owner", _clean_text(sub.get(0xA430, "")))
    result.add("who", "Author", _utf16(first.get(0x9C9D)))
    if artist:
        result.keepable.setdefault("artist", artist)
    if copyright_:
        result.keepable.setdefault("copyright", copyright_)

    result.add("ids", "Camera serial number", _clean_text(sub.get(0xA431, "")))
    result.add("ids", "Camera serial number", _clean_text(first.get(0xC62F, "")))
    result.add("ids", "Lens serial number", _clean_text(sub.get(0xA435, "")))
    result.add("ids", "Unique photo ID", _clean_text(sub.get(0xA420, "")))
    note = sub.get(0x927C)
    if isinstance(note, bytes) and note.strip(b"\x00"):
        result.add(
            "ids", "Maker's private notes",
            f"{formats._size(len(note))} written by the manufacturer "
            "(can include serial numbers, shot counters and face-detection data)",
        )

    result.add("other", "Description", _clean_text(first.get(0x010E, "")))
    result.add("other", "Comment", _user_comment(sub.get(0x9286)))
    for tag, label in ((0x9C9B, "Title"), (0x9C9C, "Comment"), (0x9C9E, "Keywords"), (0x9C9F, "Subject")):
        result.add("other", label, _utf16(first.get(tag)))

    # time
    for tag, offset_tag in ((0x9003, 0x9011), (0x9004, 0x9012)):
        when = _parse_exif_time(sub.get(tag))
        if when and result.taken is None:
            result.taken = Taken(when, _parse_offset(sub.get(offset_tag)))
            result.keepable.setdefault("date", sub.get(tag))
            if isinstance(sub.get(offset_tag), str) and _parse_offset(sub.get(offset_tag)) is not None:
                result.keepable.setdefault("offset", sub.get(offset_tag))
    changed = _parse_exif_time(first.get(0x0132))
    if changed and result.taken is None:
        result.taken = Taken(changed, _parse_offset(sub.get(0x9010)))
        result.keepable.setdefault("date", first.get(0x0132))
    elif changed and result.taken and abs((changed - result.taken.when).total_seconds()) > 60:
        result.add("when", "Last edited", f"{changed:%A} {changed.day} {changed:%B %Y}, {changed:%H:%M}")

    # location
    lat = _degrees(gps_tags.get(2), gps_tags.get(1))
    lon = _degrees(gps_tags.get(4), gps_tags.get(3))
    if _valid(lat, lon) and result.gps is None:
        altitude = _number(gps_tags.get(6))
        if altitude is not None and gps_tags.get(5) in (1, b"\x01"):
            altitude = -altitude
        speed = _number(gps_tags.get(13))
        if speed is not None:
            unit = str(gps_tags.get(12, "K"))[:1].upper()
            speed *= {"M": 1.609344, "N": 1.852}.get(unit, 1.0)
        result.gps = Gps(lat, lon, altitude, _number(gps_tags.get(17)), speed, _number(gps_tags.get(31)))
    elif gps_tags and not _valid(lat, lon):
        leftovers = [tag for tag in gps_tags if tag != 0]
        if leftovers:
            result.add("where", "GPS block", "present, but it holds no usable coordinates")
    stamp, date = gps_tags.get(7), gps_tags.get(29)
    if (
        result.taken and result.taken.offset_minutes is None and isinstance(date, str)
        and isinstance(stamp, tuple) and len(stamp) == 3 and None not in stamp
    ):
        day = _parse_exif_time(f"{date} 00:00:00")
        if day:
            utc = day + timedelta(hours=stamp[0], minutes=stamp[1], seconds=stamp[2])
            minutes = round((result.taken.when - utc).total_seconds() / 900) * 15
            if -12 * 60 <= minutes <= 14 * 60:
                result.taken.offset_minutes = minutes
                result.taken.inferred = True
    area = gps_tags.get(28)
    if isinstance(area, bytes) and len(area) > 8:
        result.add("where", "Place name", _user_comment(area))

    # preview picture
    thumb = thumbnail_bytes(blob, second)
    if thumb and result.thumbnail is None:
        result.thumbnail = thumb

    # anything else
    known_first = _STRUCTURAL_IFD0 | {
        0x010E, 0x010F, 0x0110, 0x0131, 0x0132, 0x013B, 0x013C, 0x8298, 0x000B, 0xC62F,
        0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F, 0x02BC, 0x83BB, 0x8649,
    }
    known_sub = _STRUCTURAL_EXIF | _SETTINGS_EXIF | {
        0x9003, 0x9004, 0x9010, 0x9011, 0x9012, 0x9290, 0x9291, 0x9292, 0x927C, 0x9286,
        0xA420, 0xA430, 0xA431, 0xA433, 0xA434, 0xA435,
    }
    unknown = len([t for t in first if t not in known_first]) + len([t for t in sub if t not in known_sub])
    if unknown:
        result.add("other", "Technical fields", f"{unknown} more that leaky does not explain")


_XMP_MAP = [
    ("who", "Photographer", ("dc:creator",)),
    ("who", "Copyright", ("dc:rights", "xmpRights:Owner", "photoshop:Credit")),
    ("who", "Job title", ("photoshop:AuthorsPosition",)),
    ("who", "Email", ("Iptc4xmpCore:CiEmailWork",)),
    ("who", "Phone", ("Iptc4xmpCore:CiTelWork",)),
    ("who", "Website", ("Iptc4xmpCore:CiUrlWork", "xmpRights:WebStatement")),
    ("who", "Postal address", ("Iptc4xmpCore:CiAdrExtadr",)),
    ("who", "People named in the photo", ("mwg-rs:Name", "MPReg:PersonDisplayName", "Iptc4xmpExt:PersonInImage")),
    ("where", "Place name", ("Iptc4xmpCore:Location", "Iptc4xmpExt:Sublocation")),
    ("where", "City", ("photoshop:City", "Iptc4xmpExt:City")),
    ("where", "State or region", ("photoshop:State", "Iptc4xmpExt:ProvinceState")),
    ("where", "Country", ("photoshop:Country", "Iptc4xmpExt:CountryName")),
    ("device", "Camera or phone", ("tiff:Model",)),
    ("device", "Lens", ("aux:Lens", "exifEX:LensModel")),
    ("software", "Made or edited with", ("xmp:CreatorTool", "tiff:Software")),
    ("software", "Editing history", ("stEvt:softwareAgent",)),
    ("ids", "Camera serial number", ("aux:SerialNumber", "exifEX:BodySerialNumber")),
    ("ids", "Lens serial number", ("aux:LensSerialNumber", "exifEX:LensSerialNumber")),
    ("ids", "Document ID", ("xmpMM:DocumentID", "xmpMM:OriginalDocumentID")),
    ("ids", "Version ID", ("xmpMM:InstanceID",)),
    ("other", "Title", ("dc:title", "photoshop:Headline")),
    ("other", "Description", ("dc:description",)),
    ("other", "Keywords", ("dc:subject",)),
]
_XMP_TIMES = ("photoshop:DateCreated", "exif:DateTimeOriginal", "xmp:CreateDate", "xmp:ModifyDate", "xmp:MetadataDate")
_XMP_QUIET = {
    "tiff:Make", "tiff:Orientation", "exif:GPSLatitude", "exif:GPSLongitude", "exif:GPSAltitude",
    "exif:GPSAltitudeRef", "x:xmptk", "stEvt:action", "stEvt:when", "stEvt:instanceID", "stEvt:changed",
    "dc:format", "photoshop:ColorMode", "photoshop:ICCProfile", "tiff:XResolution", "tiff:YResolution",
    "tiff:ResolutionUnit", "exif:ColorSpace", "exif:PixelXDimension", "exif:PixelYDimension",
}


def _from_xmp(result: Analysis, packet: bytes) -> None:
    fields = xmp.parse_xmp(packet)
    if fields is None:
        # The block is there but is not valid XML. Other programs may still read it, so say so loudly.
        text = packet.decode("utf-8", "replace")
        result.add("other", "Unreadable metadata",
                   f"a {len(packet)}-byte XMP block that is not valid, so leaky cannot list what is in it")
        result.unread = True
        found = [re.search(name + r"""\s*[=>]\s*["']?\s*([0-9][0-9,.]*\s*[NSEW])""", text)
                 for name in ("GPSLatitude", "GPSLongitude")]
        if all(found) and result.gps is None:
            lat, lon = _xmp_degrees(found[0].group(1)), _xmp_degrees(found[1].group(1))
            if _valid(lat, lon):
                result.gps = Gps(lat, lon)
        return
    if not fields:
        return
    used = set(_XMP_QUIET) | set(_XMP_TIMES)
    for section, label, keys in _XMP_MAP:
        values: list[str] = []
        for key in keys:
            used.add(key)
            for value in fields.get(key, []):
                if value not in values:
                    values.append(value)
        if not values:
            continue
        if section == "ids" or label in ("Email", "Phone"):
            for value in values[:3]:
                result.add(section, label, value)
        else:
            result.add(section, label, ", ".join(values[:12]))
    lat = _xmp_degrees(fields.get("exif:GPSLatitude", [""])[0])
    lon = _xmp_degrees(fields.get("exif:GPSLongitude", [""])[0])
    if _valid(lat, lon) and result.gps is None:
        result.gps = Gps(lat, lon)
    for key in _XMP_TIMES:
        for value in fields.get(key, []):
            taken = _parse_iso_time(value)
            if taken and result.taken is None:
                result.taken = taken
                result.keepable.setdefault("date", f"{taken.when:%Y:%m:%d %H:%M:%S}")
                if taken.offset_minutes is not None:
                    result.keepable.setdefault("offset", format_offset(taken.offset_minutes)[3:])
            elif taken and result.taken and result.taken.offset_minutes is None and taken.offset_minutes is not None:
                if abs((taken.when - result.taken.when).total_seconds()) < 2:
                    result.taken.offset_minutes = taken.offset_minutes
    make = fields.get("tiff:Make", [""])[0]
    if make and not result.sections["device"]:
        result.add("device", "Camera or phone", make)
    rest = [key for key in fields if key not in used]
    if rest:
        result.add("other", "Editing and app data", f"{len(rest)} more fields (XMP)")


_IPTC_MAP = [
    ("who", "Photographer", "byline"), ("who", "Job title", "byline_title"),
    ("who", "Credit", "credit"), ("who", "Copyright", "copyright"),
    ("who", "Contact", "contact"), ("who", "Caption writer", "writer"),
    ("where", "Place name", "sublocation"), ("where", "City", "city"),
    ("where", "State or region", "state"), ("where", "Country", "country"),
    ("software", "Made or edited with", "program"),
    ("other", "Title", "title"), ("other", "Headline", "headline"),
    ("other", "Description", "caption"), ("other", "Keywords", "keywords"),
    ("other", "Source", "source"), ("other", "Instructions", "instructions"),
    ("ids", "Job reference", "job_id"),
]


def _from_iptc(result: Analysis, stream: bytes) -> None:
    fields = iptc.parse_iim(stream)
    used = {"date", "time", "country_code"}
    for section, label, key in _IPTC_MAP:
        used.add(key)
        if key in fields:
            result.add(section, label, ", ".join(fields[key][:12]))
    date = fields.get("date", [""])[0]
    if re.fullmatch(r"\d{8}", date) and result.taken is None:
        clock = fields.get("time", ["000000"])[0]
        taken = _parse_iso_time(f"{date[:4]}-{date[4:6]}-{date[6:]}T{clock[:2]}:{clock[2:4]}:{clock[4:6]}{clock[6:]}")
        if taken:
            result.taken = taken
            result.keepable.setdefault("date", f"{taken.when:%Y:%m:%d %H:%M:%S}")
    rest = [key for key in fields if key not in used]
    if rest:
        result.add("other", "Press fields", f"{len(rest)} more (IPTC)")


def _from_text(result: Analysis, key: str, value: str) -> None:
    name = key.lower().replace("com.apple.quicktime.", "").replace("com.android.", "android ")
    name = name.replace("\xa9", "")
    if "iso6709" in name or name in ("xyz", "loci", "location", "location-eng"):
        point = isobmff.parse_iso6709(value)
        if point and _valid(point[0], point[1]) and result.gps is None:
            result.gps = Gps(point[0], point[1], point[2] or None)
        elif not point:
            result.add("where", "Place name", value)
        return
    if "location.accuracy" in name:
        try:
            if result.gps:
                result.gps.error_m = float(value)
        except ValueError:
            pass
        return
    if name in ("creationdate", "creation_time", "day", "creation time", "date", "date:create", "last-modified time", "exif:datetimeoriginal"):
        taken = _parse_iso_time(value.replace(":", "-", 2) if re.match(r"\d{4}:\d{2}:\d{2}", value) else value)
        if taken and (result.taken is None or (result.taken.is_utc and taken.offset_minutes is not None)):
            result.taken = taken
            result.keepable.setdefault("date", f"{taken.when:%Y:%m:%d %H:%M:%S}")
            if taken.offset_minutes is not None:
                result.keepable.setdefault("offset", format_offset(taken.offset_minutes)[3:])
        elif not taken:
            result.add("when", "Date", value)
        return
    if name in ("make", "mak", "android manufacturer"):
        current = result.sections["device"]
        if current and current[0][0] == "Camera or phone" and not current[0][1].lower().startswith(value.lower()):
            current[0] = ("Camera or phone", f"{value} {current[0][1]}")
        elif not current:
            result.add("device", "Camera or phone", value)
        return
    if name in ("model", "mod", "android model"):
        current = result.sections["device"]
        if current and current[0][0] == "Camera or phone" and value.lower() not in current[0][1].lower():
            current[0] = ("Camera or phone", f"{current[0][1]} {value}")
        elif not current:
            result.add("device", "Camera or phone", value)
        return
    if name in ("software", "swr", "too", "encoder", "android version", "tool"):
        result.add("software", "Made or edited with", value)
    elif name in ("author", "artist", "art", "aut", "by", "creator"):
        result.add("who", "Author", value)
    elif name in ("copyright", "cpy"):
        result.add("who", "Copyright", value)
    elif "content.identifier" in name or name in ("uuid", "guid"):
        result.add("ids", "Unique ID", value)
    elif name in ("parameters", "prompt", "workflow", "dream"):
        result.add("other", "Image-generator settings", value)
    elif name in ("title", "nam", "description", "comment", "cmt", "des", "source", "warning", "disclaimer"):
        label = {"nam": "Title", "cmt": "Comment", "des": "Description"}.get(name, name.capitalize())
        result.add("other", label, value)
    else:
        result.add("other", key if len(key) <= 40 else key[:37] + "...", value)


def _thumbnail(result: Analysis, compare: bool) -> None:
    thumb = result.thumbnail
    if not thumb:
        return
    detail = formats._size(len(thumb))
    differs = False
    try:
        from PIL import Image

        with Image.open(io.BytesIO(thumb)) as small:
            width, height = small.size
            detail = f"{width} × {height} pixels, {detail}"
            if result.raw.width and result.raw.height:
                main_ratio = result.raw.width / result.raw.height
                if abs(width / height - main_ratio) / main_ratio > 0.04:
                    differs = True
            if compare and not differs and result.raw.kind in ("jpeg", "tiff", "png", "webp"):
                with Image.open(result.path) as big:
                    big.draft("L", (64, 64))
                    a = list(big.convert("L").resize((24, 24)).getdata())
                b = list(small.convert("L").resize((24, 24)).getdata())
                if sum(abs(x - y) for x, y in zip(a, b)) / len(a) > 28:
                    differs = True
    except Exception:  # an unreadable preview is still a preview
        pass
    result.add("thumbnail", "Preview picture", detail)
    if differs:
        result.add(
            "thumbnail", "Warning",
            "the preview does not match the photo. If you cropped or blurred the photo, "
            "the preview may still show the original",
        )


WEIGHTS = [
    ("where", "Exact GPS location", 45),
    ("when", "Date and time", 10),
    ("who", "Names and contact details", 15),
    ("ids", "Serial numbers and IDs", 15),
    ("device", "Camera or phone model", 8),
    ("software", "Software", 4),
    ("thumbnail", "Hidden preview picture", 5),
    ("other", "Other details", 3),
]


def _score(result: Analysis) -> None:
    result.breakdown = []
    for section, label, points in WEIGHTS:
        items = result.sections[section]
        if not items:
            continue
        if section == "where" and result.gps is None:
            label, points = "Place names", 20
        result.breakdown.append((label, points))
        if section == "who" and any(l == "People named in the photo" for l, _ in items):
            result.breakdown.append(("People named in the photo", 10))
        if section == "thumbnail" and any(l == "Warning" for l, _ in items):
            result.breakdown.append(("Preview differs from the photo", 3))
    if result.unread:
        result.breakdown.append(("Metadata leaky could not read", 30))
    result.score = min(100, sum(points for _, points in result.breakdown))


_REBUILD = {"jpeg": formats.clean_jpeg, "png": formats.clean_png, "webp": formats.clean_webp}


def analyze(path: str, deep: bool = True) -> Analysis:
    """Read one file. `deep` also compares the hidden preview with the photo."""
    raw = read_raw(path)
    result = Analysis(path=path, raw=raw, file_size=os.path.getsize(path), damaged=raw.damaged, unsure=raw.unsure)
    for index, blob in enumerate(raw.exif):
        if blob:
            _from_exif(result, blob, primary=index == 0)
    for profile in raw.icc:
        for label, value in icc.personal_details(profile):
            result.add("other", label, value)
    for packet in raw.xmp:
        _from_xmp(result, packet)
    for stream in raw.iptc:
        _from_iptc(result, stream)
    for key, value in raw.text:
        if key == "Text track":       # drones write lines such as "GPS(37.4219,-122.0840)" into a subtitle track
            match = re.search(r"GPS\s*[(:]?\s*(-?\d{1,3}\.\d+)\s*[, ]\s*(-?\d{1,3}\.\d+)", value)
            if match and result.gps is None and _valid(float(match.group(1)), float(match.group(2))):
                result.gps = Gps(float(match.group(1)), float(match.group(2)))
                result.add("where", "Found in", "a text track that runs alongside the video")
        _from_text(result, key, value)
    for note in raw.extras:
        result.add("other", "Extra data", note)
    if raw.times and result.taken is None:
        when = datetime.fromtimestamp(min(raw.times), tz=timezone.utc).replace(tzinfo=None)
        result.taken = Taken(when, 0, is_utc=True)
    elif raw.times and not any(l == "Recording clock" for l, _ in result.sections["when"]):
        result.sections["when"].append(("Recording clock", "also stored in the video's internal headers"))

    if result.gps:
        gps = result.gps
        north = "N" if gps.lat >= 0 else "S"
        east = "E" if gps.lon >= 0 else "W"
        result.sections["where"].insert(
            0, ("Coordinates", f"{abs(gps.lat):.5f}° {north}, {abs(gps.lon):.5f}° {east}")
        )
        result.place = geo.nearest_place(gps.lat, gps.lon)
        extra = []
        if gps.altitude is not None and abs(gps.altitude) < 100000:
            extra.append(f"{gps.altitude:,.0f} m above sea level")
        if gps.facing is not None:
            extra.append(f"camera pointing {geo.compass(gps.facing)}")
        if gps.speed_kmh is not None and gps.speed_kmh >= 1:
            extra.append(f"moving at {gps.speed_kmh:.0f} km/h")
        if extra:
            result.sections["where"].insert(1, ("Also recorded", ", ".join(extra)))
    if result.taken:
        result.sections["when"].insert(0, ("Taken", format_when(result.taken)))
        if result.taken.inferred:
            result.sections["when"].insert(
                1, ("Time zone", "worked out by comparing the camera clock with the GPS clock")
            )
    _thumbnail(result, compare=deep)
    _score(result)
    if result.score == 0 and raw.kind in _REBUILD and not result.damaged:
        # Last check: a file is clean only if cleaning it would change nothing.
        with open(path, "rb") as handle:
            data = handle.read()
        keep = build_exif({TAG_ORIENTATION: result.orientation}) if result.orientation != 1 else None
        try:
            same = _REBUILD[raw.kind](data, keep) == data
        except LeakyError:
            same = False
        if not same:
            result.add("other", "Extra data", "bytes outside the picture data that a cleaned copy would not contain")
            _score(result)
    return result
