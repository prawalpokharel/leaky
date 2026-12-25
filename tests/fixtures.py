"""Builds small test files with metadata planted in them.

Every name, serial number and coordinate here is invented. The pictures are
generated gradients. Nothing is read from the machine's own photo library.

Run directly to write the files to a folder you can try leaky on:

    python tests/fixtures.py examples
"""

from __future__ import annotations

import io
import struct
import sys
import zlib
from pathlib import Path

from PIL import Image, ImageCms, PngImagePlugin
from PIL.TiffImagePlugin import IFDRational

# Planted values the tests look for (and check are gone after cleaning).
OWNER = "Asha Tamang"
SERIAL = "F2LXK0QZ7731"
LENS_SERIAL = "LNS-000482917"
KATHMANDU = (27.71720, 85.32400)
PARIS = (48.85837, 2.29448)
SYDNEY = (-33.85678, 151.21530)
NEW_YORK = (40.68925, -74.04450)
SECRETS = [OWNER.encode(), SERIAL.encode(), LENS_SERIAL.encode(), b"asha@example.org", b"Durbar Square"]


def picture(width: int = 320, height: int = 240, seed: int = 0) -> Image.Image:
    image = Image.new("RGB", (width, height))
    pixels = image.load()
    for y in range(height):
        for x in range(width):
            pixels[x, y] = ((x * 255) // width, (y * 255) // height, (x * y + seed * 40) % 256)
    return image


def icc_profile() -> bytes:
    return ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()


def _dms(value: float) -> tuple[IFDRational, IFDRational, IFDRational]:
    value = abs(value)
    degrees = int(value)
    minutes = int((value - degrees) * 60)
    seconds = round((value - degrees - minutes / 60) * 3600 * 10000)
    return (IFDRational(degrees, 1), IFDRational(minutes, 1), IFDRational(seconds, 10000))


def pillow_exif(point: tuple[float, float] = KATHMANDU, orientation: int = 6) -> Image.Exif:
    """EXIF written by Pillow, so leaky's own reader is tested against other code."""
    exif = Image.Exif()
    exif[0x010F] = "Apple"
    exif[0x0110] = "iPhone 15 Pro"
    exif[0x0112] = orientation
    exif[0x0131] = "17.4.1"
    exif[0x0132] = "2024:03:14 18:42:10"
    exif[0x013B] = OWNER
    exif[0x8298] = f"(c) 2024 {OWNER}"
    sub = exif.get_ifd(0x8769)
    sub[0x9003] = "2024:03:14 18:42:10"
    sub[0x9011] = "+05:45"
    sub[0x829A] = IFDRational(1, 120)
    sub[0x829D] = IFDRational(178, 100)
    sub[0x8827] = 64
    sub[0x920A] = IFDRational(6765, 1000)
    sub[0xA430] = OWNER
    sub[0xA431] = SERIAL
    sub[0xA434] = "iPhone 15 Pro back triple camera 6.765mm f/1.78"
    sub[0xA435] = LENS_SERIAL
    sub[0x927C] = b"Apple iOS\x00\x00\x01MM" + bytes(range(64))
    gps = exif.get_ifd(0x8825)
    gps[1] = "N" if point[0] >= 0 else "S"
    gps[2] = _dms(point[0])
    gps[3] = "E" if point[1] >= 0 else "W"
    gps[4] = _dms(point[1])
    gps[5] = 0
    gps[6] = IFDRational(1350, 1)
    gps[7] = (IFDRational(12, 1), IFDRational(57, 1), IFDRational(10, 1))
    gps[17] = IFDRational(225, 1)
    gps[29] = "2024:03:14"
    gps[31] = IFDRational(47, 10)
    return exif


def xmp_packet() -> bytes:
    return (
        '<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/" '
        'xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/" '
        'xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/" '
        'xmlns:mwg-rs="http://www.metadataworkinggroup.com/schemas/regions/" '
        'xmlns:aux="http://ns.adobe.com/exif/1.0/aux/" '
        'xmp:CreatorTool="Adobe Lightroom 7.2 (Macintosh)" xmp:CreateDate="2024-03-14T18:42:10+05:45" '
        'xmpMM:DocumentID="xmp.did:9f1c2a7e-11aa-4c0e-b7d1-2f9b5c0d7e42" photoshop:City="Kathmandu" '
        f'aux:SerialNumber="{SERIAL}">'
        f"<dc:creator><rdf:Seq><rdf:li>{OWNER}</rdf:li></rdf:Seq></dc:creator>"
        '<dc:subject><rdf:Bag><rdf:li>family</rdf:li><rdf:li>home</rdf:li></rdf:Bag></dc:subject>'
        '<Iptc4xmpCore:Location>Durbar Square</Iptc4xmpCore:Location>'
        '<Iptc4xmpCore:CreatorContactInfo rdf:parseType="Resource">'
        "<Iptc4xmpCore:CiEmailWork>asha@example.org</Iptc4xmpCore:CiEmailWork>"
        "</Iptc4xmpCore:CreatorContactInfo>"
        '<mwg-rs:Regions rdf:parseType="Resource"><mwg-rs:RegionList><rdf:Bag>'
        '<rdf:li rdf:parseType="Resource"><mwg-rs:Name>Maya Tamang</mwg-rs:Name>'
        "<mwg-rs:Type>Face</mwg-rs:Type></rdf:li></rdf:Bag></mwg-rs:RegionList></mwg-rs:Regions>"
        "</rdf:Description></rdf:RDF></x:xmpmeta>" + " " * 64 + '<?xpacket end="w"?>'
    ).encode("utf-8")


def iptc_stream() -> bytes:
    def record(number: int, text: str) -> bytes:
        value = text.encode("utf-8")
        return struct.pack(">BBBH", 0x1C, 2, number, len(value)) + value

    return (
        struct.pack(">BBBH", 0x1C, 1, 90, 3) + b"\x1b%G"
        + record(80, OWNER) + record(90, "Kathmandu") + record(92, "Durbar Square")
        + record(101, "Nepal") + record(116, f"(c) {OWNER}") + record(25, "family")
        + record(55, "20240314") + record(60, "184210+0545")
    )


def _photoshop_block() -> bytes:
    stream = iptc_stream()
    block = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + struct.pack(">I", len(stream)) + stream
    if len(stream) % 2:
        block += b"\x00"
    return b"Photoshop 3.0\x00" + block


def _segment(marker: int, payload: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


def raw_tiff(point: tuple[float, float], thumbnail: bytes | None = None) -> bytes:
    """A hand-built big-endian EXIF block with a GPS directory and a preview."""
    def rational(value: float) -> bytes:
        return struct.pack(">II", round(value * 10000), 10000)

    def dms(value: float) -> bytes:
        value = abs(value)
        degrees = int(value)
        minutes = int((value - degrees) * 60)
        seconds = (value - degrees - minutes / 60) * 3600
        return rational(degrees) + rational(minutes) + rational(seconds)

    def directory(entries: list[tuple[int, int, int, bytes]], base: int, following: int) -> bytes:
        table = struct.pack(">H", len(entries))
        extra = b""
        data_at = base + 2 + 12 * len(entries) + 4
        for tag, kind, count, value in entries:
            if len(value) <= 4:
                table += struct.pack(">HHI", tag, kind, count) + value.ljust(4, b"\x00")
            else:
                table += struct.pack(">HHII", tag, kind, count, data_at + len(extra))
                extra += value + (b"\x00" if len(value) % 2 else b"")
        return table + struct.pack(">I", following) + extra

    def text(value: str) -> tuple[int, bytes]:
        raw = value.encode() + b"\x00"
        return len(raw), raw

    gps_entries = [
        (1, 2, 2, b"N\x00" if point[0] >= 0 else b"S\x00"),
        (2, 5, 3, dms(point[0])),
        (3, 2, 2, b"E\x00" if point[1] >= 0 else b"W\x00"),
        (4, 5, 3, dms(point[1])),
    ]
    count, model = text("Canon EOS R6")
    first_entries = [
        (0x010F, 2, 6, b"Canon\x00"),
        (0x0110, 2, count, model),
        (0x0112, 3, 1, struct.pack(">H", 1) + b"\x00\x00"),
        (0x8825, 4, 1, b"\x00\x00\x00\x00"),
    ]
    first_size = len(directory(first_entries, 8, 0))
    gps_at = 8 + first_size
    gps_block = directory(gps_entries, gps_at, 0)
    second_at = gps_at + len(gps_block)
    first_entries[3] = (0x8825, 4, 1, struct.pack(">I", gps_at))
    out = b"MM\x00*" + struct.pack(">I", 8)
    if thumbnail is None:
        return out + directory(first_entries, 8, 0) + gps_block
    second_entries = [
        (0x0103, 3, 1, struct.pack(">H", 6) + b"\x00\x00"),
        (0x0201, 4, 1, b"\x00\x00\x00\x00"),
        (0x0202, 4, 1, struct.pack(">I", len(thumbnail))),
    ]
    thumb_at = second_at + len(directory(second_entries, second_at, 0))
    second_entries[1] = (0x0201, 4, 1, struct.pack(">I", thumb_at))
    return (
        out + directory(first_entries, 8, second_at) + gps_block
        + directory(second_entries, second_at, 0) + thumbnail
    )


def _jpeg_bytes(image: Image.Image, **options: object) -> bytes:
    out = io.BytesIO()
    image.save(out, "JPEG", quality=85, **options)
    return out.getvalue()


def make_phone_jpeg(path: Path, point: tuple[float, float] = KATHMANDU, seed: int = 0) -> None:
    """EXIF + XMP + IPTC + a comment + ICC profile + data after the image."""
    data = _jpeg_bytes(picture(seed=seed), exif=pillow_exif(point).tobytes(), icc_profile=icc_profile())
    extra = (
        _segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + xmp_packet())
        + _segment(0xED, _photoshop_block())
        + _segment(0xFE, b"Shot from the balcony at home")
    )
    # insert the extra blocks straight after the first block Pillow wrote
    first_end = 4 + struct.unpack(">H", data[4:6])[0]
    path.write_bytes(data[:first_end] + extra + data[first_end:] + b"HIDDEN-TRAILER " + SERIAL.encode() * 4)


def make_cropped_jpeg(path: Path) -> None:
    """The visible photo is a crop. The embedded preview still shows the original."""
    original = picture(400, 300, seed=3)
    preview = _jpeg_bytes(original.resize((160, 120)))
    cropped = original.crop((150, 0, 300, 300))
    tiff = raw_tiff(SYDNEY, thumbnail=preview)
    data = _jpeg_bytes(cropped)
    path.write_bytes(data[:2] + _segment(0xE1, b"Exif\x00\x00" + tiff) + data[2:])


def make_clean_jpeg(path: Path) -> None:
    path.write_bytes(_jpeg_bytes(picture(seed=5)))


def make_png(path: Path) -> None:
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", OWNER)
    info.add_text("Software", "Screenshot Tool 4.1")
    info.add_text("Creation Time", "2024-03-14T18:42:10+05:45")
    info.add_text("Comment", "Durbar Square meetup")
    info.add_itxt("XML:com.adobe.xmp", xmp_packet().decode("utf-8"))
    info.add_text("Description", "compressed note about " + OWNER, zip=True)
    picture(seed=1).save(path, "PNG", pnginfo=info, exif=pillow_exif(PARIS, orientation=3).tobytes(),
                         icc_profile=icc_profile())
    data = path.read_bytes()
    stamp = struct.pack(">HBBBBB", 2024, 3, 14, 12, 57, 10)
    chunk = struct.pack(">I", 7) + b"tIME" + stamp + struct.pack(">I", zlib.crc32(b"tIME" + stamp))
    path.write_bytes(data[:-12] + chunk + data[-12:])


def make_webp(path: Path) -> None:
    picture(seed=2).save(path, "WEBP", lossless=True, exif=pillow_exif(NEW_YORK, orientation=8).tobytes(),
                         xmp=xmp_packet(), icc_profile=icc_profile())


def make_tiff(path: Path) -> None:
    """Pillow writes the main tags. The GPS directory is appended by hand,
    because Pillow leaves sub-directories out of TIFF files."""
    tags = {
        0x010F: "Apple", 0x0110: "iPhone 15 Pro", 0x0112: 6, 0x0131: "17.4.1",
        0x0132: "2024:03:14 18:42:10", 0x013B: OWNER, 0x8298: f"(c) 2024 {OWNER}",
        700: xmp_packet(), 33723: iptc_stream(), 0x8825: 0x7FFFFFF0,
    }
    out = io.BytesIO()
    picture(seed=4).save(out, "TIFF", compression="tiff_lzw", icc_profile=icc_profile(), tiffinfo=tags)
    data = bytearray(out.getvalue())
    if len(data) % 2:
        data += b"\x00"
    gps_at = len(data)

    def rationals(value: float) -> bytes:
        value = abs(value)
        degrees = int(value)
        minutes = int((value - degrees) * 60)
        seconds = round((value - degrees - minutes / 60) * 3600 * 10000)
        return struct.pack("<IIIIII", degrees, 1, minutes, 1, seconds, 10000)

    values_at = gps_at + 2 + 4 * 12 + 4
    gps = struct.pack("<H", 4)
    gps += struct.pack("<HHI", 1, 2, 2) + b"S\x00\x00\x00"
    gps += struct.pack("<HHII", 2, 5, 3, values_at)
    gps += struct.pack("<HHI", 3, 2, 2) + b"E\x00\x00\x00"
    gps += struct.pack("<HHII", 4, 5, 3, values_at + 24)
    gps += struct.pack("<I", 0) + rationals(SYDNEY[0]) + rationals(SYDNEY[1])
    marker = data.index(struct.pack("<I", 0x7FFFFFF0))
    data[marker : marker + 4] = struct.pack("<I", gps_at)
    path.write_bytes(bytes(data) + gps)


def make_heic(path: Path) -> None:
    import pillow_heif

    pillow_heif.register_heif_opener()
    picture(seed=6).save(path, "HEIF", quality=80, exif=pillow_exif(KATHMANDU, orientation=1).tobytes(),
                         xmp=xmp_packet())


def heic_supported() -> bool:
    try:
        import pillow_heif  # noqa: F401
    except ImportError:
        return False
    return True


def avif_supported() -> bool:
    from PIL import features

    try:
        return bool(features.check("avif"))
    except ValueError:      # older Pillow does not know the feature name
        return False


def make_avif(path: Path) -> None:
    picture(seed=7).save(path, "AVIF", quality=80, exif=pillow_exif(PARIS, orientation=1).tobytes(),
                         xmp=xmp_packet())


def _box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 8) + kind + payload


STAMP = 3793200000  # seconds since 1904: 14 March 2024


MATRIX = struct.pack(">9i", 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)     # no rotation


def _handler(kind: bytes, name: bytes = b"") -> bytes:
    return _box(b"hdlr", bytes(8) + kind + bytes(12) + name + b"\x00")


def video_track(kind: bytes, number: int, samples: list[bytes], offset: int, name: bytes = b"",
                encoder: bytes = b"", source: bytes = b"", trak_extra: bytes = b"", mdia_extra: bytes = b"",
                minf_extra: bytes = b"", stbl_extra: bytes = b"", entry_extra: bytes = b"") -> bytes:
    """One complete track: headers, a format description and tables for `samples` stored at `offset`."""
    size = (1920, 1080) if kind == b"vide" else (0, 0)
    tkhd = _box(b"tkhd", struct.pack(">IIIII", 7, STAMP, STAMP, number, 0) + struct.pack(">I", 6000) + bytes(8)
                + struct.pack(">hhH", 0, 0, 0x0100 if kind == b"soun" else 0) + bytes(2) + MATRIX
                + struct.pack(">II", size[0] << 16, size[1] << 16))
    mdhd = _box(b"mdhd", struct.pack(">IIIII", 0, STAMP, STAMP, 600, 6000) + bytes(4))
    if kind == b"vide":
        # decoder settings as an H.264 encoder writes them for a small picture
        settings = _box(b"avcC", bytes.fromhex(
            "0164000affe100196764000aacd942847e5c0440000003004000000503c489658001000668ebe3cb22c0fdf8f800"))
        entry = _box(b"avc1", bytes(6) + struct.pack(">H", 1) + bytes(4) + (b"ZQVN" if encoder else bytes(4))
                     + bytes(8) + struct.pack(">HH", 640, 480) + struct.pack(">II", 72 << 16, 72 << 16) + bytes(4)
                     + struct.pack(">H", 1) + (bytes([len(encoder)]) + encoder).ljust(32, b"\x00")
                     + struct.pack(">Hh", 24, -1) + settings + entry_extra)
        head = _box(b"vmhd", struct.pack(">I", 1) + bytes(8))
    elif kind == b"soun":
        detail = b"\x05\x02\x12\x10"
        config = b"\x04" + bytes([13 + len(detail)]) + b"\x40\x15" + bytes(11) + detail
        sync = b"\x06\x01\x02"
        esds = _box(b"esds", bytes(4) + b"\x03" + bytes([3 + len(config) + len(sync)]) + bytes(3) + config + sync)
        entry = _box(b"mp4a", bytes(6) + struct.pack(">H", 1) + bytes(8) + struct.pack(">HHHH", 2, 16, 0, 0)
                     + struct.pack(">I", 44100 << 16) + esds + entry_extra)
        head = _box(b"smhd", bytes(8))
    else:
        code = {b"text": b"text", b"sbtl": b"tx3g", b"tmcd": b"tmcd", b"meta": b"mebx"}.get(kind, b"data")
        entry = _box(code, bytes(6) + struct.pack(">H", 1) + bytes(8))
        head = _box(b"nmhd", bytes(4))
    stbl = _box(b"stbl", _box(b"stsd", struct.pack(">II", 0, 1) + entry)
                + _box(b"stts", struct.pack(">IIII", 0, 1, len(samples), 100))
                + _box(b"stsc", struct.pack(">IIIII", 0, 1, 1, len(samples), 1))
                + _box(b"stsz", struct.pack(">III", 0, 0, len(samples)) + b"".join(struct.pack(">I", len(x)) for x in samples))
                + _box(b"stco", struct.pack(">III", 0, 1, offset)) + stbl_extra)
    dinf = _box(b"dinf", _box(b"dref", struct.pack(">II", 0, 1) + _box(b"url ", struct.pack(">I", 1) + source)))
    minf = _box(b"minf", head + dinf + stbl + minf_extra)
    return _box(b"trak", tkhd + _box(b"mdia", mdhd + _handler(kind, name) + minf + mdia_extra) + trak_extra)


def build_video(brand: bytes, tracks: list[dict], moov_extra: bytes = b"", before: bytes = b"",
                after: bytes = b"") -> bytes:
    """A complete MOV/MP4: every table a player needs, with made-up sample bytes."""
    ftyp = _box(b"ftyp", brand + bytes(4) + brand + (b"isom" if brand != b"qt  " else b""))
    mvhd = _box(b"mvhd", struct.pack(">IIIII", 0, STAMP, STAMP, 600, 6000) + struct.pack(">IH", 0x10000, 0x0100) + bytes(10)
                + MATRIX + bytes(24) + struct.pack(">I", len(tracks) + 1))

    def moov(start: int) -> bytes:
        parts = b""
        position = start
        for number, track in enumerate(tracks, 1):
            options = {key: value for key, value in track.items() if key not in ("kind", "samples")}
            parts += video_track(track["kind"], number, track["samples"], position, **options)
            position += sum(len(sample) for sample in track["samples"])
        return _box(b"moov", mvhd + parts + moov_extra)

    start = len(ftyp) + len(before) + len(moov(0)) + 8
    media = b"".join(sample for track in tracks for sample in track["samples"])
    return ftyp + before + moov(start) + _box(b"mdat", media) + after


def picture_samples(count: int = 3) -> list[bytes]:
    return [struct.pack(">I", 12) + b"\x65\x88\x84" + bytes([index] * 9) for index in range(count)]


def sound_samples(count: int = 4) -> list[bytes]:
    return [b"\x21\x10\x04" + bytes([index + 1] * 5) for index in range(count)]


def make_video(path: Path, apple: bool = True, gps_track: bool = False) -> None:
    """A complete MOV/MP4 container with planted metadata.

    The tables are all there and agree with each other. The picture and
    sound bytes are made up, which is all a metadata reader needs.
    """
    tracks = [{"kind": b"vide", "samples": picture_samples()}, {"kind": b"soun", "samples": sound_samples()}]
    if gps_track:
        tracks.append({"kind": b"meta", "samples": [b"ZQGPSTRAIL +27.7172+085.3240"]})
    if apple:
        pairs = [
            ("com.apple.quicktime.location.ISO6709", "+27.7172+085.3240+1350.000/"),
            ("com.apple.quicktime.make", "Apple"),
            ("com.apple.quicktime.model", "iPhone 15 Pro"),
            ("com.apple.quicktime.software", "17.4.1"),
            ("com.apple.quicktime.creationdate", "2024-03-14T18:42:10+0545"),
            ("com.apple.quicktime.author", OWNER),
        ]
        keys = struct.pack(">II", 0, len(pairs)) + b"".join(
            struct.pack(">I", len(name) + 8) + b"mdta" + name.encode() for name, _ in pairs
        )
        items = b"".join(
            _box(struct.pack(">I", index + 1), _box(b"data", struct.pack(">II", 1, 0) + value.encode()))
            for index, (_, value) in enumerate(pairs)
        )
        meta = _box(b"meta", _box(b"hdlr", bytes(8) + b"mdta" + bytes(13)) + _box(b"keys", keys) + _box(b"ilst", items))
        path.write_bytes(build_video(b"qt  ", tracks, moov_extra=meta))
    else:
        def classic(kind: bytes, text: str) -> bytes:
            value = text.encode()
            return _box(kind, struct.pack(">HH", len(value), 0x15C7) + value)

        udta = _box(b"udta", classic(b"\xa9xyz", "+48.8584+002.2945/") + classic(b"\xa9mak", "Samsung")
                    + classic(b"\xa9mod", "SM-S918B") + classic(b"\xa9aut", OWNER))
        path.write_bytes(build_video(b"mp42", tracks, moov_extra=udta))


def build_all(folder: Path) -> dict[str, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    files = {
        "phone": folder / "phone.jpg", "cropped": folder / "cropped.jpg", "clean": folder / "already-clean.jpg",
        "png": folder / "screenshot.png", "webp": folder / "sticker.webp", "tiff": folder / "scan.tif",
        "heic": folder / "IMG_2041.heic", "mov": folder / "clip.mov", "mp4": folder / "clip.mp4",
    }
    make_phone_jpeg(files["phone"])
    make_cropped_jpeg(files["cropped"])
    make_clean_jpeg(files["clean"])
    make_png(files["png"])
    make_webp(files["webp"])
    make_tiff(files["tiff"])
    make_heic(files["heic"])
    make_video(files["mov"], apple=True)
    make_video(files["mp4"], apple=False)
    return files


# ---- files with data hidden in places a careless cleaner would copy across

def icc_with_secrets() -> bytes:
    """A working sRGB profile whose text fields, header and spare room hold planted strings."""
    base = icc_profile()
    (count,) = struct.unpack_from(">I", base, 128)
    tags = []
    for index in range(count):
        signature, offset, length = struct.unpack_from(">4sII", base, 132 + 12 * index)
        tags.append((signature, base[offset : offset + length]))

    def mluc(text: str) -> bytes:
        wide = text.encode("utf-16-be")
        return b"mluc" + bytes(4) + struct.pack(">II", 1, 12) + b"enUS" + struct.pack(">II", len(wide), 28) + wide

    replaced = []
    for signature, body in tags:
        if signature == b"desc":
            body = mluc("ZQICCDESC Asha's MacBook display")
        elif signature == b"cprt":
            body = mluc("ZQICCCPRT Asha Tamang")
        replaced.append((signature, body))
    replaced.append((b"zqzq", b"text" + bytes(4) + b"ZQICCPRIVATETAG\x00"))
    replaced.append((b"dmnd", mluc("ZQICCMAKER")))
    table_end = 132 + 12 * len(replaced)
    gap = b"ZQICCGAP"
    body = b""
    entries = b""
    for signature, data in replaced:
        offset = table_end + len(gap) + len(body)
        entries += struct.pack(">4sII", signature, offset, len(data))
        body += data + bytes(-len(data) % 4)
    total = table_end + len(gap) + len(body)
    header = bytearray(base[:128])
    struct.pack_into(">I", header, 0, total)
    header[48:56] = b"ZQMKZQMD"       # device maker and model
    header[80:84] = b"ZQCR"           # profile creator
    return bytes(header) + struct.pack(">I", len(replaced)) + entries + gap + body


def make_sneaky_jpeg(path: Path) -> None:
    """Planted text inside blocks that look like ones a cleaner should keep."""
    data = _jpeg_bytes(picture(seed=8), icc_profile=icc_with_secrets())
    first_end = 4 + struct.unpack(">H", data[4:6])[0]
    extra = (
        _segment(0xEE, b"Adobe\x00\x64\x00\x00\x00\x00\x01" + b"ZQADOBETAIL")
        + _segment(0xF7, b"ZQF7SEGMENT")
        + _segment(0xE7, b"ZQAPP7")
    )
    path.write_bytes(data[:first_end] + extra + data[first_end:])


def make_fake_icc_jpeg(path: Path) -> None:
    """A block labelled as a colour profile that is really free text."""
    data = _jpeg_bytes(picture(seed=9))
    first_end = 4 + struct.unpack(">H", data[4:6])[0]
    path.write_bytes(data[:first_end] + _segment(0xE2, b"ICC_PROFILE\x00\x01\x01ZQFAKEICCPAYLOAD") + data[first_end:])


def make_sneaky_png(path: Path) -> None:
    out = io.BytesIO()
    picture(seed=10).save(out, "PNG", icc_profile=icc_with_secrets())
    data = out.getvalue()

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    # rename the profile and add a named palette and a private chunk
    at = data.index(b"iCCP") - 4
    (length,) = struct.unpack_from(">I", data, at)
    old = data[at + 8 : at + 8 + length]
    profile = old.split(b"\x00", 1)[1]
    renamed = chunk(b"iCCP", b"ZQICCPNAME\x00" + profile)
    palette = chunk(b"sPLT", b"ZQSPLTNAME\x00\x08" + bytes(6))
    private = chunk(b"zqZq", b"ZQPRIVATECHUNK")
    path.write_bytes(data[:at] + renamed + palette + private + data[at + 12 + length :])


def make_sneaky_webp(path: Path) -> None:
    out = io.BytesIO()
    picture(seed=11).save(out, "WEBP", lossless=True, icc_profile=icc_with_secrets(),
                          exif=pillow_exif(PARIS, orientation=1).tobytes())
    data = out.getvalue()
    body = data[12:] + b"ZQCH" + struct.pack("<I", 12) + b"ZQWEBPCHUNK\x00"
    path.write_bytes(b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + body)


def make_sneaky_video(path: Path) -> None:
    """Free text in every corner of a MOV: labels, encoder name, spare room, private blocks, extra tracks."""
    def text_sample(words: bytes) -> bytes:
        return struct.pack(">H", len(words)) + words

    tracks = [
        {"kind": b"vide", "samples": picture_samples(), "name": b"ZQMOVHANDLER", "encoder": b"ZQENCODERNAME",
         "source": b"ZQDREFPATH/Users/asha",
         "trak_extra": _box(b"zqtk", b"ZQTRACKBOX") + _box(b"udta", _box(b"name", b"ZQTRACKNAME"))
                       + _box(b"tref", _box(b"chap", struct.pack(">I", 3))) + _box(b"tapt", b"ZQTAPTBOX")
                       + _box(b"load", b"ZQLOADBOX"),
         "mdia_extra": _box(b"elng", bytes(4) + b"ZQELNG\x00") + _box(b"zqmd", b"ZQMDIABOX"),
         "minf_extra": _handler(b"alis", b"ZQDATAHANDLER") + _box(b"gmhd", _box(b"text", b"ZQGMHDBOX")),
         "stbl_extra": _box(b"free", b"ZQSTBLFREE") + _box(b"zqsb", b"ZQSTBLBOX") + _box(b"sdtp", bytes(4) + b"ZQS"),
         "entry_extra": _box(b"uuid", bytes(16) + b"ZQENTRYUUID")},
        {"kind": b"soun", "samples": sound_samples(), "name": b"ZQSOUNDHANDLER",
         "entry_extra": _box(b"zqse", b"ZQSOUNDENTRY")},
        {"kind": b"sbtl", "samples": [text_sample(b"ZQSUBTITLE GPS(37.4219,-122.0840) H 12m"),
                                      text_sample(b"ZQHOMEPOINT GPS(37.4220,-122.0841)")]},
        {"kind": b"text", "samples": [text_sample(b"ZQCHAPTERTITLE")], "name": b"ZQCHAPTERHANDLER"},
        {"kind": b"tmcd", "samples": [b"ZQTC" + struct.pack(">I", 523270)]},
        {"kind": b"meta", "samples": [b"ZQDATATRACK +27.7172+085.3240"]},
    ]
    moov_extra = (_box(b"free", b"ZQMOOVFREE") + _box(b"zqmv", b"ZQMOOVBOX") + _box(b"iods", bytes(4) + b"ZQIODSBOX")
                  + _box(b"udta", _box(b"\xa9xyz", struct.pack(">HH", 18, 0x15C7) + b"+48.8584+002.2945/")))
    path.write_bytes(build_video(
        b"qt  ", tracks, moov_extra=moov_extra,
        before=_box(b"free", b"ZQTOPFREE") + _box(b"uuid", bytes(range(16)) + b"ZQUUIDBOX"),
        after=_box(b"zqtp", b"ZQTOPBOX") + _box(b"mdat", b"ZQSECONDMDAT") + _box(b"free", b"ZQENDFREE"),
    ))


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "examples")
    for name, built in build_all(target).items():
        print(f"{name:8} {built}")
