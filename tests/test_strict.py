"""The fail-closed rules for HEIC, AVIF, MP4 and MOV, and the tightened allow-lists.

As in test_hardening, every check searches the raw bytes of the cleaned file
and does not trust leaky's own re-scan.
"""

from __future__ import annotations

import io
import os
import re
import struct
import zlib

import pytest
from PIL import Image

import fixtures
import fuzzing
from leaky import icc
from leaky.analyze import analyze
from leaky.cleaner import clean_file
from leaky.cli import main
from leaky.errors import LeakyError

try:
    import pillow_heif

    pillow_heif.register_heif_opener()
    HEIF = True
except ImportError:
    HEIF = False

MARK = re.compile(rb"ZQ[A-Z0-9]{3,}")


def _box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 8) + kind + payload


def _walk(data: bytes, start: int, end: int):
    position = start
    while position + 8 <= end:
        size, kind = struct.unpack_from(">I4s", data, position)
        if size < 8 or position + size > end:
            return
        yield kind, position, position + 8, position + size
        position += size


def _find(data: bytes, path: list[bytes], start: int = 0, end: int | None = None, chain=None):
    """The chain of (type, start, body, end) down to the box at `path`."""
    end = len(data) if end is None else end
    chain = chain or []
    for kind, s, b, e in _walk(data, start, end):
        if kind != path[0]:
            continue
        here = chain + [(kind, s, b, e)]
        if len(path) == 1:
            return here
        skip = {b"meta": 4, b"stsd": 8, b"dref": 8, b"avc1": 78, b"mp4a": 28}.get(kind, 0)
        if kind == b"iinf":
            skip = 6 if data[b] == 0 else 8
        found = _find(data, path[1:], b + skip, e, here)
        if found:
            return found
    return None


def _grow(data: bytes, path: list[bytes], blob: bytes) -> tuple[bytes, int]:
    """Append `blob` inside the box at `path` and fix the sizes above it."""
    chain = _find(data, path)
    assert chain, path
    at = chain[-1][3]
    out = bytearray(data)
    out[at:at] = blob
    for _kind, start, _body, _end in chain:
        struct.pack_into(">I", out, start, struct.unpack_from(">I", out, start)[0] + len(blob))
    return bytes(out), at


def _shift_photo(data: bytes, at: int, by: int) -> bytes:
    """After inserting `by` bytes at `at`, move the picture index's file offsets along."""
    out = bytearray(data)
    _kind, _start, body, _end = _find(data, [b"meta", b"iloc"])[-1]
    version = out[body]
    offset_size, length_size = out[body + 4] >> 4, out[body + 4] & 15
    base_size = out[body + 5] >> 4
    index_size = out[body + 5] & 15 if version else 0
    wide = 2 if version < 2 else 4
    position = body + 6
    count = int.from_bytes(out[position : position + wide], "big")
    position += wide
    for _ in range(count):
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
            position += index_size
            offset = int.from_bytes(out[position : position + offset_size], "big")
            if method == 0 and not base and offset >= at:
                out[position : position + offset_size] = (offset + by).to_bytes(offset_size, "big")
            position += offset_size + length_size
    return bytes(out)


def _photo_with(data: bytes, path: list[bytes], blob: bytes) -> bytes:
    grown, at = _grow(data, path, blob)
    return _shift_photo(grown, at, len(blob))


def _pixels(path) -> bytes:
    with Image.open(path) as image:
        return image.convert("RGB").tobytes()


# ------------------------------------------------------------------ video

def test_only_picture_and_sound_tracks_survive(tmp_path, capsys):
    path = tmp_path / "drone.mov"
    fixtures.make_sneaky_video(path)
    original = path.read_bytes()
    found = analyze(str(path))
    notes = " ".join(value for _, value in found.sections["other"])
    assert "subtitle track" in notes and "timecode track" in notes and "data track" in notes
    assert any("GPS(37.4219,-122.0840)" in value for _, value in found.sections["other"] + found.sections["where"])
    assert found.score > 0

    result = clean_file(str(path))
    cleaned = open(result.output, "rb").read()
    assert MARK.findall(cleaned) == []
    for text in (b"GPS(", b"37.42", b"+48.8584", b"/Users/asha"):
        assert text not in cleaned
    assert len(cleaned) <= len(original)
    for sample in fixtures.picture_samples() + fixtures.sound_samples():      # same bytes, same place
        assert cleaned.index(sample) == original.index(sample)
    assert result.after.score == 0 and result.after.level == "CLEAN"
    again = clean_file(result.output, str(tmp_path / "twice.mov"))
    assert open(again.output, "rb").read() == cleaned


def test_video_clocks_are_zeroed(files):
    result = clean_file(str(files["mp4"]))
    cleaned = open(result.output, "rb").read()
    assert struct.pack(">I", fixtures.STAMP) not in cleaned
    kept = clean_file(str(files["mp4"]), keep={"date"})
    assert struct.pack(">I", fixtures.STAMP) in open(kept.output, "rb").read()


def _refused(path, capsys, hint: str) -> None:
    found = analyze(str(path))
    assert found.unsure and found.level == "UNCHECKED"
    with pytest.raises(LeakyError, match="cannot vouch"):
        clean_file(str(path))
    assert [p.name for p in path.parent.iterdir() if p.name.startswith(path.stem + "-clean")] == []
    assert main([str(path)]) == 0
    printed = capsys.readouterr().out
    assert "CANNOT BE CHECKED" in printed and "Nothing hidden" not in printed and hint in printed
    assert main([str(path), "--json"]) == 0
    assert '"score": null' in capsys.readouterr().out
    assert main(["scan", str(path.parent), "--json"]) == 0
    report = capsys.readouterr().out
    assert '"clean": 0' in report.replace("\n", " ") or '"unreadable": 1' in report.replace("\n", " ")


def test_video_in_fragments_is_refused(tmp_path, capsys):
    path = tmp_path / "stream.mp4"
    fixtures.make_video(path, apple=False)
    path.write_bytes(path.read_bytes() + _box(b"moof", _box(b"mfhd", bytes(8)))
                     + _box(b"prft", bytes(4) + struct.pack(">IQI", 1, 0xE9A1B2C3D4E5F607, 0)))
    _refused(path, capsys, "leaky cannot clean this video")


def test_slightly_broken_video_is_never_called_clean(tmp_path, capsys):
    """A bad 8-byte header in the index used to stop the reader early and leave the rest intact."""
    path = tmp_path / "bent.mp4"
    fixtures.make_video(path, apple=False)
    data = path.read_bytes()
    chain = _find(data, [b"moov", b"udta"])
    at = chain[-1][1]
    out = bytearray(data)
    out[at:at] = struct.pack(">I4s", 7, b"free")
    struct.pack_into(">I", out, chain[0][1], struct.unpack_from(">I", out, chain[0][1])[0] + 8)
    path.write_bytes(bytes(out))
    _refused(path, capsys, "leaky cannot clean this video")


@pytest.mark.parametrize("where,blob", [
    ([b"moov"], _box(b"zzzz", b"ZQMOOV")),
    ([b"moov", b"trak"], _box(b"tref", _box(b"zzzz", b"ZQTREF"))),
    ([b"moov", b"trak", b"mdia"], _box(b"elng", bytes(4) + b"ZQELNGX\x00")),
    ([b"moov", b"trak", b"mdia", b"minf"], _box(b"gmhd", _box(b"text", b"ZQGMHD"))),
    ([b"moov", b"trak", b"mdia", b"minf", b"dinf"], _box(b"zzzz", b"ZQDINF")),
    ([b"moov", b"trak", b"mdia", b"minf", b"stbl"], _box(b"zzzz", b"ZQSTBL")),
    ([b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsd", b"avc1"], _box(b"uuid", bytes(16) + b"ZQENTRY")),
    ([b"moov", b"trak", b"edts"], None),
    ([b"moov"], _box(b"iods", bytes(4) + b"ZQIODS")),
    ([b"ftyp"], b"ZQBR"),
])
def test_unknown_blocks_at_every_depth_of_a_video_are_left_out(tmp_path, where, blob):
    path = tmp_path / "nested.mp4"
    fixtures.make_video(path, apple=False)
    data = path.read_bytes()
    if blob is None:
        data, at = _grow(data, [b"moov", b"trak"], _box(b"edts", _box(b"zzzz", b"ZQEDTS")))
    else:
        data, at = _grow(data, where, blob)
    # the index grew, so the samples moved: point the tables at their new place
    for track in (0, 1):
        chains = []
        position = 0
        moov = _find(data, [b"moov"])[-1]
        for kind, s, b, e in _walk(data, moov[2], moov[3]):
            if kind == b"trak":
                chains.append(_find(data, [b"mdia", b"minf", b"stbl", b"stco"], b, e)[-1])
        s, b, e = chains[track][1:]
        out = bytearray(data)
        struct.pack_into(">I", out, b + 8, struct.unpack_from(">I", out, b + 8)[0] + (len(data) - len(path.read_bytes())))
        data = bytes(out)
        del position
    path.write_bytes(data)
    assert analyze(str(path)).score > 0
    result = clean_file(str(path))
    cleaned = open(result.output, "rb").read()
    assert MARK.findall(cleaned) == [] and b"Samsung" not in cleaned
    for sample in fixtures.picture_samples() + fixtures.sound_samples():
        assert sample in cleaned


# ------------------------------------------------------------- HEIC / AVIF

PHOTO_ATTACKS = {
    "unknown setting": ([b"meta", b"iprp", b"ipco"], _box(b"zzzz", b"ZQIPCO")),
    "alt text": ([b"meta", b"iprp", b"ipco"], _box(b"altt", bytes(4) + b"ZQALTT\x00en\x00")),
    "private setting": ([b"meta", b"iprp", b"ipco"], _box(b"uuid", bytes(16) + b"ZQIPCOUUID")),
    "creation time": ([b"meta", b"iprp", b"ipco"], _box(b"crtt", bytes(4) + b"ZQCRTT42")),
    "beside the settings": ([b"meta", b"iprp"], _box(b"zzzz", b"ZQIPRP")),
    "user data": ([b"meta"], _box(b"udta", b"ZQMETAUDTA")),
    "unknown block": ([b"meta"], _box(b"zzzz", b"ZQMETABOX")),
    "link": ([b"meta"], _box(b"dinf", _box(b"dref", bytes(4) + struct.pack(">I", 1) + _box(b"url ", bytes(4) + b"ZQDREFURL\x00")))),
    "inline data": ([b"meta"], _box(b"idat", b"ZQIDATBLOCK")),
    "label": ([b"meta", b"hdlr"], b"ZQHDLRNAME\x00"),
    "brands": ([b"ftyp"], b"ZQBRZQBX"),
}
PHOTO_REFUSALS = {
    "list entry": ([b"meta", b"iinf"], _box(b"zzzz", b"ZQIINF")),
    "link between items": ([b"meta", b"iref"], _box(b"cdsc", b"ZQIREFBOX")),
    "group": ([b"meta"], _box(b"grpl", _box(b"zzzz", bytes(4) + b"ZQGRPL"))),
}


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
@pytest.mark.parametrize("name", sorted(PHOTO_ATTACKS))
def test_unknown_blocks_at_every_depth_of_a_heic_are_left_out(files, tmp_path, name):
    where, blob = PHOTO_ATTACKS[name]
    source = tmp_path / "nested.heic"
    source.write_bytes(_photo_with(files["heic"].read_bytes(), where, blob))
    assert _pixels(source) == _pixels(files["heic"])        # the planted file is still a working photo
    assert analyze(str(source)).score > 0
    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert MARK.findall(cleaned) == []
    for secret in fixtures.SECRETS:
        assert secret not in cleaned
    assert _pixels(result.output) == _pixels(files["heic"])
    assert result.after.score == 0


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
@pytest.mark.parametrize("name", sorted(PHOTO_REFUSALS))
def test_heic_outside_the_checked_layout_is_refused(files, tmp_path, name, capsys):
    where, blob = PHOTO_REFUSALS[name]
    source = tmp_path / "odd.heic"
    source.write_bytes(_photo_with(files["heic"].read_bytes(), where, blob))
    _refused(source, capsys, "--to jpg")


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
def test_heic_blocks_after_the_picture_are_left_out(files, tmp_path):
    source = tmp_path / "tail.heic"
    extra = (_box(b"meta", bytes(4) + _box(b"hdlr", bytes(8) + b"mdir" + bytes(13)) + _box(b"xml ", bytes(4) + b"ZQSECONDMETA"))
             + _box(b"mdat", b"ZQSECONDMDAT") + _box(b"uuid", bytes(16) + b"ZQTOPUUID") + _box(b"free", b"ZQTOPFREE"))
    source.write_bytes(files["heic"].read_bytes() + extra)
    assert analyze(str(source)).score > 0
    result = clean_file(str(source))
    assert MARK.findall(open(result.output, "rb").read()) == []
    assert _pixels(result.output) == _pixels(files["heic"])


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
def test_renamed_metadata_item_is_refused_and_the_jpeg_route_works(files, tmp_path, capsys):
    """Changing the item type from "Exif" to "exiF" used to hide the GPS from leaky but not from other readers."""
    data = files["heic"].read_bytes()
    at = data.index(b"Exif", data.index(b"iinf"))
    source = tmp_path / "hidden.heic"
    source.write_bytes(data[:at] + b"exiF" + data[at + 4 :])
    _refused(source, capsys, "--to jpg")

    assert main(["clean", str(source), "--to", "jpg"]) == 0
    capsys.readouterr()
    fresh = tmp_path / "hidden-clean.jpg"
    cleaned = fresh.read_bytes()
    assert cleaned[:2] == b"\xff\xd8"
    for secret in fixtures.SECRETS:
        assert secret not in cleaned
    assert b"Exif" not in cleaned or analyze(str(fresh)).gps is None
    assert analyze(str(fresh)).score == 0
    with Image.open(fresh) as image, Image.open(files["heic"]) as before:
        assert image.size == before.size


def test_to_jpg_also_works_for_other_photos_and_not_for_videos(files, tmp_path):
    result = clean_file(str(files["png"]), to="jpg")
    assert result.output.endswith("screenshot-clean.jpg") and result.after.score == 0 and result.converted
    with pytest.raises(LeakyError, match="photos"):
        clean_file(str(files["mov"]), to="jpg")


def test_tiny_photo_with_an_empty_index_is_not_clean(tmp_path, capsys):
    path = tmp_path / "empty.heic"
    path.write_bytes(_box(b"ftyp", b"heic" + bytes(4) + b"mif1heic") + _box(b"meta", bytes(4)))
    found = analyze(str(path))
    assert found.level in ("UNCHECKED", "DAMAGED")
    with pytest.raises(LeakyError):
        clean_file(str(path))


# ------------------------------------------------------------- fuzz test

FUZZ_ROUNDS = int(os.environ.get("LEAKY_FUZZ_ROUNDS", "400"))


def test_mutated_files_never_come_out_clean_with_planted_text(tmp_path):
    """Property: whenever cleaning a mutated file succeeds, no planted string is in the result.

    The mutations insert, duplicate, swap, resize, retype and truncate boxes, leave
    offsets stale, and write text over the numbers inside boxes. See tests/fuzzing.py
    for what is and is not planted.
    """
    for name, data, cleaner, planted in fuzzing.cases(tmp_path):
        assert len(planted) >= 4, name
        whole = cleaner(data)
        assert whole is not None and not [item for item in planted if item in whole], name
        tried, cleaned, failures = fuzzing.run(data, cleaner, planted, FUZZ_ROUNDS, seed=20261209)
        assert cleaned > tried // 20, f"{name}: the fuzzer is not exercising the cleaner"
        assert failures == [], f"{name}: planted text survived in {len(failures)} of {cleaned} cleaned files: {failures[:3]}"


def test_cleaning_twice_changes_nothing(files, tmp_path):
    for name in ("phone", "png", "webp", "heic", "mov", "mp4"):
        if name == "heic" and not HEIF:
            continue
        once = clean_file(str(files[name]), str(tmp_path / ("once" + files[name].suffix)))
        twice = clean_file(once.output, str(tmp_path / ("twice" + files[name].suffix)))
        assert open(once.output, "rb").read() == open(twice.output, "rb").read(), name
        assert twice.before.score == 0, name


# ------------------------------------------ text in blocks that are kept

def _segment(marker: int, payload: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


def _jpeg(seed: int = 21, **options) -> bytes:
    out = io.BytesIO()
    fixtures.picture(seed=seed).save(out, "JPEG", quality=85, **options)
    return out.getvalue()


def _before_frame(data: bytes, blob: bytes) -> bytes:
    at = data.index(b"\xff\xc0") if b"\xff\xc0" in data else data.index(b"\xff\xc2")
    return data[:at] + blob + data[at:]


JPEG_ATTACKS = {
    "unused quantisation table": _segment(0xDB, b"\x03" + b"ZQDQTUNUSED".ljust(64, b"\x01")),
    "unused huffman table": _segment(0xC4, b"\x13" + bytes([0, 1] + [0] * 13 + [10]) + b"ZQDHTUNUSED"),
    "arithmetic table": _segment(0xCC, b"ZQDACTABLE"),
    "comment": _segment(0xFE, b"ZQCOMMENT"),
}


@pytest.mark.parametrize("name", sorted(JPEG_ATTACKS))
@pytest.mark.parametrize("progressive", [False, True])
def test_jpeg_tables_no_scan_uses_are_left_out(tmp_path, name, progressive):
    plain = _jpeg(progressive=progressive)
    source = tmp_path / "tables.jpg"
    source.write_bytes(_before_frame(plain, JPEG_ATTACKS[name]))
    reference = tmp_path / "plain.jpg"
    reference.write_bytes(plain)
    assert analyze(str(source)).score > 0
    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert MARK.findall(cleaned) == []
    assert _pixels(result.output) == _pixels(reference)
    assert open(clean_file(str(reference), str(tmp_path / "ref-clean.jpg")).output, "rb").read() == cleaned


def _png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def _png(mode: str = "RGB") -> bytes:
    out = io.BytesIO()
    fixtures.picture(seed=22).convert(mode).save(out, "PNG")
    return out.getvalue()


def _png_before_picture(data: bytes, blob: bytes) -> bytes:
    at = data.index(b"IDAT") - 4
    return data[:at] + blob + data[at:]


PNG_ATTACKS = {
    "palette in a full-colour picture": _png_chunk(b"PLTE", b"ZQPLTEINRGBX"),
    "transparency of the wrong size": _png_chunk(b"tRNS", b"ZQTRNSINRGB"),
    "transparency with text in it": _png_chunk(b"tRNS", b"ZQTRNS"),
    "colour points": _png_chunk(b"cHRM", b"ZQCHRMPOINTS".ljust(32, b"\x00")),
    "background": _png_chunk(b"bKGD", b"ZQBKGD"),
    "display volume": _png_chunk(b"mDCV", b"ZQMDCVVOLUME".ljust(24, b"\x00")),
    "light level": _png_chunk(b"cLLI", b"ZQCLLIXX"),
    "size": _png_chunk(b"pHYs", b"ZQPHYSXX\x01"),
    "gamma": _png_chunk(b"gAMA", b"ZQGA"),
    "histogram": _png_chunk(b"hIST", b"ZQHIST"),
    "animation frame without an animation": _png_chunk(b"fdAT", struct.pack(">I", 1) + b"ZQFDATNOACTL"),
    "frame header without an animation": _png_chunk(b"fcTL", b"ZQFCTLXX".ljust(26, b"\x00")),
}


@pytest.mark.parametrize("name", sorted(PNG_ATTACKS))
def test_png_settings_the_picture_does_not_need_are_left_out(tmp_path, name):
    plain = _png()
    source = tmp_path / "settings.png"
    source.write_bytes(_png_before_picture(plain, PNG_ATTACKS[name]))
    assert analyze(str(source)).score > 0
    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert re.findall(rb"ZQ[A-Z]{2,}", cleaned) == []
    assert cleaned == plain


def test_png_data_after_the_compressed_picture_is_left_out(tmp_path):
    plain = _png()
    at = plain.index(b"IEND") - 4
    extra_chunk = tmp_path / "extra.png"
    extra_chunk.write_bytes(plain[:at] + _png_chunk(b"IDAT", b"ZQEXTRAIDAT") + plain[at:])
    first = plain.index(b"IDAT") - 4
    (length,) = struct.unpack_from(">I", plain, first)
    body = plain[first + 8 : first + 8 + length]
    rest = plain[first + 12 + length :]
    pictures = [body]
    while rest[4:8] == b"IDAT":
        (length,) = struct.unpack_from(">I", rest)
        pictures.append(rest[8 : 8 + length])
        rest = rest[12 + length :]
    tail = tmp_path / "tail.png"
    tail.write_bytes(plain[:first] + _png_chunk(b"IDAT", b"".join(pictures) + b"ZQIDATTAIL") + rest)
    for source in (extra_chunk, tail):
        assert _pixels(source) == _pixels(io.BytesIO(plain))
        assert analyze(str(source)).score > 0
        result = clean_file(str(source))
        cleaned = open(result.output, "rb").read()
        assert MARK.findall(cleaned) == []
        assert _pixels(result.output) == _pixels(io.BytesIO(plain))


def test_animated_png_keeps_its_frames(tmp_path):
    frames = [fixtures.picture(64, 48, seed=30 + index) for index in range(3)]
    source = tmp_path / "moving.png"
    frames[0].save(source, "PNG", save_all=True, append_images=frames[1:], duration=80)
    result = clean_file(str(source))
    with Image.open(result.output) as image:
        assert getattr(image, "n_frames", 1) == 3
        for index, frame in enumerate(frames):
            image.seek(index)
            assert image.convert("RGB").tobytes() == frame.convert("RGB").tobytes()


def _webp_parts(data: bytes) -> list[tuple[bytes, bytes]]:
    parts = []
    position = 12
    while position + 8 <= len(data):
        (length,) = struct.unpack_from("<I", data, position + 4)
        parts.append((data[position : position + 4], data[position + 8 : position + 8 + length]))
        position += 8 + length + (length & 1)
    return parts


def _webp_file(parts: list[tuple[bytes, bytes]]) -> bytes:
    body = b"WEBP" + b"".join(k + struct.pack("<I", len(v)) + v + (b"\x00" if len(v) & 1 else b"") for k, v in parts)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def test_webp_extra_picture_blocks_are_left_out(tmp_path):
    out = io.BytesIO()
    fixtures.picture(seed=23).save(out, "WEBP", quality=80, exif=fixtures.pillow_exif(fixtures.PARIS, orientation=1).tobytes())
    parts = _webp_parts(out.getvalue())
    header = dict(parts)[b"VP8X"]
    image = dict(parts)[b"VP8 "]
    plain = tmp_path / "plain.webp"
    plain.write_bytes(_webp_file([(b"VP8 ", image)]))
    attacks = {
        "second picture": [(b"VP8X", header), (b"VP8 ", image), (b"VP8L", b"ZQSECONDVP8L")],
        "alpha after the picture": [(b"VP8X", header), (b"VP8 ", image), (b"ALPH", b"\x01ZQLATEALPHA")],
        "unknown": [(b"VP8X", header), (b"ZQCH", b"ZQUNKNOWNCHUNK"), (b"VP8 ", image)],
    }
    # a see-through layer that is not one: never copied, and the file is not called clean
    for fake in (b"\x00ZQBOGUSALPHA", b"\x01ZQBOGUSALPHA", b"\x03ZQBOGUSALPHA"):
        source = tmp_path / "fake.webp"
        source.write_bytes(_webp_file([(b"VP8X", bytes([header[0] | 0x10]) + header[1:]), (b"ALPH", fake), (b"VP8 ", image)]))
        assert analyze(str(source)).score > 0
        with pytest.raises(LeakyError):
            clean_file(str(source), str(tmp_path / "fake-clean.webp"), overwrite=True)
        assert not (tmp_path / "fake-clean.webp").exists()
    for name, layout in attacks.items():
        source = tmp_path / "attack.webp"
        source.write_bytes(_webp_file(layout))
        assert analyze(str(source)).score > 0, name
        result = clean_file(str(source), str(tmp_path / "attack-clean.webp"), overwrite=True)
        cleaned = open(result.output, "rb").read()
        assert MARK.findall(cleaned) == [], name
        assert _pixels(result.output) == _pixels(plain), name


def test_colour_profile_calibration_and_measurement_tags_are_left_out():
    base = fixtures.icc_profile()
    (count,) = struct.unpack_from(">I", base, 128)
    tags = [struct.unpack_from(">4sII", base, 132 + 12 * index) for index in range(count)]
    bodies = [(sig, base[offset : offset + length]) for sig, offset, length in tags]
    bodies += [(b"vcgt", b"vcgt" + bytes(4) + b"ZQVCGTBODY!!"), (b"meas", b"meas" + bytes(4) + b"ZQMEASBODY!!"),
               (b"view", b"view" + bytes(4) + b"ZQVIEWBODY!!"), (b"tech", b"sig " + bytes(4) + b"ZQTE"),
               (b"kTRC", b"curv" + bytes(4) + struct.pack(">I", 0) + b"ZQCURVETAIL!")]
    table_end = 132 + 12 * len(bodies)
    entries, body = b"", b""
    for sig, data in bodies:
        entries += struct.pack(">4sII", sig, table_end + len(body), len(data))
        body += data + bytes(-len(data) % 4)
    header = bytearray(base[:128])
    struct.pack_into(">I", header, 0, table_end + len(body))
    profile = bytes(header) + struct.pack(">I", len(bodies)) + entries + body
    cleaned = icc.scrub(profile)
    assert cleaned is not None and len(cleaned) == len(profile)
    assert MARK.findall(cleaned) == []
    assert icc.scrub(cleaned) == cleaned
    plain = icc.scrub(base)
    for sig, offset, length in tags:
        if sig in (b"rXYZ", b"gXYZ", b"bXYZ", b"wtpt", b"rTRC"):
            assert plain[offset : offset + length] in cleaned


# ------------------------------------------------- unreadable metadata

def test_malformed_xmp_is_reported_and_scored(tmp_path, capsys):
    broken = (b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
              b'<rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/" '
              b'exif:GPSLatitude="48,51.5022N" exif:GPSLongitude="2,17.6688E" dc:creator="ZQXMPOWNER">'
              b"<unclosed></rdf:RDF></x:xmpmeta>")
    plain = _jpeg(seed=24)
    source = tmp_path / "badxmp.jpg"
    source.write_bytes(plain[:2] + _segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + broken) + plain[2:])
    found = analyze(str(source))
    assert found.score >= 30 and found.level != "CLEAN"
    assert any(label == "Unreadable metadata" for label, _ in found.sections["other"])
    assert found.gps is not None and abs(found.gps.lat - 48.8584) < 0.01
    assert main([str(source)]) == 0
    printed = capsys.readouterr().out
    assert "Nothing hidden" not in printed and "Unreadable metadata" in printed
    result = clean_file(str(source))
    assert b"ZQXMPOWNER" not in open(result.output, "rb").read()


# ------------------------------------------------------------------ TIFF

def _tiff16(channels: int) -> bytes:
    width, height = 8, 4
    pixels = bytes(range(256))[: width * height * channels * 2].ljust(width * height * channels * 2, b"\x07")
    entries = [(256, 3, 1, width), (257, 3, 1, height), (258, 3, channels, None), (259, 3, 1, 1), (262, 3, 1, 2),
               (273, 4, 1, None), (277, 3, 1, channels), (278, 3, 1, height), (279, 4, 1, len(pixels)), (284, 3, 1, 1)]
    if channels == 4:
        entries.append((338, 3, 1, 2))
    entries.sort()
    directory_size = 2 + 12 * len(entries) + 4
    bits_at = 8 + directory_size
    pixels_at = bits_at + 2 * channels
    out = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", len(entries))
    for tag, kind, count, value in entries:
        if tag == 258:
            value = bits_at
        elif tag == 273:
            value = pixels_at
        if kind == 3 and count == 1:
            out += struct.pack("<HHIHH", tag, kind, count, value, 0)
        else:
            out += struct.pack("<HHII", tag, kind, count, value)
    return out + bytes(4) + struct.pack("<" + "H" * channels, *([16] * channels)) + pixels


@pytest.mark.parametrize("channels", [3, 4])
def test_sixteen_bit_colour_tiff_is_never_silently_reduced(tmp_path, channels):
    source = tmp_path / "deep.tif"
    source.write_bytes(_tiff16(channels))
    try:
        result = clean_file(str(source))
    except LeakyError as error:
        assert "quality" in error.message or "could not rewrite" in error.message
        assert not (tmp_path / "deep-clean.tif").exists()
        return
    with Image.open(result.output) as image:      # only acceptable if the precision really was kept
        assert tuple(image.tag_v2[258]) == (16,) * channels


def test_sixteen_bit_grey_tiff_keeps_its_depth(tmp_path):
    source = tmp_path / "grey.tif"
    Image.new("I;16", (16, 8), 40000).save(source, "TIFF")
    result = clean_file(str(source))
    with Image.open(result.output) as image:
        assert image.mode == "I;16" and image.getpixel((3, 3)) == 40000


# ------------------------------------------------------------ housekeeping

@pytest.mark.skipif(os.name != "posix", reason="process check is POSIX only")
def test_half_written_copies_from_a_killed_run_are_removed(files, tmp_path):
    stale = files["phone"].parent / ".leaky-999999-phone-clean.jpg"
    stale.write_bytes(files["phone"].read_bytes())
    mine = files["phone"].parent / f".leaky-{os.getpid()}-other.jpg"
    mine.write_bytes(b"still being written")
    unrelated = files["phone"].parent / ".leaky-notes.txt"
    unrelated.write_bytes(b"not ours")
    clean_file(str(files["phone"]))
    assert not stale.exists()
    assert mine.exists() and unrelated.exists()


@pytest.mark.skipif(not hasattr(os, "link"), reason="no hard links here")
def test_in_place_warns_about_a_second_name(files, capsys):
    twin = files["phone"].parent / "twin.jpg"
    try:
        os.link(files["phone"], twin)
    except OSError:
        pytest.skip("this disk does not allow hard links")
    assert main(["clean", str(files["phone"]), "--in-place"]) == 0
    assert "NOT cleaned" in capsys.readouterr().out.replace("\n", " ")
    assert fixtures.OWNER.encode() in twin.read_bytes()            # and that is exactly what the warning says


def test_many_tiny_blocks_are_refused_quickly(tmp_path):
    path = tmp_path / "many.mp4"
    fixtures.make_video(path, apple=False)
    path.write_bytes(path.read_bytes() + _box(b"free", b"") * 300_000)
    found = analyze(str(path))
    assert found.level == "UNCHECKED"


def test_large_unused_block_can_be_cleaned(tmp_path):
    path = tmp_path / "padded.mp4"
    fixtures.make_video(path, apple=False)
    path.write_bytes(path.read_bytes() + _box(b"free", b"ZQBIGFREE" + bytes(3 * 1024 * 1024)))
    result = clean_file(str(path))
    cleaned = open(result.output, "rb").read()
    assert MARK.findall(cleaned) == [] and result.after.score == 0
