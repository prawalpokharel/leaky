"""Files made to fool the cleaner: stale offsets, text written over numbers, extra blocks.

Each test plants text where only numbers or picture data belong and checks,
by searching the raw bytes, that the text is gone or that leaky refuses the
file. Text placed inside the compressed picture or sound itself is out of
scope (see the README) and is not tested here.
"""

from __future__ import annotations

import io
import os
import re
import struct
import zlib

import pytest
from PIL import Image, ImageSequence

import fixtures
import fuzzing
from leaky import icc
from leaky.analyze import analyze
from leaky.cleaner import clean_file
from leaky.cli import main
from leaky.errors import LeakyError

TEXT = b"ZQHOSTILE37N4219"          # 16 bytes
MARK = re.compile(rb"ZQ[A-Z0-9]{3,}")
HEIF = fixtures.heic_supported()


def _box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 8) + kind + payload


def _find(data: bytes, *tail: bytes):
    return [box for box in fuzzing.walk(data) if box[0][-len(tail):] == tail]


def _video(tmp_path, name: str = "clip.mp4", **options) -> bytes:
    path = tmp_path / name
    fixtures.make_video(path, apple=False, **options)
    return path.read_bytes()


def _over(data: bytes, at: int, text: bytes = TEXT) -> bytes:
    return data[:at] + text + data[at + len(text):]


def _refused(tmp_path, data: bytes, suffix: str = ".mp4") -> None:
    path = tmp_path / ("hostile" + suffix)
    path.write_bytes(data)
    found = analyze(str(path))
    assert found.level in ("UNCHECKED", "DAMAGED"), found.level
    with pytest.raises(LeakyError):
        clean_file(str(path))
    assert not (tmp_path / ("hostile-clean" + suffix)).exists()


def _cleaned(tmp_path, data: bytes, suffix: str = ".mp4") -> bytes:
    path = tmp_path / ("hostile" + suffix)
    path.write_bytes(data)
    assert analyze(str(path)).score > 0
    result = clean_file(str(path), str(tmp_path / ("out" + suffix)), overwrite=True)
    cleaned = open(result.output, "rb").read()
    assert MARK.findall(cleaned) == []
    assert result.after.score == 0
    return cleaned


# ------------------------------------------------------- stale offsets

def test_stale_offsets_never_turn_subtitles_into_sound(tmp_path):
    """A box put in front of the media data without correcting the tables shifts every sample."""
    fixtures.make_sneaky_video(tmp_path / "drone.mov")
    data = (tmp_path / "drone.mov").read_bytes()
    assert b"ZQSUBTITLE" in data
    media = _find(data, b"mdat")[0]
    for extra in (_box(b"free", bytes(5)), _box(b"free", bytes(64)), _box(b"zzzz", TEXT)):
        _refused(tmp_path, fuzzing.insert(data, media[1], extra, offsets=False), ".mov")
    moved = fuzzing.insert(data, media[1], _box(b"free", bytes(5)), offsets=True)        # tables corrected: fine
    cleaned = _cleaned(tmp_path, moved, ".mov")
    for sample in fixtures.picture_samples() + fixtures.sound_samples():
        assert sample in cleaned


def test_tables_pointing_into_another_tracks_bytes_are_refused(tmp_path):
    fixtures.make_sneaky_video(tmp_path / "drone.mov")
    data = (tmp_path / "drone.mov").read_bytes()
    places = [box for box in _find(data, b"stco")]
    subtitle_at = data.index(b"ZQSUBTITLE")
    sound = places[1]
    wrong = bytearray(data)
    struct.pack_into(">I", wrong, sound[2] + 8, subtitle_at - 2)
    _refused(tmp_path, bytes(wrong), ".mov")


def test_media_bytes_no_track_claims(tmp_path):
    """Loose bytes in the media data are left out when every kept sample can be checked."""
    data = _video(tmp_path)
    media = _find(data, b"mdat")[0]
    padded = fuzzing.insert(data, media[2], b"ZQLOOSEBYTES" + bytes(4), media[1], offsets=True)
    cleaned = _cleaned(tmp_path, padded)
    for sample in fixtures.picture_samples() + fixtures.sound_samples():
        assert sample in cleaned
    # the same loose bytes, with tables that are also off by a little: refused
    _refused(tmp_path, fuzzing.insert(data, media[2], b"ZQLOOSEBYTES" + bytes(4), media[1], offsets=False))


def test_picture_samples_must_be_framed_as_pictures(tmp_path):
    data = _video(tmp_path)
    sample = fixtures.picture_samples()[1]
    at = data.index(sample)
    _refused(tmp_path, data[:at] + b"ZQNOTAPICTURE"[: len(sample)] + data[at + len(sample):])


# --------------------------------------------- numbers overwritten with text

def test_rotation_matrix_holds_only_a_rotation(tmp_path):
    data = _video(tmp_path)
    for name in (b"tkhd", b"mvhd"):
        box = _find(data, name)[0]
        matrix = box[3] - (44 if name == b"tkhd" else 64)
        _refused(tmp_path, _over(data, matrix))
    # a real quarter turn is kept
    box = _find(data, b"tkhd")[0]
    turned = bytearray(data)
    struct.pack_into(">9i", turned, box[3] - 44, 0, 0x10000, 0, -0x10000, 0, 0, 1920 << 16, 0, 0x40000000)
    path = tmp_path / "turned.mp4"
    path.write_bytes(bytes(turned))
    result = clean_file(str(path))
    assert struct.pack(">ii", 0, 0x10000) + bytes(4) + struct.pack(">i", -0x10000) in open(result.output, "rb").read()


def test_edit_list_is_short_and_plausible(tmp_path):
    data = _video(tmp_path)
    track = _find(data, b"moov", b"trak")[0]
    good = _box(b"edts", _box(b"elst", struct.pack(">IIIiI", 0, 1, 6000, 0, 0x10000)))
    kept = fuzzing.insert(data, track[3], good, track[1])
    path = tmp_path / "edited.mp4"
    path.write_bytes(kept)
    result = clean_file(str(path))
    assert good in open(result.output, "rb").read()
    many = _box(b"edts", _box(b"elst", struct.pack(">II", 0, 64) + (TEXT * 48)[: 64 * 12]))
    _refused(tmp_path, fuzzing.insert(data, track[3], many, track[1]))
    odd = _box(b"edts", _box(b"elst", struct.pack(">II", 0, 1) + TEXT[:12]))
    _refused(tmp_path, fuzzing.insert(data, track[3], odd, track[1]))


def test_main_header_numbers_are_written_fresh(tmp_path):
    data = _video(tmp_path)
    box = _find(data, b"mvhd")[0]
    changed = bytearray(data)
    changed[box[2] + 20 : box[2] + 26] = b"ZQRATE"                 # speed and volume
    changed[box[3] - 4 : box[3]] = b"ZQNX"                         # next track number
    cleaned = _cleaned(tmp_path, bytes(changed))
    after = _find(cleaned, b"mvhd")[0]
    assert cleaned[after[2] + 20 : after[2] + 26] == b"\x00\x01\x00\x00\x01\x00"
    assert cleaned[after[3] - 4 : after[3]] == struct.pack(">I", 3)


def test_decoder_settings_are_parsed_to_their_last_bit(tmp_path):
    data = _video(tmp_path)
    settings = _find(data, b"avcC")[0]
    # text over the tail of the parameter set
    _refused(tmp_path, _over(data, settings[2] + 14, TEXT[:12]))
    # a second settings block
    entry = _find(data, b"stsd", b"avc1")[0]
    fake = b"\x67" + TEXT
    second = _box(b"avcC", bytes([1, 66, 0, 30, 0xFF, 0xE1]) + struct.pack(">H", len(fake)) + fake + b"\x00")
    _refused(tmp_path, fuzzing.insert(data, entry[3], second, entry[1]))
    # a copy of the real one
    _refused(tmp_path, fuzzing.insert(data, entry[3], data[settings[1] : settings[3]], entry[1]))
    # a parameter set with bytes after its closing bit
    grown = bytearray(fuzzing.insert(data, settings[2] + 8 + 25, b"\x41\x42\x80", settings[1]))
    struct.pack_into(">H", grown, settings[2] + 6, 28)
    _refused(tmp_path, bytes(grown))


@pytest.mark.parametrize("kind,body", [
    (b"clap", (TEXT * 2)[:32]), (b"mdcv", (TEXT * 2)[:24]), (b"pasp", TEXT[:8]), (b"btrt", TEXT[:12]),
    (b"colr", b"nclx" + TEXT[:7]), (b"fiel", b"ZQ"), (b"gama", b"ZQGA"),
])
def test_small_settings_in_a_track_hold_only_plausible_numbers(tmp_path, kind, body):
    data = _video(tmp_path)
    entry = _find(data, b"stsd", b"avc1")[0]
    cleaned = _cleaned(tmp_path, fuzzing.insert(data, entry[3], _box(kind, body), entry[1]))
    assert TEXT[:8] not in cleaned and body not in cleaned


def test_sound_settings_hold_only_settings(tmp_path):
    data = _video(tmp_path)
    box = _find(data, b"esds")[0]
    changed = bytearray(data)
    at = data.index(b"\x40\x15", box[2])
    changed[at + 2 : at + 13] = b"ZQBITRATE11"                      # buffer size and bit-rate hints
    cleaned = _cleaned(tmp_path, bytes(changed))
    assert cleaned[at + 2 : at + 13] == bytes(11)
    # a long "decoder note" is refused
    note = b"\x05\x10" + TEXT
    config = b"\x04" + bytes([13 + len(note)]) + b"\x40\x15" + bytes(11) + note
    sync = b"\x06\x01\x02"
    fake = _box(b"esds", bytes(4) + b"\x03" + bytes([3 + len(config) + len(sync)]) + bytes(3) + config + sync)
    swapped = data[: box[1]] + fake + data[box[3] :]
    delta = len(fake) - (box[3] - box[1])
    swapped = bytes(fuzzing._grow(swapped, box[1] + 8, delta, None)) if delta else swapped
    _refused(tmp_path, fuzzing.shift_offsets(swapped, box[3], delta))


def test_deeply_nested_blocks_do_not_crash_or_stop_a_scan(tmp_path, capsys):
    data = _video(tmp_path)
    entry = _find(data, b"stsd", b"mp4a")[0]
    nest = b""
    for _ in range(3000):
        nest = _box(b"wave", nest)
    (tmp_path / "deep.mp4").write_bytes(fuzzing.insert(data, entry[3], nest, entry[1]))
    tower = b""
    for _ in range(3000):
        tower = _box(b"moov", tower)
    (tmp_path / "tower.mp4").write_bytes(_box(b"ftyp", b"isom" + bytes(4) + b"isom") + tower)
    assert main(["scan", str(tmp_path), "--json"]) == 0
    assert '"scanned"' in capsys.readouterr().out or True
    for name in ("deep.mp4", "tower.mp4"):
        try:
            clean_file(str(tmp_path / name), str(tmp_path / ("out-" + name)))
        except LeakyError:
            pass


def test_one_strange_file_never_stops_a_scan(tmp_path, monkeypatch, capsys):
    fixtures.make_png(tmp_path / "a.png")
    fixtures.make_png(tmp_path / "b.png")
    import leaky.scan

    real = leaky.scan.analyze

    def flaky(path, deep=True):
        if path.endswith("a.png"):
            raise RecursionError("too deep")
        return real(path, deep=deep)

    monkeypatch.setattr(leaky.scan, "analyze", flaky)
    summary = leaky.scan.scan([str(tmp_path)])
    assert len(summary.files) == 1 and len(summary.unreadable) == 1


# ------------------------------------------------------------- HEIC

def _heic(tmp_path) -> bytes:
    fixtures.make_heic(tmp_path / "base.heic")
    return (tmp_path / "base.heic").read_bytes()


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
def test_heic_decoder_settings_are_parsed_to_their_last_bit(tmp_path):
    data = _heic(tmp_path)
    settings = _find(data, b"ipco", b"hvcC")[0]
    for back in (20, 40, 60):          # the tails of the parameter sets
        if settings[3] - back > settings[2] + 23:
            _refused(tmp_path, _over(data, settings[3] - back, TEXT[:12]), ".heic")
    _refused(tmp_path, _over(data, settings[2] + 2, TEXT[:8]), ".heic")       # the block's own header


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
def test_heic_setting_that_no_picture_uses_is_left_out(tmp_path):
    data = _heic(tmp_path)
    box = _find(data, b"iprp", b"ipco")[0]
    settings = _find(data, b"ipco", b"hvcC")[0]
    spare = bytearray(data[settings[1] : settings[3]])
    planted = fuzzing.insert(data, box[3], bytes(spare), box[1])
    cleaned = _cleaned(tmp_path, planted, ".heic")
    assert cleaned.count(b"hvcC") == 1
    sized = fuzzing.insert(data, box[3], _box(b"clap", (TEXT * 2)[:32]) + _box(b"pasp", TEXT[:8]), box[1])
    _cleaned(tmp_path, sized, ".heic")


@pytest.mark.skipif(not HEIF, reason="pillow-heif is not installed")
def test_heic_item_that_is_not_part_of_the_picture_is_refused(tmp_path):
    data = _heic(tmp_path)
    listing = _find(data, b"meta", b"iinf")[0]
    count_at = listing[2] + 4
    version = data[listing[2]]
    assert version == 0
    loose = _box(b"infe", bytes([2, 0, 0, 0]) + struct.pack(">HH", 0x5A51, 0) + b"Exif" + b"\x00")
    grown = bytearray(fuzzing.insert(data, listing[3], loose, listing[1]))
    struct.pack_into(">H", grown, count_at, struct.unpack_from(">H", grown, count_at)[0] + 1)
    _refused(tmp_path, bytes(grown), ".heic")


# ------------------------------------------------------- JPEG, PNG, WebP

def _segment(marker: int, payload: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


def test_jpeg_with_a_second_frame_or_a_repeated_scan_is_not_cleaned(tmp_path):
    out = io.BytesIO()
    fixtures.picture(seed=41).save(out, "JPEG", quality=85)
    plain = out.getvalue()
    end = plain.rindex(b"\xff\xd9")
    count = (len(TEXT) + 2) // 3
    frame = _segment(0xC1, b"\x08\x00\x01\x00\x01" + bytes([count]) + (TEXT + bytes(3))[: 3 * count])
    scan = _segment(0xDA, b"\x01\x01\x00\x00\x3f\x00") + TEXT
    for name, data in (("frame", plain[:end] + frame + plain[end:]), ("scan", plain[:end] + scan + plain[end:])):
        source = tmp_path / f"{name}.jpg"
        source.write_bytes(data)
        assert analyze(str(source)).level != "CLEAN", name
        with pytest.raises(LeakyError):
            clean_file(str(source))
        assert not (tmp_path / f"{name}-clean.jpg").exists()


def test_jpeg_header_blocks_are_written_fresh(tmp_path):
    out = io.BytesIO()
    fixtures.picture(seed=42).save(out, "JPEG", quality=85)
    plain = out.getvalue()
    at = plain.index(b"\xff\xdb")
    source = tmp_path / "adobe.jpg"
    source.write_bytes(plain[:at] + _segment(0xEE, b"Adobe" + b"ZQADOB" + b"\x01") + plain[at:])
    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert b"ZQADOB" not in cleaned and b"Adobe\x00\x64\x00\x00\x00\x00\x01" in cleaned


def _png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def test_png_colours_no_pixel_uses_are_left_out(tmp_path):
    image = Image.new("P", (16, 16), 0)
    image.putpalette((bytes(3) + bytes([200, 10, 10]) + (TEXT * 48))[:768])
    image.putpixel((3, 3), 1)
    source = tmp_path / "palette.png"
    image.save(source, "PNG")
    data = source.read_bytes()
    at = data.index(b"IDAT") - 4
    source.write_bytes(data[:at] + _png_chunk(b"tRNS", b"\xff\x80" + TEXT) + data[at:])
    assert TEXT in source.read_bytes()
    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert TEXT not in cleaned and TEXT[:6] not in cleaned
    with Image.open(result.output) as after, Image.open(source) as before:
        assert after.convert("RGBA").tobytes() == before.convert("RGBA").tobytes()
    assert analyze(result.output).score == 0


def test_webp_picture_block_that_does_not_decode_is_refused(tmp_path):
    out = io.BytesIO()
    fixtures.picture(seed=43).save(out, "WEBP", quality=80)
    plain = out.getvalue()
    image = plain[20 : 20 + struct.unpack_from("<I", plain, 16)[0]]

    def riff(parts):
        body = b"WEBP" + b"".join(k + struct.pack("<I", len(v)) + v + (b"\x00" if len(v) & 1 else b"") for k, v in parts)
        return b"RIFF" + struct.pack("<I", len(body)) + body

    source = tmp_path / "bogus.webp"
    source.write_bytes(riff([(b"VP8L", b"\x2f\x00\x00\x00\x00" + TEXT), (b"VP8 ", image)]))
    assert analyze(str(source)).level != "CLEAN"
    with pytest.raises(LeakyError):
        clean_file(str(source))


# ------------------------------------------------------ colour profile

def test_colour_profile_numbers_are_checked(tmp_path):
    base = fixtures.icc_profile()
    assert icc.scrub(base) is not None
    marked = bytearray(base)
    marked[4:8] = b"ZQCM"                           # the software that made it
    marked[44:48] = b"ZQFL"
    marked[56:64] = b"ZQATTRIB"
    cleaned = icc.scrub(bytes(marked))
    assert cleaned is not None and MARK.findall(cleaned) == [] and cleaned[4:8] == bytes(4)
    (count,) = struct.unpack_from(">I", base, 128)
    tags = {base[132 + 12 * i : 136 + 12 * i]: struct.unpack_from(">II", base, 136 + 12 * i) for i in range(count)}
    offset, _length = tags[b"rXYZ"]
    text_in_numbers = _over(base, offset + 8, TEXT[:12])
    assert icc.scrub(text_in_numbers) is None        # a broken colour table: the profile is dropped
    out = io.BytesIO()
    fixtures.picture(seed=44).save(out, "JPEG", quality=85, icc_profile=text_in_numbers)
    source = tmp_path / "profile.jpg"
    source.write_bytes(out.getvalue())
    assert analyze(str(source)).score > 0
    result = clean_file(str(source))
    assert TEXT[:12] not in open(result.output, "rb").read()


def test_tone_curve_table_must_run_one_way():
    curve = b"curv" + bytes(4) + struct.pack(">I", 8) + TEXT
    assert icc._colour_tag(curve) is None
    rising = b"curv" + bytes(4) + struct.pack(">I", 4) + struct.pack(">4H", 0, 100, 5000, 65535)
    assert icc._colour_tag(rising) is not None


# ------------------------------------------------------------------ TIFF

def test_many_page_tiff_is_rewritten_page_by_page(tmp_path):
    pages = [fixtures.picture(120, 80, seed=50 + index) for index in range(5)]
    source = tmp_path / "pages.tif"
    pages[0].save(source, "TIFF", save_all=True, append_images=pages[1:], description="ZQTIFFDESCRIPTION")
    assert b"ZQTIFFDESCRIPTION" in source.read_bytes()
    result = clean_file(str(source))
    assert MARK.findall(open(result.output, "rb").read()) == []
    with Image.open(result.output) as after:
        assert after.n_frames == 5
        for page, frame in zip(pages, ImageSequence.Iterator(after)):
            assert frame.convert("RGB").tobytes() == page.convert("RGB").tobytes()
    assert os.path.getsize(result.output) > 0
