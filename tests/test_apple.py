"""Files written by Apple's encoders, and other ordinary files leaky must not refuse.

The videos in tests/data/apple were written with AVFoundation (see
tools/make_apple_fixtures.swift). They are the same on every machine, so
these tests run without a Mac.
"""

from __future__ import annotations

import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from PIL import Image

import fixtures
import fuzzing
from leaky.analyze import analyze
from leaky.cleaner import clean_file
from leaky.errors import LeakyError

APPLE = Path(__file__).parent / "data" / "apple"
VIDEOS = sorted(path.name for path in APPLE.glob("avf-*"))
PLANTED = re.compile(rb"ZQ[A-Z0-9]{3,}|\+27\.71|2024-03-14")
FFMPEG = shutil.which("ffmpeg") is not None
TEXT = b"ZQENCODERNOTE4219"


def _boxes(data: bytes, name: bytes) -> list[tuple]:
    return [box for box in fuzzing.walk(data) if box[0][-1] == name]


def _decoded(path) -> list[str]:
    done = subprocess.run(["ffmpeg", "-v", "error", "-i", str(path), "-map", "0:v", "-map", "0:a?", "-f", "framemd5", "-"],
                          capture_output=True, text=True)
    assert done.returncode == 0 and not done.stderr.strip(), done.stderr
    return [line.split(",")[-1] for line in done.stdout.splitlines() if not line.startswith("#")]


def test_the_apple_files_are_all_there():
    assert len(VIDEOS) == 8
    assert {name.split(".")[0].split("-")[1] for name in VIDEOS} == {"h264", "hevc"}
    assert {name.rsplit(".", 1)[1] for name in VIDEOS} == {"mov", "mp4"}
    assert sum("places" in name for name in VIDEOS) == 4


@pytest.mark.parametrize("name", VIDEOS)
def test_apple_video_is_read_and_cleaned(tmp_path, name):
    source = tmp_path / name
    shutil.copy(APPLE / name, source)
    original = source.read_bytes()
    assert PLANTED.search(original)
    assert original.count(b"trak") == (3 if "places" in name else 2)
    found = analyze(str(source))
    assert found.level not in ("UNCHECKED", "DAMAGED", "CLEAN") and found.score > 0

    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert PLANTED.findall(cleaned) == []
    assert result.after.score == 0 and result.after.level == "CLEAN"
    assert len(cleaned) == len(original)
    assert source.read_bytes() == original
    # the picture and the sound are still there, the track of places is not
    assert sorted(box[0][-1] for box in fuzzing.walk(cleaned) if box[0][-1] in (b"vmhd", b"smhd")) == [b"smhd", b"vmhd"]
    assert not _boxes(cleaned, b"mebx")
    media = _boxes(original, b"mdat")[0]
    assert cleaned[media[2] : media[3]] != bytes(media[3] - media[2])
    # cleaning the cleaned copy changes nothing
    again = clean_file(result.output, str(tmp_path / ("again-" + name)))
    assert open(again.output, "rb").read() == cleaned


@pytest.mark.skipif(not FFMPEG, reason="ffmpeg is not installed")
@pytest.mark.parametrize("name", VIDEOS)
def test_apple_video_plays_the_same_after_cleaning(tmp_path, name):
    source = tmp_path / name
    shutil.copy(APPLE / name, source)
    result = clean_file(str(source))
    before, after = _decoded(source), _decoded(result.output)
    assert len(before) >= 10 and after == before


def _sound_settings(tmp_path) -> tuple[bytes, int]:
    """A small MP4 and the place of the stream-type byte in its sound settings."""
    path = tmp_path / "plain.mp4"
    fixtures.make_video(path, apple=False)
    data = path.read_bytes()
    box = _boxes(data, b"esds")[0]
    at = data.index(b"\x04", box[2] + 4)                  # the decoder-settings descriptor
    while data[at + 1] & 0x80:                            # its length may be written in several bytes
        at += 1
    assert data[at + 2] == 0x40                           # AAC
    return data, at + 3


def test_apple_sound_settings_use_the_layout_apple_writes():
    """Apple's AAC settings leave the reserved bit at 0. The standard sets it to 1."""
    data = (APPLE / "avf-h264.mp4").read_bytes()
    box = _boxes(data, b"esds")[0]
    assert b"\x40\x14" in data[box[2] : box[3]] and b"\x40\x15" not in data[box[2] : box[3]]


@pytest.mark.parametrize("value,accepted", [
    (0x15, True),       # sound, not upstream, reserved bit 1: what the standard says
    (0x14, True),       # sound, not upstream, reserved bit 0: what Apple writes
    (0x16, False),      # upstream: never true of a stored file
    (0x17, False),
    (0x11, False),      # the picture stream type on a sound track
    (0x10, False),
    (0x19, False),      # some other stream type
    (0x54, False),
    (0x00, False),
])
def test_sound_stream_type_field(tmp_path, value, accepted):
    data, at = _sound_settings(tmp_path)
    source = tmp_path / "typed.mp4"
    source.write_bytes(data[:at] + bytes([value]) + data[at + 1 :])
    if accepted:
        result = clean_file(str(source))
        cleaned = open(result.output, "rb").read()
        assert cleaned[at] == value and result.after.score == 0
        for sample in fixtures.picture_samples() + fixtures.sound_samples():
            assert sample in cleaned
    else:
        assert analyze(str(source)).level == "UNCHECKED"
        with pytest.raises(LeakyError):
            clean_file(str(source))


# ------------------------------------------- encoder notes in HEVC settings

def _with_note(data: bytes, note: bytes, first: bool = False) -> bytes:
    """Add a list of encoder notes (SEI) to the HEVC settings, as x265 does."""
    box = _boxes(data, b"hvcC")[0]
    unit = b"\x4e\x01\x05" + bytes([len(note)]) + note + b"\x80"
    extra = bytes([39]) + struct.pack(">HH", 1, len(unit)) + unit
    at = box[2] + 23 if first else box[3]
    grown = bytearray(fuzzing.insert(data, at, extra, box[1]))
    grown[box[2] + 22] += 1
    return bytes(grown)


@pytest.mark.parametrize("first", [False, True])
def test_encoder_notes_in_hevc_settings_are_left_out(tmp_path, first):
    plain = (APPLE / "avf-hevc.mp4").read_bytes()
    source = tmp_path / "noted.mp4"
    source.write_bytes(_with_note(plain, TEXT, first))
    assert TEXT in source.read_bytes()
    assert analyze(str(source)).level not in ("UNCHECKED", "DAMAGED")

    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    assert TEXT not in cleaned and PLANTED.findall(cleaned) == []
    assert result.after.score == 0
    settings = _boxes(cleaned, b"hvcC")[0]
    before = _boxes(plain, b"hvcC")[0]
    assert cleaned[settings[2] : settings[3]] == plain[before[2] : before[3]]       # the settings alone
    assert cleaned[settings[3] + 4 : settings[3] + 8] == b"free"                    # then unused space
    assert len(cleaned) == len(source.read_bytes())
    again = clean_file(result.output, str(tmp_path / "again.mp4"))
    assert open(again.output, "rb").read() == cleaned
    if FFMPEG:
        assert _decoded(result.output) == _decoded(APPLE / "avf-hevc.mp4")


def test_text_dressed_as_a_parameter_set_is_still_refused(tmp_path):
    plain = (APPLE / "avf-hevc.mp4").read_bytes()
    box = _boxes(plain, b"hvcC")[0]
    unit = b"\x40\x01" + TEXT                                   # labelled as picture settings, holds text
    extra = bytes([32]) + struct.pack(">HH", 1, len(unit)) + unit
    grown = bytearray(fuzzing.insert(plain, box[3], extra, box[1]))
    grown[box[2] + 22] += 1
    source = tmp_path / "dressed.mp4"
    source.write_bytes(bytes(grown))
    with pytest.raises(LeakyError):
        clean_file(str(source))


@pytest.mark.skipif(not FFMPEG, reason="ffmpeg is not installed")
def test_x265_video_is_cleaned(tmp_path):
    source = tmp_path / "x265.mp4"
    made = subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=5",
         "-c:v", "libx265", "-x265-params", "log-level=error", "-pix_fmt", "yuv420p", "-tag:v", "hvc1", str(source)],
        capture_output=True)
    if made.returncode != 0 or not source.exists():
        pytest.skip("this ffmpeg has no libx265")
    if b"x265 (build" not in source.read_bytes():
        pytest.skip("this x265 writes no note")
    result = clean_file(str(source))
    cleaned = open(result.output, "rb").read()
    moov = _boxes(cleaned, b"moov")[0]
    assert b"x265" not in cleaned[moov[1] : moov[3]]
    assert result.after.score == 0
    assert _decoded(result.output) == _decoded(source)


# ------------------------------------------------------ HEIC and AVIF

def test_apple_heic_with_transparency_is_cleaned(tmp_path):
    source = tmp_path / "sips-alpha.heic"
    shutil.copy(APPLE / "sips-alpha.heic", source)
    original = source.read_bytes()
    assert b"urn:mpeg:hevc:2015:auxid:1" in original
    assert analyze(str(source)).level not in ("UNCHECKED", "DAMAGED")
    result = clean_file(str(source))
    assert result.after.score == 0
    if fixtures.heic_supported():
        import pillow_heif

        pillow_heif.register_heif_opener()
        with Image.open(source) as before, Image.open(result.output) as after:
            assert before.mode == after.mode == "RGBA"
            assert before.tobytes() == after.tobytes()
            assert after.getextrema()[3][0] < 255            # still see-through in places


def test_text_after_the_transparency_label_is_not_kept(tmp_path):
    original = (APPLE / "sips-alpha.heic").read_bytes()
    note = bytes.fromhex("0000000c000000084e01a5040001fe40")
    assert original.count(note) == 1
    source = tmp_path / "marked.heic"
    source.write_bytes(original.replace(note, b"ZQALPHANOTE42190"))
    try:
        result = clean_file(str(source))
    except LeakyError:
        return
    assert b"ZQALPHANOTE" not in open(result.output, "rb").read()


@pytest.mark.skipif(not fixtures.avif_supported(), reason="this Pillow cannot write AVIF")
def test_avif_with_a_profile_and_colour_codes_is_cleaned(tmp_path):
    """Pillow writes a colour profile and a set of colour codes for the same picture."""
    source = tmp_path / "profile.avif"
    fixtures.picture(seed=61).save(source, "AVIF", quality=80, icc_profile=fixtures.icc_profile(),
                                   exif=fixtures.pillow_exif(fixtures.PARIS, orientation=1).tobytes())
    original = source.read_bytes()
    if original.count(b"colr") < 2:
        pytest.skip("this Pillow writes one colour setting")
    assert analyze(str(source)).level not in ("UNCHECKED", "DAMAGED")
    result = clean_file(str(source))
    assert result.after.score == 0
    with Image.open(source) as before, Image.open(result.output) as after:
        assert before.convert("RGB").tobytes() == after.convert("RGB").tobytes()
        assert after.info.get("icc_profile")


@pytest.mark.skipif(not fixtures.avif_supported(), reason="this Pillow cannot write AVIF")
def test_avif_with_two_sets_of_colour_codes_is_refused(tmp_path):
    source = tmp_path / "plain.avif"
    fixtures.picture(seed=62).save(source, "AVIF", quality=80)
    data = source.read_bytes()
    codes = [box for box in _boxes(data, b"colr") if data[box[2] : box[2] + 4] == b"nclx"]
    holder = _boxes(data, b"ipco")[0]
    users = _boxes(data, b"ipma")[0]
    if not codes or data[users[2]] or data[users[2] + 3] & 1:
        pytest.skip("this Pillow lays the picture settings out differently")
    count = sum(1 for box in fuzzing.walk(data) if box[0][-2:-1] == (b"ipco",))
    grown = fuzzing.insert(data, holder[3], data[codes[0][1] : codes[0][3]], holder[1])
    users = _boxes(grown, b"ipma")[0]
    grown = bytearray(fuzzing.insert(grown, users[3], bytes([count + 1]), users[1]))
    grown[users[2] + 10] += 1                                 # one more setting for the first picture
    source.write_bytes(bytes(grown))
    with pytest.raises(LeakyError):
        clean_file(str(source))
