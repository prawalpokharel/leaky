from __future__ import annotations

import hashlib
import struct

import fixtures
import pytest
from PIL import Image

from leaky.analyze import analyze
from leaky.cleaner import clean_file, default_output
from leaky.errors import LeakyError

try:
    import pillow_heif

    pillow_heif.register_heif_opener()
    HAVE_HEIF = True
except ImportError:  # the HEIC pixel comparison needs a decoder
    HAVE_HEIF = False

EVERY = ["phone", "cropped", "png", "webp", "tiff", "heic", "mov", "mp4", "clean"]
PICTURES = ["phone", "cropped", "png", "webp", "tiff", "heic", "clean"]


def _same_colours(cleaned: bytes, original: bytes) -> bool:
    """The cleaned profile still loads and describes the same colours."""
    import io

    from PIL import ImageCms

    a = ImageCms.ImageCmsProfile(io.BytesIO(cleaned)).profile
    b = ImageCms.ImageCmsProfile(io.BytesIO(original)).profile
    return (
        len(cleaned) == len(original)
        and a.red_colorant == b.red_colorant and a.green_colorant == b.green_colorant
        and a.blue_colorant == b.blue_colorant and a.media_white_point == b.media_white_point
        and a.xcolor_space == b.xcolor_space
    )


def _pixels(path) -> bytes:
    with Image.open(path) as image:
        return image.convert("RGB").tobytes()


@pytest.mark.parametrize("name", EVERY)
def test_cleaned_copy_scores_zero_and_original_is_untouched(files, name):
    source = files[name]
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    result = clean_file(str(source))
    assert result.output != str(source)
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before
    again = analyze(result.output)
    assert again.score == 0
    assert again.gps is None and again.taken is None and again.thumbnail is None
    assert not any(again.sections.values())


@pytest.mark.parametrize("name", EVERY)
def test_no_planted_secret_survives_anywhere_in_the_file(files, name):
    """Search the raw bytes, not just what leaky's own reader reports."""
    result = clean_file(str(files[name]))
    data = open(result.output, "rb").read()
    for secret in fixtures.SECRETS + [b"iPhone 15 Pro", b"Lightroom", b"ISO6709", b"Samsung", b"xmp.did"]:
        assert secret not in data
    assert b"HIDDEN-TRAILER" not in data


@pytest.mark.parametrize("name", PICTURES)
def test_picture_is_pixel_identical_after_cleaning(files, name):
    if name == "heic" and not HAVE_HEIF:
        pytest.skip("pillow-heif is not installed")
    result = clean_file(str(files[name]))
    assert _pixels(result.output) == _pixels(files[name])


def test_tiff_rotation_is_applied_to_the_pixels(files):
    result = clean_file(str(files["tiff"]))
    assert analyze(result.output).orientation == 1
    with Image.open(result.output) as cleaned, Image.open(files["tiff"]) as original:
        original.load()         # Pillow turns the picture upright while loading
        assert cleaned.size == original.size == (240, 320)
        assert _same_colours(cleaned.info["icc_profile"], original.info["icc_profile"])


@pytest.mark.parametrize("name,expected", [("phone", 6), ("png", 3), ("webp", 8)])
def test_orientation_and_colour_profile_are_kept(files, name, expected):
    result = clean_file(str(files[name]))
    assert analyze(result.output).orientation == expected
    with Image.open(result.output) as cleaned, Image.open(files[name]) as original:
        assert cleaned.getexif().get(0x0112) == expected
        assert _same_colours(cleaned.info["icc_profile"], original.info["icc_profile"])


def test_keep_date_keeps_only_the_date(files):
    for name in ("phone", "png", "webp", "heic", "tiff"):
        result = clean_file(str(files[name]), keep={"date"})
        again = analyze(result.output)
        assert again.taken.when.year == 2024 and again.taken.when.minute == 42
        assert again.gps is None
        assert [section for section, items in again.sections.items() if items] == ["when"]
        assert again.score == 10
    assert analyze(clean_file(str(files["phone"]), keep={"date"}).output).taken.offset_minutes == 345


def test_keep_author_and_camera(files):
    result = clean_file(str(files["phone"]), keep={"author", "camera"})
    again = analyze(result.output)
    assert dict(again.sections["who"])["Photographer"] == fixtures.OWNER
    assert "iPhone 15 Pro" in dict(again.sections["device"])["Camera or phone"]
    assert again.gps is None and again.taken is None and not again.sections["ids"]
    data = open(result.output, "rb").read()
    assert fixtures.SERIAL.encode() not in data and b"asha@example.org" not in data


def test_keep_date_on_video_keeps_the_header_clock(files):
    result = clean_file(str(files["mp4"]), keep={"date"})
    again = analyze(result.output)
    assert again.taken.is_utc and again.gps is None
    assert not again.sections["who"] and not again.sections["device"]


def test_in_place_replaces_the_original(files):
    source = files["phone"]
    result = clean_file(str(source), in_place=True)
    assert result.output == str(source)
    assert analyze(str(source)).score == 0
    assert [p.name for p in source.parent.iterdir() if p.name.startswith(".leaky")] == []


def test_output_name_and_never_overwriting(files, tmp_path):
    source = files["phone"]
    first = clean_file(str(source)).output
    second = clean_file(str(source)).output
    assert first.endswith("phone-clean.jpg") and second.endswith("phone-clean-2.jpg")
    assert default_output(str(source)).endswith("phone-clean-3.jpg")
    with pytest.raises(LeakyError, match="same as the original"):
        clean_file(str(source), output=str(source))
    chosen = tmp_path / "new folder" / "safe.jpg"
    assert clean_file(str(source), output=str(chosen)).output == str(chosen)
    assert analyze(str(chosen)).score == 0


def test_cleaned_files_have_valid_structure(files):
    jpeg = open(clean_file(str(files["phone"])).output, "rb").read()
    assert jpeg[:2] == b"\xff\xd8" and jpeg[-2:] == b"\xff\xd9"
    webp = open(clean_file(str(files["webp"])).output, "rb").read()
    assert struct.unpack("<I", webp[4:8])[0] == len(webp) - 8
    with Image.open(clean_file(str(files["png"])).output) as image:
        image.verify()
    video = clean_file(str(files["mov"])).output
    assert len(open(video, "rb").read()) == files["mov"].stat().st_size


def test_video_gps_track_is_reported_and_left_out(tmp_path):
    path = tmp_path / "action.mp4"
    fixtures.make_video(path, apple=False, gps_track=True)
    assert any("data track" in v for _, v in analyze(str(path)).sections["other"])
    result = clean_file(str(path))
    cleaned = (tmp_path / "action-clean.mp4").read_bytes()
    assert b"ZQGPSTRAIL" not in cleaned and b"+27.7172" not in cleaned
    assert result.after.score == 0


def test_camera_raw_is_refused(files, tmp_path):
    raw = tmp_path / "shot.dng"
    raw.write_bytes(files["tiff"].read_bytes())
    assert analyze(str(raw)).gps is not None
    with pytest.raises(LeakyError, match="camera raw"):
        clean_file(str(raw))


@pytest.mark.skipif(not fixtures.avif_supported(), reason="this Pillow build cannot write AVIF")
def test_avif_is_read_and_cleaned(tmp_path):
    source = tmp_path / "photo.avif"
    fixtures.make_avif(source)
    before = analyze(str(source))
    assert before.raw.label == "AVIF photo"
    assert before.gps.lat == pytest.approx(fixtures.PARIS[0], abs=1e-4)
    assert before.place.country == "France" and before.score == 100
    result = clean_file(str(source))
    assert analyze(result.output).score == 0
    data = open(result.output, "rb").read()
    for secret in fixtures.SECRETS + [b"iPhone 15 Pro", b"Lightroom"]:
        assert secret not in data
    assert _pixels(result.output) == _pixels(source)
    kept = analyze(clean_file(str(source), keep={"date"}).output)
    assert kept.taken.when.year == 2024 and kept.gps is None and kept.score == 10
