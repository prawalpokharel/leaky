from __future__ import annotations

import fixtures
import pytest

from leaky import geo
from leaky.analyze import Taken, analyze, how_long_ago
from leaky.errors import LeakyError

GPS_FILES = {
    "phone": fixtures.KATHMANDU, "png": fixtures.PARIS, "webp": fixtures.NEW_YORK,
    "tiff": fixtures.SYDNEY, "heic": fixtures.KATHMANDU, "cropped": fixtures.SYDNEY,
    "mov": (27.7172, 85.3240), "mp4": (48.8584, 2.2945),
}


@pytest.mark.parametrize("name", sorted(GPS_FILES))
def test_gps_is_found_in_every_format(files, name):
    result = analyze(str(files[name]))
    lat, lon = GPS_FILES[name]
    assert result.gps is not None
    assert result.gps.lat == pytest.approx(lat, abs=1e-4)
    assert result.gps.lon == pytest.approx(lon, abs=1e-4)
    assert result.score >= 45
    assert result.level in ("MEDIUM", "HIGH")


@pytest.mark.parametrize("name,city,country", [
    ("phone", "Kathmandu", "Nepal"), ("png", "Paris", "France"),
    ("webp", "", "United States"), ("tiff", "Sydney", "Australia"),
])
def test_nearest_place_comes_from_the_bundled_table(files, name, city, country):
    place = analyze(str(files[name])).place
    assert place is not None and place.country == country
    assert city in place.name
    assert place.distance_km < 10


@pytest.mark.parametrize("name", ["phone", "png", "webp", "heic"])
def test_full_phone_style_metadata(files, name):
    result = analyze(str(files[name]))
    flat = {section: " | ".join(f"{l}: {v}" for l, v in items) for section, items in result.sections.items()}
    assert "iPhone 15 Pro" in flat["device"]
    assert "back triple camera" in flat["device"]
    assert fixtures.OWNER in flat["who"]
    assert "asha@example.org" in flat["who"]
    assert "Maya Tamang" in flat["who"]
    assert fixtures.SERIAL in flat["ids"]
    assert fixtures.LENS_SERIAL in flat["ids"]
    assert "Lightroom" in flat["software"]
    assert "Durbar Square" in flat["where"]
    assert result.taken.when.year == 2024 and result.taken.when.hour == 18
    assert result.taken.offset_minutes == 345
    assert "UTC+05:45" in flat["when"]
    assert result.score == 100


def test_jpeg_extras(files):
    result = analyze(str(files["phone"]))
    other = " | ".join(v for _, v in result.sections["other"])
    assert "balcony" in other                 # the JPEG comment block
    assert "after the picture ends" in other  # data hidden behind the image
    assert result.orientation == 6
    assert result.gps.altitude == pytest.approx(1350)
    assert result.gps.error_m == pytest.approx(4.7)
    assert (result.raw.width, result.raw.height) == (320, 240)


def test_iptc_only_fields_are_read(files):
    result = analyze(str(files["tiff"]))
    where = dict(result.sections["where"])
    assert where["City"] == "Kathmandu" and where["Country"] == "Nepal"


def test_png_text_blocks(files):
    result = analyze(str(files["png"]))
    software = " ".join(v for _, v in result.sections["software"])
    assert "Screenshot Tool" in software
    assert any("compressed note" in v for _, v in result.sections["other"])
    assert result.orientation == 3


def test_hidden_preview_that_differs_from_the_photo(files, tmp_path):
    result = analyze(str(files["cropped"]))
    labels = [label for label, _ in result.sections["thumbnail"]]
    assert labels == ["Preview picture", "Warning"]
    assert result.thumbnail[:2] == b"\xff\xd8"
    assert ("Preview differs from the photo", 3) in result.breakdown


def test_video_metadata(files):
    mov = analyze(str(files["mov"]))
    assert dict(mov.sections["device"])["Camera or phone"] == "Apple iPhone 15 Pro"
    assert mov.taken.offset_minutes == 345
    assert (mov.raw.width, mov.raw.height) == (1920, 1080)
    mp4 = analyze(str(files["mp4"]))
    assert dict(mp4.sections["device"])["Camera or phone"] == "Samsung SM-S918B"
    assert mp4.taken.is_utc and mp4.taken.when.year == 2024
    assert fixtures.OWNER in dict(mp4.sections["who"])["Author"]


def test_a_clean_photo_scores_zero(files):
    result = analyze(str(files["clean"]))
    assert result.score == 0 and result.level == "CLEAN"
    assert not any(result.sections.values())


def test_timezone_is_worked_out_from_the_gps_clock(tmp_path):
    exif = fixtures.pillow_exif()
    del exif.get_ifd(0x8769)[0x9011]
    path = tmp_path / "no-offset.jpg"
    fixtures.picture().save(path, "JPEG", exif=exif.tobytes())
    taken = analyze(str(path)).taken
    assert taken.offset_minutes == 345 and taken.inferred


def test_damaged_and_unknown_files_give_plain_errors(tmp_path, files):
    missing = tmp_path / "nope.jpg"
    with pytest.raises(LeakyError, match="no file called"):
        analyze(str(missing))
    note = tmp_path / "note.txt"
    note.write_text("hello")
    with pytest.raises(LeakyError, match="does not recognise"):
        analyze(str(note))
    empty = tmp_path / "empty.jpg"
    empty.write_bytes(b"")
    with pytest.raises(LeakyError, match="empty"):
        analyze(str(empty))
    # a photo cut off half way must not crash the reader
    data = files["phone"].read_bytes()
    for cut in (3, 40, 300, 1500, len(data) // 2):
        broken = tmp_path / f"cut-{cut}.jpg"
        broken.write_bytes(data[:cut])
        analyze(str(broken))
    for name in ("png", "webp", "heic", "tiff", "mov"):
        data = files[name].read_bytes()
        for cut in (20, 200, len(data) // 2):
            broken = tmp_path / f"cut-{cut}{files[name].suffix}"
            broken.write_bytes(data[:cut])
            try:
                analyze(str(broken))
            except LeakyError:
                pass


def test_geography_helpers():
    assert geo.is_land(27.7, 85.3) and not geo.is_land(0.0, -30.0)
    rows, width_km = geo.mini_map(48.858, 2.294)
    assert len(rows) == 13 and all(len(row) == 58 for row in rows)
    assert sum(1 for row in rows for _, role in row if role == "pin") == 1
    assert any(role == "sea" for row in rows for _, role in row)
    assert 3000 < width_km < 4000
    assert geo.compass(0) == "north" and geo.compass(225) == "south-west"


def test_age_wording():
    from datetime import datetime
    now = datetime(2026, 12, 4)
    assert how_long_ago(Taken(datetime(2026, 12, 3, 8), None), now) == "yesterday"
    assert how_long_ago(Taken(datetime(2024, 3, 14), None), now) == "2 years and 8 months ago"
