"""Regression tests for data that once survived cleaning.

Every check here searches the raw bytes of the cleaned file. None of them
trusts leaky's own re-scan to say the data is gone.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys

import pytest
from PIL import Image

import fixtures
from leaky import icc
from leaky.analyze import analyze
from leaky.cleaner import clean_file
from leaky.cli import main
from leaky.errors import LeakyError

try:
    import pillow_heif

    pillow_heif.register_heif_opener()
except ImportError:
    pass


def _bytes(path) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _pixels(path) -> bytes:
    with Image.open(path) as image:
        return image.convert("RGB").tobytes()


def _no_planted_text(path) -> None:
    data = _bytes(path)
    # every planted string is "ZQ" plus capitals; two random bytes alone can spell "ZQ"
    survivors = [match.group().decode() for match in re.finditer(rb"ZQ[A-Z0-9]{3,}", data)]
    survivors += re.findall("ZQ[A-Z0-9]{3,}", data.decode("utf-16-be", "ignore"))
    survivors += re.findall("ZQ[A-Z0-9]{3,}", data[1:].decode("utf-16-be", "ignore"))
    assert not survivors, f"planted text survived: {survivors}"
    for secret in fixtures.SECRETS:
        assert secret not in data


# ---------------------------------------------------------------- blocker 1

@pytest.mark.parametrize("name", ["phone", "png", "webp", "heic", "mov", "mp4", "clean"])
def test_data_appended_to_the_file_is_reported_and_removed(files, name):
    source = files[name]
    with open(source, "ab") as handle:
        handle.write(b"ZQTRAILINGDATA-" + fixtures.SERIAL.encode())
    found = analyze(str(source))
    assert not found.damaged
    assert found.score > 0
    assert any("extra data after" in value for _, value in found.sections["other"])
    result = clean_file(str(source))
    _no_planted_text(result.output)
    assert analyze(result.output).score == 0
    if name not in ("mov", "mp4"):
        assert _pixels(result.output) == _pixels(source)


@pytest.mark.skipif(not fixtures.avif_supported(), reason="this Pillow build cannot write AVIF")
def test_data_appended_to_an_avif_is_removed(tmp_path):
    source = tmp_path / "photo.avif"
    fixtures.make_avif(source)
    with open(source, "ab") as handle:
        handle.write(b"ZQHEIFTRAILINGDATA")
    assert analyze(str(source)).sections["other"]
    result = clean_file(str(source))
    _no_planted_text(result.output)
    assert _pixels(result.output) == _pixels(source)


# ---------------------------------------------------------------- blocker 2

def test_every_free_text_corner_of_a_video_is_blanked(tmp_path):
    source = tmp_path / "sneaky.mov"
    fixtures.make_sneaky_video(source)
    found = analyze(str(source))
    shown = " | ".join(f"{label}: {value}" for items in found.sections.values() for label, value in items)
    for planted in ("ZQMOVHANDLER", "ZQDATAHANDLER", "ZQENCODERNAME", "ZQTRACKNAME"):
        assert planted in shown
    assert found.score > 0
    result = clean_file(str(source))
    _no_planted_text(result.output)
    assert os.path.getsize(result.output) == os.path.getsize(source)
    after = analyze(result.output)
    assert after.score == 0 and not after.damaged
    assert (after.raw.width, after.raw.height) == (1920, 1080)    # still a readable video layout


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg is not installed")
@pytest.mark.parametrize("suffix", ["mov", "mp4"])
def test_real_video_track_names_are_blanked(tmp_path, suffix):
    source = tmp_path / f"real.{suffix}"
    subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=5",
         "-f", "lavfi", "-i", "sine=duration=1", "-shortest",
         "-metadata", "title=ZQTITLE", "-metadata", "location=+27.7172+085.3240/",
         "-metadata:s:v", "handler_name=ZQMOVHANDLER", "-metadata:s:a", "handler_name=ZQSOUNDHANDLER",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", str(source)],
        check=True,
    )
    assert b"ZQMOVHANDLER" in _bytes(source)
    assert analyze(str(source)).score > 0
    result = clean_file(str(source))
    _no_planted_text(result.output)
    assert analyze(result.output).score == 0
    # it must still decode from start to end
    done = subprocess.run(["ffmpeg", "-v", "error", "-i", result.output, "-f", "null", "-"],
                          capture_output=True, text=True)
    assert done.returncode == 0 and not done.stderr.strip()


# ---------------------------------------------------------------- blocker 3

def test_colour_profile_text_is_neutralised():
    planted = fixtures.icc_with_secrets()
    details = dict(icc.personal_details(planted))
    assert "ZQICCDESC" in details["Colour profile name"]
    assert "ZQICCCPRT" in details["Colour profile copyright"]
    cleaned = icc.scrub(planted)
    assert cleaned is not None and len(cleaned) == len(planted)
    assert not re.search(rb"ZQ[A-Z]{3,}", cleaned) and "ZQICC".encode("utf-16-be") not in cleaned
    assert b"Asha" not in cleaned and "Asha".encode("utf-16-be") not in cleaned
    assert icc.personal_details(cleaned) == []
    assert icc.describe(cleaned) == (icc.GENERIC_NAME, "No copyright")
    assert icc.scrub(b"ICC_PROFILE but not really a profile" * 8) is None
    assert icc.scrub(b"") is None
    # a standard profile keeps its standard name, and scrubbing twice changes nothing
    standard = icc.scrub(fixtures.icc_profile())
    assert icc.describe(standard)[0] == icc.describe(fixtures.icc_profile())[0]
    assert icc.scrub(standard) == standard


@pytest.mark.parametrize("maker,suffix", [
    (fixtures.make_sneaky_jpeg, "jpg"), (fixtures.make_sneaky_png, "png"), (fixtures.make_sneaky_webp, "webp"),
])
def test_text_hidden_inside_kept_blocks_is_removed(tmp_path, maker, suffix):
    source = tmp_path / f"sneaky.{suffix}"
    maker(source)
    found = analyze(str(source))
    assert found.score > 0 and found.sections["other"]
    result = clean_file(str(source))
    _no_planted_text(result.output)
    after = analyze(result.output)
    assert after.score == 0 and not after.damaged
    reference = source
    if suffix == "jpg":
        # Pillow refuses the planted 0xF7 block, so compare with the same picture saved plainly
        reference = tmp_path / "plain.jpg"
        reference.write_bytes(fixtures._jpeg_bytes(fixtures.picture(seed=8)))
    assert _pixels(result.output) == _pixels(reference)
    with Image.open(result.output) as image:
        profile = image.info.get("icc_profile")
    assert profile and "ZQICC".encode("utf-16-be") not in profile and b"ZQICC" not in profile
    assert icc.describe(profile) == (icc.GENERIC_NAME, "No copyright")


def test_png_named_profile_and_palette_are_reported(tmp_path):
    source = tmp_path / "sneaky.png"
    fixtures.make_sneaky_png(source)
    shown = " | ".join(f"{label}: {value}" for label, value in analyze(str(source)).sections["other"])
    assert "ZQICCPNAME" in shown and "sPLT" in shown and "zqZq" in shown
    data = _bytes(clean_file(str(source)).output)
    assert b"sPLT" not in data and b"zqZq" not in data and b"iCCP" in data


def test_block_that_only_claims_to_be_a_colour_profile_is_dropped(tmp_path):
    source = tmp_path / "fake.jpg"
    fixtures.make_fake_icc_jpeg(source)
    found = analyze(str(source))
    assert found.score > 0 and "not one" in " ".join(v for _, v in found.sections["other"])
    result = clean_file(str(source))
    _no_planted_text(result.output)
    assert b"ICC_PROFILE" not in _bytes(result.output)
    assert _pixels(result.output) == _pixels(source)


def test_cleaned_jpeg_contains_only_allowed_blocks(tmp_path):
    source = tmp_path / "sneaky.jpg"
    fixtures.make_sneaky_jpeg(source)
    data = _bytes(clean_file(str(source)).output)
    position, markers = 2, []
    while data[position] == 0xFF and data[position + 1] != 0xDA:
        markers.append(data[position + 1])
        position += 2 + int.from_bytes(data[position + 2 : position + 4], "big")
    assert set(markers) <= {0xE0, 0xE2, 0xEE, 0xDB, 0xC0, 0xC2, 0xC4, 0xDD}
    adobe = data.index(b"Adobe")
    assert int.from_bytes(data[adobe - 2 : adobe], "big") == 14      # 12 bytes of payload, nothing after


# -------------------------------------------------------------------- major

def test_original_is_not_overwritten_through_another_name(files, tmp_path):
    source = files["phone"]
    before = hashlib.sha256(_bytes(source)).hexdigest()
    link = source.parent / "sub"
    link.symlink_to(".")
    with pytest.raises(LeakyError, match="same as the original"):
        clean_file(str(source), output=str(link / source.name))
    upper = source.with_name(source.name.upper())
    if upper.exists():      # a disk that ignores upper and lower case
        with pytest.raises(LeakyError, match="same as the original"):
            clean_file(str(source), output=str(upper))
        assert main(["clean", str(source), "-o", str(upper)]) == 1
    assert hashlib.sha256(_bytes(source)).hexdigest() == before
    assert analyze(str(source)).score == 100


def test_in_place_through_a_shortcut_cleans_the_real_file(files):
    source = files["phone"]
    shortcut = source.with_name("shortcut.jpg")
    shortcut.symlink_to(source)
    clean_file(str(shortcut), in_place=True)
    assert shortcut.is_symlink()
    assert analyze(str(source)).score == 0


CUTS = {"phone": (3000, 9000), "png": (3000, 20000), "webp": (3000, 20000), "tiff": (3000, 60000),
        "heic": (40, 3000, 20000), "mov": (300, 1100), "mp4": (300, 1100), "clean": (3000, 9000)}


@pytest.mark.parametrize("name", sorted(CUTS))
def test_cut_off_file_is_never_called_clean(files, tmp_path, name, capsys):
    data = _bytes(files[name])
    for cut in CUTS[name]:
        assert cut < len(data)
        broken = tmp_path / f"cut-{cut}{files[name].suffix}"
        broken.write_bytes(data[:cut])
        try:
            found = analyze(str(broken))
        except LeakyError:
            found = None
        if found is not None:
            assert found.damaged, f"{name} cut at {cut} was not seen as damaged"
            assert found.level == "DAMAGED"
        with pytest.raises(LeakyError):
            clean_file(str(broken))
        assert sorted(p.name for p in tmp_path.iterdir() if "clean" in p.name and "cut-" in p.name) == []
        main([str(broken)])
        printed = capsys.readouterr()
        assert "CLEAN" not in printed.out and "Nothing hidden" not in printed.out
        assert main(["clean", str(broken)]) == 1
        capsys.readouterr()


def test_scan_does_not_count_damaged_files_as_clean(files, tmp_path, capsys):
    folder = tmp_path / "mixed"
    folder.mkdir()
    shutil.copyfile(files["clean"], folder / "fine.jpg")
    (folder / "tiny.heic").write_bytes(_bytes(files["heic"])[:40])
    (folder / "half.jpg").write_bytes(_bytes(files["phone"])[:3000])
    assert main(["scan", str(folder), "--json"]) == 0
    import json
    totals = json.loads(capsys.readouterr().out)
    assert totals["files"] == 1 and totals["clean"] == 1 and totals["unreadable"] == 2
    assert main(["scan", str(folder)]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "2 files are damaged or unreadable" in out and "cannot say whether they are clean" in out


# -------------------------------------------------------------------- minor

def test_existing_output_is_not_replaced_without_asking(files, tmp_path, capsys):
    target = tmp_path / "keep-me.jpg"
    target.write_bytes(b"something the user wants to keep")
    with pytest.raises(LeakyError, match="already a file"):
        clean_file(str(files["phone"]), output=str(target))
    assert target.read_bytes() == b"something the user wants to keep"
    assert main(["clean", str(files["phone"]), "-o", str(target)]) == 1
    assert "--overwrite" in capsys.readouterr().err
    assert main(["clean", str(files["phone"]), "-o", str(target), "--overwrite"]) == 0
    assert analyze(str(target)).score == 0


def test_cleaning_a_folder_twice_makes_a_second_folder(files, capsys):
    folder = files["phone"].parent
    assert main(["clean", str(folder)]) == 0
    first = folder.with_name(folder.name + "-clean")
    marker = first / "phone.jpg"
    stamp = marker.stat().st_mtime_ns
    assert main(["clean", str(folder)]) == 0
    capsys.readouterr()
    second = folder.with_name(folder.name + "-clean-2")
    assert second.is_dir() and marker.stat().st_mtime_ns == stamp
    assert sorted(p.name for p in second.iterdir()) == sorted(p.name for p in first.iterdir())


@pytest.mark.parametrize("command", [["clean", "--help"], ["scan", "--help"], ["--help"], ["clean", "-h"]])
def test_help_works_everywhere(command, capsys):
    assert main(command) == 0
    printed = capsys.readouterr()
    assert "leaky clean photo.jpg" in printed.out and printed.err == ""


def test_wrong_options_give_a_plain_message(files, capsys):
    assert main(["clean"]) == 1
    capsys.readouterr()
    assert main(["clean", str(files["phone"]), "--bogus"]) == 1
    err = capsys.readouterr().err
    assert "not quite right" in err and "usage:" not in err


def test_piping_into_head_is_quiet(files):
    command = f'"{sys.executable}" -m leaky "{files["phone"]}" | head -n 2'
    done = subprocess.run(command, shell=True, capture_output=True, text=True)
    assert "leaky" in done.stdout
    assert done.stderr.strip() == ""


def test_scan_counts_a_shortcut_and_its_target_once(files, capsys):
    folder = files["phone"].parent
    (folder / "alias.jpg").symlink_to(files["phone"])
    (folder / "dangling.jpg").symlink_to(folder / "gone.jpg")
    assert main(["scan", str(folder), "--json"]) == 0
    import json
    assert json.loads(capsys.readouterr().out)["files"] == len(files)


def test_jpeg_compressed_tiff_is_kept_lossless_and_explained(tmp_path):
    source = tmp_path / "scan.tif"
    fixtures.picture(640, 480, seed=12).save(source, "TIFF", compression="jpeg", quality=60)
    result = clean_file(str(source))
    assert _pixels(result.output) == _pixels(source)
    if os.path.getsize(result.output) > 2 * os.path.getsize(source):
        assert any("larger" in note for note in result.notes)
