from __future__ import annotations

import json

import fixtures
import pytest

from leaky.cli import main


def test_report_prints_the_story(files, capsys):
    assert main([str(files["phone"])]) == 0
    out = capsys.readouterr().out
    assert "LEAK SCORE" in out and "100/100" in out and "HIGH" in out
    assert "27.71720° N, 85.32400° E" in out
    assert "Kathmandu, Nepal" in out
    assert "◉" in out and "photo taken here" in out
    assert "Thursday 14 March 2024 at 6:42 pm (UTC+05:45)" in out
    assert "Apple iPhone 15 Pro" in out
    assert fixtures.SERIAL in out
    assert "leaky clean" in out


def test_report_as_json(files, capsys):
    assert main([str(files["heic"]), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["score"] == 100 and data["level"] == "HIGH"
    assert data["gps"]["latitude"] == pytest.approx(27.7172, abs=1e-4)
    assert data["nearest_place"]["name"] == "Kathmandu"


def test_save_preview(files, tmp_path, capsys):
    target = tmp_path / "preview.jpg"
    assert main([str(files["cropped"]), "--save-preview", str(target)]) == 0
    assert target.read_bytes()[:2] == b"\xff\xd8"
    assert "does not match the photo" in " ".join(capsys.readouterr().out.split())


def test_clean_then_report_shows_zero(files, capsys):
    assert main(["clean", str(files["phone"])]) == 0
    out = capsys.readouterr().out
    assert "phone.jpg cleaned" in out and "0/100" in out and "phone-clean.jpg" in out
    cleaned = files["phone"].with_name("phone-clean.jpg")
    assert main([str(cleaned), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 0
    assert main([str(cleaned)]) == 0
    assert "Nothing hidden in this file" in capsys.readouterr().out


def test_clean_options(files, tmp_path, capsys):
    out = tmp_path / "safe.jpg"
    assert main(["clean", str(files["phone"]), "-o", str(out), "--keep", "date"]) == 0
    assert out.exists() and "kept on request: Date and time" in capsys.readouterr().out
    assert main(["clean", str(files["png"]), "--in-place"]) == 0
    capsys.readouterr()
    assert main([str(files["png"]), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 0
    assert main(["clean", str(files["phone"]), "--keep", "gps"]) == 1
    assert "Location can never be kept" in capsys.readouterr().err


def test_clean_a_whole_folder(files, tmp_path, capsys):
    folder = files["phone"].parent
    assert main(["clean", str(folder)]) == 0
    capsys.readouterr()
    cleaned = folder.with_name(folder.name + "-clean")
    assert sorted(p.name for p in cleaned.iterdir()) == sorted(p.name for p in files.values())
    assert main(["scan", str(cleaned), "--json"]) == 0
    totals = json.loads(capsys.readouterr().out)
    assert totals["files"] == totals["clean"] == len(files)


def test_scan_gives_totals_without_private_details(files, capsys):
    folder = files["phone"].parent
    assert main(["scan", str(folder)]) == 0
    out = capsys.readouterr().out
    assert "scanned 9 photos and videos" in out
    assert "carry an exact GPS location" in out
    assert "4 different places" in " ".join(out.split())
    for private in ("27.71", "85.32", "Kathmandu", "Asha", fixtures.SERIAL, "iPhone", "2024", "phone.jpg"):
        assert private not in out
    assert main(["scan", str(folder), "--json"]) == 0
    totals = json.loads(capsys.readouterr().out)
    totals.pop("note")
    assert totals == {
        "files": 9, "with_gps": 8, "distinct_places": 4, "with_date": 7, "with_device": 8,
        "with_names": 7, "with_ids": 5, "with_preview": 1, "clean": 1, "unreadable": 0,
    }


def test_scan_details_and_places_are_opt_in(files, capsys):
    folder = files["phone"].parent
    assert main(["scan", str(folder), "--details", "--places"]) == 0
    out = capsys.readouterr().out
    assert "phone.jpg" in out and "Kathmandu, Nepal" in out
    assert "27.71" not in out and fixtures.SERIAL not in out


def test_scan_skips_unreadable_files(files, tmp_path, capsys):
    folder = files["phone"].parent
    (folder / "broken.heic").write_bytes(b"not a photo at all")
    (folder / "notes.txt").write_text("ignored")
    assert main(["scan", str(folder)]) == 0
    assert "1 files are damaged or unreadable" in capsys.readouterr().out


def test_friendly_errors(tmp_path, capsys):
    assert main([str(tmp_path / "missing.jpg")]) == 1
    err = capsys.readouterr().err
    assert "There is no file called" in err and "Traceback" not in err
    assert main([str(tmp_path)]) == 1
    assert "leaky scan" in capsys.readouterr().err
    assert main(["scan", str(tmp_path / "nowhere")]) == 1
    assert "no file or folder" in capsys.readouterr().err
    assert main([]) == 0 and "leaky clean photo.jpg" in capsys.readouterr().out
    assert main(["--version"]) == 0
