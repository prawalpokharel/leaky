"""Write a copy of a photo with the metadata removed, then prove it worked."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field

from leaky import formats, isobmff
from leaky.analyze import TITLES, Analysis, analyze
from leaky.errors import LeakyError
from leaky.exif import TAG_EXIF_IFD, TAG_ORIENTATION, build_exif

KEEP_CHOICES = {
    "date": "the date and time the photo was taken",
    "author": "the photographer and copyright lines",
    "camera": "the camera, phone and lens model",
}
_KEEP_SECTION = {"date": "when", "author": "who", "camera": "device"}


@dataclass
class CleanResult:
    source: str
    output: str
    before: Analysis
    after: Analysis
    notes: list[str] = field(default_factory=list)
    converted: bool = False        # True when the picture was decoded and saved again (--to jpg)


def default_output(source: str) -> str:
    stem, suffix = os.path.splitext(source)
    candidate = f"{stem}-clean{suffix}"
    number = 2
    while os.path.exists(candidate):
        candidate = f"{stem}-clean-{number}{suffix}"
        number += 1
    return candidate


def _kept_tags(before: Analysis, keep: set[str]) -> tuple[dict[int, object], dict[int, object], list[str]]:
    first: dict[int, object] = {}
    sub: dict[int, object] = {}
    notes: list[str] = []
    have = before.keepable
    if "date" in keep:
        if have.get("date"):
            sub[0x9003] = have["date"]
            if have.get("offset"):
                sub[0x9011] = have["offset"]
        else:
            notes.append("There was no date to keep.")
    if "author" in keep:
        if have.get("artist"):
            first[0x013B] = have["artist"]
        if have.get("copyright"):
            first[0x8298] = have["copyright"]
        if not (have.get("artist") or have.get("copyright")):
            notes.append("There was no photographer or copyright line to keep.")
    if "camera" in keep:
        for tag, key in ((0x010F, "make"), (0x0110, "model")):
            if have.get(key):
                first[tag] = have[key]
        if have.get("lens"):
            sub[0xA434] = have["lens"]
        if not (have.get("make") or have.get("model") or have.get("lens")):
            notes.append("There was no camera model to keep.")
    return first, sub, notes


def _leftovers(after: Analysis, keep: set[str], written: set[tuple[str, int]]) -> list[str]:
    allowed = {_KEEP_SECTION[name] for name in keep}
    if after.damaged or after.unsure:
        return ["a file that no longer reads properly"]
    problems = [TITLES[name].lower() for name, items in after.sections.items() if items and name not in allowed]
    if after.raw.kind != "tiff" and not after.exif_tags <= written:
        problems.append("unexpected technical fields")
    if not keep and after.score != 0:
        problems.append("a non-zero leak score")
    return problems


def _same_file(first: str, second: str) -> bool:
    """True when two paths reach the same file, whatever they are called."""
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _sweep(folder: str) -> None:
    """Remove half-written copies that an earlier run left behind when it was killed."""
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        match = re.match(r"\.leaky-(\d+)-", name)
        if not match:
            continue
        path = os.path.join(folder, name)
        try:
            if os.name == "posix":
                try:
                    os.kill(int(match.group(1)), 0)
                    continue                    # that run is still going
                except ProcessLookupError:
                    pass
                except OSError:
                    continue
            elif time.time() - os.path.getmtime(path) < 3600:
                continue
            if os.path.isfile(path) and not os.path.islink(path):
                os.remove(path)
        except OSError:
            pass


def _decode_to_jpeg(source: str, target: str) -> None:
    """Decode a photo's pixels and save them as a new JPEG at `target`."""
    from PIL import Image, ImageOps

    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except Exception:       # not installed: Pillow alone, then the system's own converter
        pass
    try:
        with Image.open(source) as image:
            image = ImageOps.exif_transpose(image)
            profile = image.info.get("icc_profile")
            if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:
                image = image.convert("RGBA")
                flat = Image.new("RGB", image.size, "white")
                flat.paste(image, mask=image.getchannel("A"))
                image = flat
            elif image.mode != "RGB":
                image = image.convert("RGB")
            options = {"icc_profile": profile} if profile else {}
            image.save(target, "JPEG", quality=92, **options)
        return
    except Exception:
        pass
    converter = shutil.which("sips") if sys.platform == "darwin" else None
    if converter:
        done = subprocess.run([converter, "-s", "format", "jpeg", "-s", "formatOptions", "92", source, "--out", target],
                              capture_output=True, check=False)
        if done.returncode == 0 and os.path.isfile(target) and os.path.getsize(target):
            return
    raise LeakyError(
        f"leaky could not open the picture in {os.path.basename(source)!r} to make a JPEG from it.",
        "For HEIC photos, add the decoder once with: pipx inject leaky pillow-heif",
    )


def _convert(source: str, output: str | None, before: Analysis, overwrite: bool, keep: set[str]) -> CleanResult:
    if before.raw.kind == "video":
        raise LeakyError("--to jpg works for photos, not for videos.")
    target = output or default_output(os.path.splitext(source)[0] + ".jpg")
    if os.path.isdir(target):
        target = os.path.join(target, os.path.splitext(os.path.basename(source))[0] + ".jpg")
    folder = os.path.dirname(os.path.abspath(target))
    os.makedirs(folder, exist_ok=True)
    _sweep(folder)
    fresh = os.path.join(folder, f".leaky-{os.getpid()}-fresh-{os.path.basename(target)}")
    try:
        _decode_to_jpeg(source, fresh)
        result = clean_file(fresh, target, overwrite=overwrite)
    finally:
        if os.path.exists(fresh):
            try:
                os.remove(fresh)
            except OSError:
                pass
    result.source, result.before, result.converted = source, before, True
    result.notes.append("Saved as a new JPEG. The picture was compressed again, so it lost a little quality.")
    if keep:
        result.notes.append("--keep does not work together with --to jpg. Nothing was kept.")
    return result


def clean_file(source: str, output: str | None = None, keep: set[str] | None = None,
               in_place: bool = False, overwrite: bool = False, to: str | None = None) -> CleanResult:
    keep = set(keep or ())
    before = analyze(source, deep=False)
    kind = before.raw.kind
    if to:
        if in_place:
            raise LeakyError("--to jpg makes a new file, so it cannot be used with --in-place.")
        if os.path.splitext(source)[1].lower() in formats.RAW_SUFFIXES:
            raise LeakyError("--to jpg cannot open camera raw files.", "Export a JPEG from your photo app.")
        return _convert(source, output, before, overwrite, keep)
    if before.damaged:
        raise LeakyError(
            f"{os.path.basename(source)!r} is damaged or incomplete ({before.damaged}). "
            "leaky cannot be sure what is inside it, so it has not made a cleaned copy.",
            "Open it in a photo or video app and export a fresh copy, then clean that.",
        )
    if before.unsure:
        if kind == "video":
            raise LeakyError(
                f"leaky cannot vouch for {os.path.basename(source)!r}: {before.unsure}. "
                "It has not made a cleaned copy, because it could not promise the copy is clean.",
                "Export a fresh copy from a video app with location turned off, then check that copy.",
            )
        raise LeakyError(
            f"leaky cannot vouch for {os.path.basename(source)!r}: {before.unsure}. "
            "It has not made a cleaned copy, because it could not promise the copy is clean.",
            f"The safe route is a fresh JPEG copy of the picture: leaky clean {source!r} --to jpg",
        )
    suffix = os.path.splitext(source)[1].lower()
    if kind == "tiff" and suffix in formats.RAW_SUFFIXES:
        raise LeakyError(
            f"{os.path.basename(source)!r} is a camera raw file. leaky can read those but cannot rewrite them safely.",
            "Export a JPEG from your photo app and clean that before sharing.",
        )
    if before.raw.blocked:
        raise LeakyError(
            f"{os.path.basename(source)!r} contains {before.raw.blocked[0]}. leaky cannot remove that, "
            "so it has not made a cleaned copy.",
            "Re-export the video from your phone's editor or a video app with location turned off.",
        )

    first, sub, notes = _kept_tags(before, keep)
    if kind == "video":
        if keep - {"date"}:
            notes.append("For videos only --keep date is supported. Everything else was removed.")
        first, sub = {}, {}
    elif kind not in ("heif", "tiff") and before.orientation != 1:
        # HEIC stores rotation in the picture structure itself, which is untouched.
        # A TIFF is re-saved with the rotation already applied to the pixels.
        first[TAG_ORIENTATION] = before.orientation
    if kind == "tiff" and sub:
        # A TIFF keeps its date in the main directory. Pillow drops the rest.
        if 0x9003 in sub:
            first[0x0132] = sub[0x9003]
        sub = {}
    new_exif = build_exif(first, sub) if (first or sub) else None
    if kind == "heif" and new_exif and not before.raw.exif:
        new_exif = None
        notes.append("This photo has no metadata block to keep fields in, so nothing was kept.")
    written = {("ifd0", tag) for tag in first} | {("exif", tag) for tag in sub}
    if sub:
        written.add(("ifd0", TAG_EXIF_IFD))

    if in_place:
        target = os.path.realpath(source)       # replace the file itself, not a shortcut to it
        try:
            if os.stat(target).st_nlink > 1:
                notes.append(
                    "This file has a second name on this disk (a hard link). "
                    "The copy under that other name was NOT cleaned."
                )
        except OSError:
            pass
    else:
        target = output or default_output(source)
        if os.path.isdir(target):
            target = os.path.join(target, os.path.basename(source))
        if os.path.abspath(target) == os.path.abspath(source) or _same_file(source, target):
            raise LeakyError(
                "The output file is the same as the original.",
                "Choose another name with -o, or add --in-place if you really want to replace the original.",
            )
        if os.path.lexists(target) and not overwrite:
            raise LeakyError(
                f"There is already a file called {target!r}. leaky has not replaced it.",
                "Choose another name with -o, or add --overwrite to replace it.",
            )
    folder = os.path.dirname(os.path.abspath(target))
    if not os.path.isdir(folder):
        try:
            os.makedirs(folder, exist_ok=True)
        except OSError as error:
            raise LeakyError(f"The folder {folder!r} could not be created ({error.strerror}).") from None
    _sweep(folder)
    temporary = os.path.join(folder, f".leaky-{os.getpid()}-{os.path.basename(target)}")
    try:
        if kind == "video":
            isobmff.clean_video(source, temporary, keep_times="date" in keep)
        else:
            data = b""
            if kind != "tiff":              # a TIFF is rewritten page by page from the file itself
                with open(source, "rb") as handle:
                    data = handle.read()
            if kind == "jpeg":
                cleaned = formats.clean_jpeg(data, new_exif)
            elif kind == "png":
                cleaned = formats.clean_png(data, new_exif)
            elif kind == "webp":
                cleaned = formats.clean_webp(data, new_exif)
            elif kind == "tiff":
                cleaned = formats.clean_tiff(source, new_exif)
            else:
                cleaned = isobmff.clean_heif(data, new_exif)
            with open(temporary, "wb") as handle:
                handle.write(cleaned)
            del data, cleaned
        after = analyze(temporary, deep=False)
        problems = _leftovers(after, keep, written)
        if problems:
            raise LeakyError(
                f"leaky could not remove everything from {os.path.basename(source)!r} "
                f"(left over: {', '.join(problems)}). No file was written.",
                "Your original is untouched. Please report this file type to the leaky project.",
            )
        try:
            shutil.copymode(source, temporary)
        except OSError:
            pass
        os.replace(temporary, target)
    except PermissionError:
        raise LeakyError(
            f"Your computer would not let leaky write to {folder!r}.",
            "Pick a different place with -o, for example your Desktop.",
        ) from None
    except OSError as error:
        raise LeakyError(f"The cleaned copy could not be saved ({error.strerror or error}).") from None
    finally:
        if os.path.exists(temporary):
            try:
                os.remove(temporary)
            except OSError:
                pass
    after.path = target
    if before.file_size and after.file_size > 2 * before.file_size and kind == "tiff":
        notes.append(
            "The copy is larger because this TIFF used lossy JPEG compression inside. "
            "It is stored without loss, so the picture is not degraded a second time."
        )
    return CleanResult(source=source, output=target, before=before, after=after, notes=notes)
