"""Summarise a folder without printing anything private about any one photo."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from leaky.analyze import Analysis, analyze
from leaky.errors import LeakyError

SUFFIXES = {
    ".jpg", ".jpeg", ".jpe", ".png", ".webp", ".tif", ".tiff", ".heic", ".heif",
    ".avif", ".mp4", ".mov", ".m4v", ".dng",
}


@dataclass
class ScanSummary:
    files: list[Analysis] = field(default_factory=list)
    unreadable: list[tuple[str, str]] = field(default_factory=list)

    def count(self, section: str) -> int:
        return sum(1 for item in self.files if item.sections[section])

    @property
    def with_gps(self) -> list[Analysis]:
        return [item for item in self.files if item.gps]

    @property
    def leaking(self) -> list[Analysis]:
        return [item for item in self.files if item.score > 0]

    def places(self) -> dict[tuple[float, float], list[Analysis]]:
        """Group GPS photos into cells about one kilometre across."""
        groups: dict[tuple[float, float], list[Analysis]] = {}
        for item in self.with_gps:
            key = (round(item.gps.lat, 2), round(item.gps.lon, 2))
            groups.setdefault(key, []).append(item)
        return groups

    def devices(self) -> set[str]:
        return {
            value for item in self.files for label, value in item.sections["device"]
            if label == "Camera or phone"
        }


def find_files(paths: list[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        real = os.path.realpath(candidate)      # a shortcut and its target are one photo
        if real not in seen:
            seen.add(real)
            found.append(candidate)

    for path in paths:
        if os.path.isfile(path):
            add(path)
        elif os.path.isdir(path):
            for folder, folders, names in os.walk(path):
                folders[:] = sorted(name for name in folders if not name.startswith("."))
                for name in sorted(names):
                    if not name.startswith(".") and os.path.splitext(name)[1].lower() in SUFFIXES:
                        full = os.path.join(folder, name)
                        if os.path.isfile(full):
                            add(full)
        else:
            raise LeakyError(
                f"There is no file or folder called {path!r}.",
                "Check the spelling, or drag the folder into the terminal window to paste its full path.",
            )
    return found


def scan(paths: list[str], progress=None) -> ScanSummary:
    summary = ScanSummary()
    files = find_files(paths)
    for index, path in enumerate(files):
        if progress:
            progress(index, len(files))
        try:
            result = analyze(path, deep=False)
        except LeakyError as error:
            summary.unreadable.append((path, error.message))
            continue
        except (Exception, RecursionError):      # one strange file must never stop the whole scan
            if os.environ.get("LEAKY_DEBUG"):
                raise
            summary.unreadable.append((path, "leaky could not read this file"))
            continue
        if result.damaged:
            summary.unreadable.append((path, f"damaged or incomplete: {result.damaged}"))
        elif result.unsure:
            summary.unreadable.append((path, f"cannot be checked: {result.unsure}"))
        else:
            summary.files.append(result)
    return summary
