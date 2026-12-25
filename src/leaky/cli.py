"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys

from rich.console import Console

from leaky import __version__, render
from leaky.analyze import Analysis, analyze
from leaky.cleaner import KEEP_CHOICES, clean_file
from leaky.errors import LeakyError
from leaky.scan import find_files, scan

USAGE = """\
leaky: see what a photo says about you, then remove it.

  leaky photo.jpg              show what is hidden inside one photo
  leaky clean photo.jpg        save a copy with all of it removed
  leaky scan ~/Pictures        count what a whole folder gives away

More options:
  leaky photo.jpg --save-preview out.jpg   save the hidden preview picture
  leaky photo.jpg --json                   print the findings as JSON
  leaky clean photo.jpg -o safe.jpg        choose the name of the cleaned copy
  leaky clean photo.jpg --keep date        remove everything except the date
  leaky clean photo.jpg --in-place         replace the original (no copy kept)
  leaky clean photo.jpg -o x.jpg --overwrite   allow replacing an existing x.jpg
  leaky clean photo.heic --to jpg          save a brand-new clean JPEG of the picture
  leaky scan folder --details              list the score of every file
  leaky scan folder --places               list the towns the photos were taken near

Everything runs on this computer. leaky never connects to the internet.
"""


class _Parser(argparse.ArgumentParser):
    """argparse, but a mistake becomes a plain-English message, not a usage dump."""

    def error(self, message: str) -> None:
        raise LeakyError(f"That command is not quite right: {message}.", "Run `leaky --help` to see examples.")


def _to_json(analysis: Analysis) -> dict:
    data: dict = {
        "file": analysis.path,
        "type": analysis.raw.label,
        "score": None if (analysis.damaged or analysis.unsure) else analysis.score,
        "level": analysis.level,
        "damaged": analysis.damaged or None,
        "cannot_check": analysis.unsure or None,
        "score_breakdown": [{"reason": label, "points": points} for label, points in analysis.breakdown],
        "findings": {
            name: [{"label": label, "value": value} for label, value in items]
            for name, items in analysis.sections.items() if items
        },
    }
    if analysis.gps:
        data["gps"] = {"latitude": round(analysis.gps.lat, 6), "longitude": round(analysis.gps.lon, 6)}
        if analysis.place:
            data["nearest_place"] = {
                "name": analysis.place.name, "country": analysis.place.country,
                "distance_km": round(analysis.place.distance_km, 2),
            }
    return data


def _report(args: list[str], console: Console) -> int:
    parser = _Parser(prog="leaky", add_help=False)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-map", action="store_true")
    parser.add_argument("--save-preview", metavar="FILE")
    options = parser.parse_args(args)
    results = []
    failed = 0
    for path in options.files:
        try:
            if os.path.isdir(path):
                raise LeakyError(f"{path!r} is a folder.", f"To check every photo inside it, run: leaky scan {path}")
            analysis = analyze(path)
        except LeakyError as error:
            _fail(console, error)
            failed += 1
            continue
        results.append(analysis)
        if not options.json:
            render.print_report(console, analysis, show_map=not options.no_map)
        if options.save_preview:
            if analysis.thumbnail:
                try:
                    with open(options.save_preview, "wb") as handle:
                        handle.write(analysis.thumbnail)
                except OSError as error:
                    _fail(console, LeakyError(f"The preview could not be saved ({error.strerror})."))
                    failed += 1
                else:
                    if not options.json:
                        console.print(f"  Hidden preview saved as [bold]{options.save_preview}[/bold]\n")
            elif not options.json:
                console.print("  This file has no hidden preview picture to save.\n")
    if options.json:
        payload = [_to_json(item) for item in results]
        print(json.dumps(payload[0] if len(options.files) == 1 and payload else payload, indent=2, ensure_ascii=False))
    return 1 if failed else 0


def _clean(args: list[str], console: Console) -> int:
    parser = _Parser(prog="leaky clean", add_help=False)
    parser.add_argument("paths", nargs="+")
    parser.add_argument("-o", "--output")
    parser.add_argument("--in-place", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--to", choices=["jpg"], metavar="jpg")
    parser.add_argument("--keep", action="append", default=[])
    options = parser.parse_args(args)
    keep: set[str] = set()
    for chunk in options.keep:
        for name in chunk.split(","):
            name = name.strip().lower()
            if not name:
                continue
            if name not in KEEP_CHOICES:
                choices = ", ".join(sorted(KEEP_CHOICES))
                extra = " Location can never be kept." if name in ("gps", "location") else ""
                raise LeakyError(f"--keep does not know {name!r}.{extra}", f"You can keep: {choices}.")
            keep.add(name)
    if options.in_place and options.output:
        raise LeakyError("Use either --in-place or -o, not both.")

    jobs: list[tuple[str, str | None]] = []
    for path in options.paths:
        if os.path.isdir(path):
            root = os.path.normpath(path)
            target_root = options.output
            if not target_root:
                target_root, number = f"{root}-clean", 2
                while os.path.lexists(target_root):     # never write into an earlier run's folder
                    target_root, number = f"{root}-clean-{number}", number + 1
            for found in find_files([root]):
                target = None if options.in_place else os.path.join(target_root, os.path.relpath(found, root))
                jobs.append((found, target))
        else:
            jobs.append((path, None))
    if not jobs:
        console.print("\n  No photos or videos found there.\n")
        return 0
    single = len(jobs) == 1 and not os.path.isdir(options.paths[0])
    if options.output and not single and not all(os.path.isdir(p) for p in options.paths):
        if os.path.isfile(options.output):
            raise LeakyError("With more than one photo, -o must be a folder.")
    failed = 0
    for source, target in jobs:
        if target is None and options.output and not options.in_place:
            if single and not os.path.isdir(options.output):
                target = options.output
            else:
                target = os.path.join(options.output, os.path.basename(source))
        try:
            result = clean_file(source, target, keep, options.in_place, options.overwrite, options.to)
        except LeakyError as error:
            _fail(console, error)
            failed += 1
            continue
        render.print_clean(console, result, options.in_place)
    if len(jobs) > 1:
        console.print(f"  {len(jobs) - failed} of {len(jobs)} files cleaned.\n")
    return 1 if failed else 0


def _scan(args: list[str], console: Console) -> int:
    parser = _Parser(prog="leaky scan", add_help=False)
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--details", action="store_true")
    parser.add_argument("--places", action="store_true")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args(args)
    if options.json or not console.is_terminal:
        summary = scan(options.paths)
    else:
        with console.status("  Reading photos...") as status:
            summary = scan(
                options.paths,
                progress=lambda done, total: status.update(f"  Reading photos... {done + 1:,} of {total:,}"),
            )
    if options.json:
        print(json.dumps({
            "files": len(summary.files),
            "with_gps": len(summary.with_gps),
            "distinct_places": len(summary.places()),
            "with_date": summary.count("when"),
            "with_device": summary.count("device"),
            "with_names": summary.count("who"),
            "with_ids": summary.count("ids"),
            "with_preview": summary.count("thumbnail"),
            "clean": len(summary.files) - len(summary.leaking),
            "unreadable": len(summary.unreadable),
            "note": "unreadable files are damaged, incomplete or in a layout leaky cannot check, and are not counted as clean",
        }, indent=2))
    else:
        render.print_scan(console, summary, options.details, options.places)
    return 0


def _fail(console: Console, error: LeakyError) -> None:
    stderr = Console(stderr=True, highlight=False)
    stderr.print(f"\n  [bold red]leaky could not do that.[/bold red] {error.message}", soft_wrap=True)
    if error.hint:
        stderr.print(f"  [grey62]{error.hint}[/grey62]", soft_wrap=True)
    stderr.print()
    del console


def _quiet_exit() -> None:
    """Stop Python complaining about a closed pipe while it shuts down."""
    try:
        sys.stdout = open(os.devnull, "w")
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    console = Console(highlight=False)
    if not args or any(arg in ("-h", "--help", "help") for arg in args[:2]) or "--help" in args:
        print(USAGE)
        return 0
    if args[0] in ("-V", "--version", "version"):
        print(f"leaky {__version__}")
        return 0
    command = _report
    if args[0] == "clean":
        command, args = _clean, args[1:]
    elif args[0] == "scan":
        command, args = _scan, args[1:]
    elif args[0] in ("show", "report"):
        args = args[1:]
    if not args:
        print(USAGE)
        return 1
    try:
        return command(args, console)
    except LeakyError as error:
        _fail(console, error)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    except BrokenPipeError:         # the reader closed early, as in `leaky photo.jpg | head`
        _quiet_exit()
        return 0
    except SystemExit as stop:      # rich ends the program this way when a pipe closes
        _quiet_exit()
        return stop.code if isinstance(stop.code, int) else 0
    except Exception as error:      # last resort: never show a traceback to a non-coder
        if os.environ.get("LEAKY_DEBUG"):
            raise
        _fail(console, LeakyError(
            f"Something unexpected went wrong ({type(error).__name__}: {error}).",
            "Your files were not changed. Set LEAKY_DEBUG=1 and run again to see the technical details.",
        ))
        return 1
