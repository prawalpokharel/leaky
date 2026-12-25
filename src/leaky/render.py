"""Everything that is printed to the terminal."""

from __future__ import annotations

import os

from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from leaky import geo
from leaky.analyze import SECTIONS, TITLES, Analysis, how_long_ago
from leaky.cleaner import CleanResult
from leaky.formats import _size
from leaky.scan import ScanSummary

LEVEL_COLOUR = {"CLEAN": "green", "LOW": "yellow", "MEDIUM": "dark_orange", "HIGH": "red", "DAMAGED": "red", "UNCHECKED": "yellow"}
_MAP_STYLE = {"land": "green4", "coast": "green3", "sea": "", "pin": "bold red", "label": "bold white"}
_SECTION_COLOUR = {
    "where": "red", "when": "dark_orange", "device": "cyan", "software": "bright_blue",
    "who": "magenta", "ids": "yellow", "thumbnail": "bright_red", "other": "white",
}
_PHRASE = {
    "where": "where you were standing",
    "when": "when you were there",
    "who": "who you are",
    "ids": "which exact camera you own",
    "device": "what you shot it with",
    "software": "what apps you use",
    "thumbnail": "a second, hidden copy of the picture",
}


def _quote(path: str) -> str:
    return f'"{path}"' if any(ch in path for ch in " ()'&;") else path


def score_bar(score: int, level: str, width: int = 30) -> Text:
    filled = round(score / 100 * width)
    colour = LEVEL_COLOUR[level]
    bar = Text()
    if level in ("DAMAGED", "UNCHECKED"):
        bar.append("unknown ", style=f"bold {colour}")
        bar.append("DAMAGED FILE" if level == "DAMAGED" else "CANNOT BE CHECKED", style=f"bold reverse {colour}")
        return bar
    bar.append("█" * filled, style=colour)
    bar.append("░" * (width - filled), style="grey37")
    bar.append(f"  {score}/100 ", style=f"bold {colour}")
    bar.append(level, style=f"bold reverse {colour}")
    return bar


def _headline(analysis: Analysis) -> str:
    parts = [_PHRASE[name] for name in SECTIONS if name in _PHRASE and analysis.sections[name]]
    if analysis.sections["where"] and analysis.gps is None:
        parts[0] = "the name of the place"
    if not parts:
        return "This file holds a few stray details, nothing that points at you."
    if len(parts) == 1:
        listing = parts[0]
    else:
        listing = ", ".join(parts[:-1]) + " and " + parts[-1]
    return f"Anyone you send this file to can read {listing}."


def _place_line(place: geo.Place) -> str:
    where = f"{place.name}, {place.country}"
    if place.distance_km < 0.4:
        return f"In the middle of {where}"
    if place.distance_km > 150:
        return f"Far from any town. The nearest in leaky's table is {where}, {place.distance_km:,.0f} km away"
    distance = f"{place.distance_km * 1000:.0f} m" if place.distance_km < 1 else f"{place.distance_km:.1f} km"
    return f"About {distance} {place.direction} of the centre of {where}"


def print_report(console: Console, analysis: Analysis, show_map: bool = True) -> None:
    raw = analysis.raw
    console.print()
    title = Text("  leaky ", style="bold reverse")
    title.append(f"  {os.path.basename(analysis.path)}", style="bold")
    console.print(title)
    facts = [raw.label]
    if raw.width and raw.height:
        facts.append(f"{raw.width} × {raw.height}")
    facts.append(_size(analysis.file_size))
    console.print(Text("  " + " · ".join(facts), style="grey62"))
    console.print()
    if analysis.damaged:
        line = Text("  LEAK SCORE  ", style="bold")
        line.append("unknown ", style="bold red")
        line.append("DAMAGED FILE", style="bold reverse red")
        console.print(line)
        console.print(Padding(Text(
            f"This file is damaged or incomplete: {analysis.damaged}. leaky could only read part of it, "
            "so it cannot tell you what is inside or call it clean. Treat it as if it holds everything "
            "a photo can hold.", style="italic"), (0, 2, 0, 2)))
    elif analysis.unsure:
        line = Text("  LEAK SCORE  ", style="bold")
        line.append("unknown ", style="bold yellow")
        line.append("CANNOT BE CHECKED", style="bold reverse yellow")
        console.print(line)
        console.print(Padding(Text(
            f"leaky has no checklist for the way this file is put together: {analysis.unsure}. "
            "It cannot promise what is inside, so it will not call it clean.", style="italic"), (0, 2, 0, 2)))
    else:
        line = Text("  LEAK SCORE  ", style="bold")
        line.append_text(score_bar(analysis.score, analysis.level))
        console.print(line)

    if analysis.score == 0 and not analysis.damaged and not analysis.unsure:
        console.print()
        console.print(Padding(
            "[green]Nothing hidden in this file.[/green] No location, no dates, no names, no device details.", (0, 2)))
        console.print("  [grey62]What is visible in the picture itself is, of course, still visible.[/grey62]")
        console.print()
        return

    if analysis.damaged or analysis.unsure:
        if any(analysis.sections.values()):
            console.print()
            console.print(Text("  What leaky could still read:", style="grey62"))
    else:
        console.print(Padding(Text(_headline(analysis), style="italic"), (0, 2, 0, 2)))
    for name in SECTIONS:
        items = analysis.sections[name]
        if not items:
            continue
        colour = _SECTION_COLOUR[name]
        console.print()
        console.print(Text(f"  ▌ {TITLES[name]}", style=f"bold {colour}"))
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="grey62", no_wrap=True)
        grid.add_column(overflow="fold")
        for label, value in items:
            strong = label in ("Coordinates", "Taken", "Camera or phone")
            grid.add_row(label, Text(value, style="bold" if strong else ""))
            if label == "Coordinates" and analysis.place:
                grid.add_row("", Text(_place_line(analysis.place), style=f"bold {colour}"))
            if label == "Taken" and analysis.taken:
                ago = how_long_ago(analysis.taken)
                if ago:
                    grid.add_row("", Text(ago, style="grey62"))
        console.print(Padding(grid, (0, 2, 0, 4)))
        if name == "where" and analysis.gps:
            gps = analysis.gps
            if gps.error_m:
                note = f"The device recorded its own accuracy as within {gps.error_m:.0f} m."
            else:
                note = "Phone GPS is usually right to within a few metres outdoors."
            console.print(Text("    " + note, style="grey62"))
            if show_map and console.width >= 66:
                rows, width_km = geo.mini_map(gps.lat, gps.lon)
                console.print()
                for cells in rows:
                    text = Text("    ")
                    for char, role in cells:
                        text.append(char, style=_MAP_STYLE[role])
                    console.print(text, soft_wrap=False)
                caption = Text("    ")
                caption.append("◉", style="bold red")
                caption.append(f" photo taken here · map is about {round(width_km, -2):,.0f} km wide", style="grey62")
                console.print(caption)
        if name == "thumbnail":
            console.print(Text(
                f"    Save it to look: leaky {_quote(analysis.path)} --save-preview preview.jpg", style="grey62"
            ))

    console.print()
    if analysis.damaged:
        console.print(Padding(
            "leaky will not clean a damaged file. Open it in a photo or video app, export a fresh copy "
            "and check that one.", (0, 2)))
    elif analysis.unsure and analysis.raw.kind == "video":
        console.print(Padding(
            "leaky cannot clean this video. Export a fresh copy from a video app with location turned off, "
            "then check that copy.", (0, 2)))
    elif analysis.unsure:
        fix = Text("  Safe route, a fresh JPEG copy:  ", style="bold")
        fix.append(f"leaky clean {_quote(analysis.path)} --to jpg", style="bold green")
        console.print(fix)
    else:
        fix = Text("  Remove all of this:  ", style="bold")
        fix.append(f"leaky clean {_quote(analysis.path)}", style="bold green")
        console.print(fix)
    console.print()


def print_clean(console: Console, result: CleanResult, in_place: bool) -> None:
    console.print()
    name = os.path.basename(result.source)
    removed = [label for label, _ in result.before.breakdown]
    kept = [label for label, _ in result.after.breakdown]
    removed = [label for label in removed if label not in kept]
    if result.before.score == 0:
        console.print(f"  [green]✓[/green] [bold]{name}[/bold] was already clean.")
    else:
        console.print(f"  [green]✓[/green] [bold]{name}[/bold] cleaned.")
    for label in removed:
        console.print(f"    [red]−[/red] {label}")
    for label in kept:
        console.print(f"    [yellow]•[/yellow] kept on request: {label}")
    for note in result.notes:
        console.print(f"    [yellow]![/yellow] {note}")
    before = score_bar(result.before.score, result.before.level, 14)
    after = score_bar(result.after.score, result.after.level, 14)
    line = Text("    before ")
    line.append_text(before)
    console.print(line)
    line = Text("    after  ")
    line.append_text(after)
    console.print(line)
    if result.converted:
        console.print("    [grey62]Checked by reading the new file back.[/grey62]")
    else:
        console.print("    [grey62]Checked by reading the new file back. The picture itself is untouched.[/grey62]")
    where = "Replaced the original" if in_place else "Saved as"
    console.print(f"    {where}: [bold green]{result.output}[/bold green]")
    console.print()


def print_scan(console: Console, summary: ScanSummary, details: bool, places: bool) -> None:
    total = len(summary.files)
    console.print()
    if total == 0:
        console.print("  No photos or videos found there.")
        if summary.unreadable:
            console.print(f"  [yellow]{len(summary.unreadable)} files are damaged or unreadable.[/yellow]")
        console.print()
        return
    leaking = summary.leaking
    console.print(Text(f"  leaky scanned {total:,} photos and videos", style="bold"))
    console.print()

    def row(count: int, text: str, colour: str) -> None:
        width = 24
        filled = round(count / total * width) if total else 0
        if count and not filled:
            filled = 1
        line = Text("  ")
        line.append("█" * filled, style=colour)
        line.append("░" * (width - filled), style="grey37")
        line.append(f" {count:>5,}  ", style="bold")
        line.append(text)
        console.print(line)

    groups = summary.places()
    row(len(summary.with_gps), "carry an exact GPS location", "red")
    row(summary.count("when"), "carry the date and time", "dark_orange")
    row(summary.count("device"), "name the camera or phone", "cyan")
    row(summary.count("who"), "carry a name or contact detail", "magenta")
    row(summary.count("ids"), "carry a serial number or unique ID", "yellow")
    row(summary.count("thumbnail"), "hide a preview picture", "bright_red")
    row(total - len(leaking), "are already clean", "green")
    console.print()
    if groups:
        console.print(Padding(
            f"The GPS photos were taken in [bold red]{len(groups):,} different places[/bold red] "
            "[grey62](counting spots about 1 km apart as different)[/grey62].", (0, 2)))
        biggest = max(len(items) for items in groups.values())
        if biggest >= 3 and len(groups) > 1:
            console.print(Padding(
                f"[bold]{biggest:,}[/bold] of them were taken at the same spot. "
                "A place that keeps coming up is usually home or work.", (0, 2)))
    devices = summary.devices()
    if devices:
        console.print(f"  They were taken with [bold]{len(devices)}[/bold] different cameras or phones.")
    if leaking:
        average = sum(item.score for item in summary.files) / total
        worst = max(item.score for item in summary.files)
        console.print(f"  Average leak score [bold]{average:.0f}[/bold]/100, highest [bold]{worst}[/bold]/100.")

    if places and groups:
        console.print()
        table = Table(box=None, padding=(0, 2), show_header=True, header_style="grey62")
        table.add_column("  Photos", justify="right")
        table.add_column("Near")
        named: dict[str, int] = {}
        for items in groups.values():
            place = items[0].place
            label = f"{place.name}, {place.country}" if place else "an unnamed spot"
            named[label] = named.get(label, 0) + len(items)
        for label, count in sorted(named.items(), key=lambda pair: -pair[1])[:25]:
            table.add_row(f"{count:,}", label)
        console.print(table)

    if details:
        console.print()
        table = Table(box=None, padding=(0, 2), show_header=True, header_style="grey62")
        table.add_column("  Score", justify="right")
        table.add_column("File", overflow="fold")
        table.add_column("Carries", overflow="fold")
        folders = [os.path.dirname(os.path.abspath(item.path)) for item in summary.files]
        root = os.path.commonpath(folders)
        for item in sorted(summary.files, key=lambda entry: -entry.score):
            colour = LEVEL_COLOUR[item.level]
            carries = ", ".join(label.lower() for label, _ in item.breakdown) or "nothing"
            shown = os.path.relpath(os.path.abspath(item.path), root)
            table.add_row(f"[{colour}]{item.score}[/{colour}]", shown, carries)
        console.print(table)

    if summary.unreadable:
        console.print()
        console.print(Padding(
            f"[yellow]{len(summary.unreadable)} files are damaged or unreadable.[/yellow] [grey62]They are not "
            "counted above, and leaky cannot say whether they are clean.[/grey62]", (0, 2)))
        if details:
            for path, reason in summary.unreadable:
                console.print(f"    [grey62]{path}: {reason}[/grey62]")
    console.print()
    if leaking:
        console.print("  [grey62]No private details are shown here. Look at one photo with:[/grey62]  leaky PHOTO")
        console.print("  [grey62]Make cleaned copies of a whole folder with:[/grey62]  [bold green]leaky clean FOLDER[/bold green]")
    elif summary.unreadable:
        console.print("  [grey62]None of the files leaky could read carry hidden details.[/grey62]")
    else:
        console.print("  [green]Nothing to clean. None of these files carry hidden details.[/green]")
    console.print()
