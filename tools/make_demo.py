"""Render docs/demo.gif from leaky's real terminal output.

This is a maintainer script. It builds a sample photo with invented metadata,
runs the same code the `leaky` command runs, and draws the result as a
terminal recording. Nothing is read from the machine's own photos.

    pip install -e ".[dev]"
    python tools/make_demo.py

It uses fonts that ship with macOS (Menlo and Apple Braille).
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from PIL.TiffImagePlugin import IFDRational
from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import fixtures  # noqa: E402

from leaky import render  # noqa: E402
from leaky.analyze import analyze  # noqa: E402
from leaky.cleaner import clean_file  # noqa: E402

COLUMNS, ROWS = 80, 42
FONT_SIZE, LINE = 15, 19
PAD, BAR = 18, 34
BACKGROUND, FOREGROUND = (13, 17, 23), (201, 209, 217)
FONTS = "/System/Library/Fonts"
THEME = TerminalTheme(
    BACKGROUND, FOREGROUND,
    [(72, 79, 88), (255, 92, 87), (63, 185, 80), (227, 179, 65),
     (88, 166, 255), (210, 130, 240), (57, 197, 207), (201, 209, 217)],
    [(110, 118, 129), (255, 123, 114), (86, 211, 100), (240, 200, 90),
     (121, 192, 255), (226, 160, 250), (86, 212, 221), (240, 246, 252)],
)

Cell = tuple[str, tuple[int, int, int], tuple[int, int, int], bool]


def sample_photo(path: Path) -> None:
    """What a phone photo typically carries: place, time, device. No names."""
    exif = Image.Exif()
    exif[0x010F] = "Apple"
    exif[0x0110] = "iPhone 15 Pro"
    exif[0x0112] = 6
    exif[0x0131] = "17.5.1"
    exif[0x0132] = "2026:08:14 18:42:10"
    sub = exif.get_ifd(0x8769)
    sub[0x9003] = "2026:08:14 18:42:10"
    sub[0x9011] = "+02:00"
    sub[0x829A] = IFDRational(1, 120)
    sub[0x829D] = IFDRational(178, 100)
    sub[0x8827] = 64
    sub[0x920A] = IFDRational(6765, 1000)
    sub[0xA434] = "iPhone 15 Pro back triple camera 6.765mm f/1.78"
    gps = exif.get_ifd(0x8825)
    lat, lon = 41.8902, 12.4922
    gps[1], gps[2] = "N", fixtures._dms(lat)
    gps[3], gps[4] = "E", fixtures._dms(lon)
    gps[5], gps[6] = 0, IFDRational(48, 1)
    gps[17] = IFDRational(225, 1)
    gps[31] = IFDRational(47, 10)
    fixtures.picture(640, 480, seed=2).save(path, "JPEG", quality=88, exif=exif.tobytes())


def capture(action) -> list[list[Cell]]:
    """Run one leaky command and return its output as coloured cells."""
    console = Console(record=True, width=COLUMNS, force_terminal=True, color_system="truecolor",
                      highlight=False, file=open(os.devnull, "w"))
    action(console)
    lines: list[list[Cell]] = []
    for raw in console.export_text(styles=True).split("\n"):
        text = Text.from_ansi(raw)
        row: list[Cell] = []
        for index, char in enumerate(text.plain):
            style = text.get_style_at_offset(console, index)
            fore = tuple(style.color.get_truecolor(THEME)) if style.color else FOREGROUND
            back = tuple(style.bgcolor.get_truecolor(THEME, foreground=False)) if style.bgcolor else BACKGROUND
            if style.reverse:
                fore, back = back, fore
            row.append((char, fore, back, bool(style.bold)))
        while row and row[-1][0] == " " and row[-1][2] == BACKGROUND:
            row.pop()
        lines.append(row)
    while lines and not lines[-1]:
        lines.pop()
    return lines


def plain(text: str, colour=FOREGROUND, bold: bool = False) -> list[Cell]:
    return [(char, colour, BACKGROUND, bold) for char in text]


class Painter:
    def __init__(self) -> None:
        self.regular = ImageFont.truetype(f"{FONTS}/Menlo.ttc", FONT_SIZE, index=0)
        self.bold = ImageFont.truetype(f"{FONTS}/Menlo.ttc", FONT_SIZE, index=1)
        self.braille = ImageFont.truetype(f"{FONTS}/Apple Braille.ttf", FONT_SIZE + 2)
        self.cell = self.regular.getlength("M")
        self.width = int(PAD * 2 + self.cell * COLUMNS)
        self.height = BAR + PAD * 2 + LINE * ROWS

    def frame(self, screen: list[list[Cell]], cursor: bool) -> Image.Image:
        image = Image.new("RGB", (self.width, self.height), BACKGROUND)
        draw = ImageDraw.Draw(image)
        draw.rectangle([0, 0, self.width, BAR], fill=(33, 38, 45))
        for index, colour in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
            draw.ellipse([14 + index * 20, 11, 26 + index * 20, 23], fill=colour)
        draw.text((self.width / 2, BAR / 2), "leaky", font=self.regular, fill=(139, 148, 158), anchor="mm")
        visible = screen[-ROWS:]
        for row_index, row in enumerate(visible):
            y = BAR + PAD + row_index * LINE
            for column, (char, fore, back, bold) in enumerate(row[:COLUMNS]):
                x = PAD + column * self.cell
                if back != BACKGROUND:
                    draw.rectangle([x, y, x + self.cell, y + LINE - 1], fill=back)
                if char == " ":
                    continue
                if char == "−":     # a hairline glyph blurs in a GIF, so draw it solid
                    middle = y + LINE // 2
                    draw.rectangle([x + 1, middle - 1, x + self.cell - 2, middle], fill=fore)
                elif 0x2800 <= ord(char) <= 0x28FF:
                    draw.text((x, y - 1), char, font=self.braille, fill=fore)
                else:
                    draw.text((x, y), char, font=self.bold if bold else self.regular, fill=fore)
        if cursor and visible:
            x = PAD + len(visible[-1]) * self.cell
            y = BAR + PAD + (len(visible) - 1) * LINE
            draw.rectangle([x, y + 1, x + self.cell - 1, y + LINE - 2], fill=(139, 148, 158))
        return image


def main() -> None:
    painter = Painter()
    frames: list[Image.Image] = []
    durations: list[int] = []
    screen: list[list[Cell]] = []
    prompt = plain("~/Pictures ", (88, 166, 255), True) + plain("$ ", (139, 148, 158))

    def show(milliseconds: int, cursor: bool = True) -> None:
        frames.append(painter.frame(screen, cursor))
        durations.append(milliseconds)

    def run(command: str, output: list[list[Cell]], hold: int) -> None:
        screen.append(list(prompt))
        show(500)
        for char in command:
            screen[-1] = screen[-1] + plain(char, (240, 246, 252), True)
            show(55)
        show(350)
        for start in range(0, len(output), 4):
            screen.extend(output[start : start + 4])
            show(40, cursor=False)
        screen.append([])
        durations[-1] = hold

    with tempfile.TemporaryDirectory() as folder:
        previous = os.getcwd()
        os.chdir(folder)
        try:
            sample_photo(Path("photo.jpg"))
            report = capture(lambda c: render.print_report(c, analyze("photo.jpg")))
            cleaned = capture(lambda c: render.print_clean(c, clean_file("photo.jpg"), False))
            after = capture(lambda c: render.print_report(c, analyze("photo-clean.jpg")))
        finally:
            os.chdir(previous)

    run("leaky photo.jpg", report, 4200)
    run("leaky clean photo.jpg", cleaned, 2600)
    run("leaky photo-clean.jpg", after, 2800)

    # one shared palette keeps the file small and the colours steady
    holds = [index for index, value in enumerate(durations) if value >= 2000]
    sheet = Image.new("RGB", (painter.width, painter.height * len(holds)))
    for index, pick in enumerate(holds):
        sheet.paste(frames[pick], (0, index * painter.height))
    palette = sheet.quantize(colors=255, method=Image.Quantize.MEDIANCUT)
    indexed = [frame.quantize(palette=palette, dither=Image.Dither.NONE) for frame in frames]
    target = ROOT / "docs" / "demo.gif"
    indexed[0].save(target, save_all=True, append_images=indexed[1:], duration=durations, loop=0, optimize=False)
    seconds = sum(durations) / 1000
    print(f"{target}  {len(frames)} frames  {seconds:.1f} s  {target.stat().st_size / 1024:.0f} KB  "
          f"{painter.width}x{painter.height}")


if __name__ == "__main__":
    main()
