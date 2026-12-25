"""Offline geography: the nearest town and a small braille map.

Everything here reads two data files that ship inside the package. Nothing is
looked up online.
"""

from __future__ import annotations

import gzip
import math
import zlib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

CELLS = 4            # land bitmap cells per degree
_DIRECTIONS = [
    "north", "north-east", "east", "south-east",
    "south", "south-west", "west", "north-west",
]


@dataclass
class Place:
    name: str
    country: str
    distance_km: float
    direction: str
    population: int
    lat: float
    lon: float


def _data(name: str) -> bytes:
    return resources.files("leaky").joinpath("data", name).read_bytes()


@lru_cache(maxsize=1)
def _cities() -> list[tuple[str, str, float, float, int]]:
    rows = []
    for line in gzip.decompress(_data("cities.tsv.gz")).decode("utf-8").splitlines():
        name, code, lat, lon, population = line.split("\t")
        rows.append((name, code, float(lat), float(lon), int(population)))
    return rows


@lru_cache(maxsize=1)
def _countries() -> dict[str, str]:
    pairs = (line.split("\t") for line in _data("countries.tsv").decode("utf-8").splitlines())
    return {code: name for code, name in pairs}


@lru_cache(maxsize=1)
def _land() -> bytes:
    return zlib.decompress(_data("land.bin"))


def distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (
        math.sin((p2 - p1) / 2) ** 2
        + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    )
    return 6371.0088 * 2 * math.asin(min(1.0, math.sqrt(a)))


def compass(degrees: float) -> str:
    return _DIRECTIONS[int((degrees % 360) / 45 + 0.5) % 8]


def _bearing(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    delta = math.radians(lon2 - lon1)
    y = math.sin(delta) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(delta)
    return math.degrees(math.atan2(y, x)) % 360


def nearest_place(lat: float, lon: float) -> Place | None:
    best = None
    best_distance = float("inf")
    for name, code, city_lat, city_lon, population in _cities():
        if abs(city_lat - lat) * 111.0 > best_distance:
            continue
        distance = distance_km(lat, lon, city_lat, city_lon)
        if distance < best_distance:
            best_distance = distance
            best = (name, code, city_lat, city_lon, population)
    if best is None:
        return None
    name, code, city_lat, city_lon, population = best
    return Place(
        name=name,
        country=_countries().get(code, code),
        distance_km=best_distance,
        direction=compass(_bearing(city_lat, city_lon, lat, lon)),
        population=population,
        lat=city_lat,
        lon=city_lon,
    )


def is_land(lat: float, lon: float) -> bool:
    row = min(180 * CELLS - 1, max(0, int((90 - lat) * CELLS)))
    column = int(((lon + 180) % 360) * CELLS) % (360 * CELLS)
    index = row * 360 * CELLS + column
    return bool(_land()[index >> 3] & (0x80 >> (index & 7)))


_DOT = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))


def mini_map(
    lat: float, lon: float, width: int = 58, height: int = 13, span: float = 14.0
) -> tuple[list[list[tuple[str, str]]], float]:
    """Draw the region around a point. Returns rows of (character, role) and
    the width of the map in kilometres.

    Roles are "land", "coast", "sea", "pin" and "label".
    """
    dots_x, dots_y = width * 2, height * 4
    per_dot_lat = span / dots_y
    stretch = 1 / max(0.25, math.cos(math.radians(lat)))
    per_dot_lon = per_dot_lat * stretch
    top = min(90.0, lat + span / 2)
    left = lon - per_dot_lon * dots_x / 2

    def land_at(x: int, y: int) -> bool:
        point_lat = top - (y + 0.5) * per_dot_lat
        if point_lat < -90:
            return False
        return is_land(point_lat, left + (x + 0.5) * per_dot_lon)

    grid = [[land_at(x, y) for x in range(dots_x)] for y in range(dots_y)]
    rows: list[list[tuple[str, str]]] = []
    for row in range(height):
        line = []
        for column in range(width):
            bits = 0
            edge = False
            for dy in range(4):
                for dx in range(2):
                    x, y = column * 2 + dx, row * 4 + dy
                    if not grid[y][x]:
                        continue
                    neighbours = [
                        grid[ny][nx]
                        for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1))
                        if 0 <= nx < dots_x and 0 <= ny < dots_y
                    ]
                    if not all(neighbours):
                        edge = True
                        bits |= _DOT[dy][dx]
                    elif x % 4 == 0 and y % 4 == 0:
                        bits |= _DOT[dy][dx]
            if bits:
                line.append((chr(0x2800 + bits), "coast" if edge else "land"))
            else:
                line.append((" ", "sea"))
        rows.append(line)

    pin_row = min(height - 1, int((top - lat) / per_dot_lat / 4))
    pin_column = width // 2
    taken = {(pin_row, c) for c in range(pin_column - 2, pin_column + 3)}

    candidates = []
    for name, _code, city_lat, city_lon, population in _cities():
        if population < 300000:
            break       # the table is sorted by population, largest first
        y = (top - city_lat) / per_dot_lat / 4
        x = (((city_lon - left) + 180) % 360 - 180 + 0) / per_dot_lon / 2
        if 0 <= y < height and 0 <= x < width:
            candidates.append((int(y), int(x), name))
    placed = 0
    for row, column, name in candidates:
        if placed >= 5:
            break
        text = "•" + name
        if column + len(text) + 1 > width or len(name) > 18:
            continue
        cells = {(row, c) for c in range(column - 1, column + len(text) + 1)}
        if cells & taken:
            continue
        taken |= cells
        for index, char in enumerate(text):
            rows[row][column + index] = (char, "label")
        placed += 1
    rows[pin_row][pin_column] = ("◉", "pin")
    width_km = per_dot_lon * dots_x * 111.32 * math.cos(math.radians(lat))
    return rows, width_km
