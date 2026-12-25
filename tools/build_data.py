"""Rebuild the small offline data files that ship inside leaky.

This is a maintainer script. It is never run by the installed tool.

    pip install geonamescache global-land-mask numpy
    python tools/build_data.py

Outputs (written to src/leaky/data/):

  cities.tsv.gz   name, country code, latitude, longitude, population for
                  every city with 15,000+ people. Source: GeoNames
                  (https://www.geonames.org), CC BY 4.0, via the
                  `geonamescache` package.
  countries.tsv   ISO country code and English name. Same source.
  land.bin        zlib-compressed bitmap of the world, one bit per quarter
                  degree (1440 x 720), 1 = land. Source: NOAA GLOBE elevation
                  data (public domain) via the `global-land-mask` package.
"""

from __future__ import annotations

import gzip
import zlib
from pathlib import Path

import geonamescache
import numpy as np
from global_land_mask import globe

OUT = Path(__file__).resolve().parents[1] / "src" / "leaky" / "data"
CELLS_PER_DEGREE = 4


def build_cities() -> None:
    cache = geonamescache.GeonamesCache(min_city_population=15000)
    rows = []
    for city in cache.get_cities().values():
        name = city["name"].replace("\t", " ").strip()
        rows.append(
            (
                -int(city["population"]),
                f"{name}\t{city['countrycode']}\t{city['latitude']:.4f}\t"
                f"{city['longitude']:.4f}\t{int(city['population'])}",
            )
        )
    rows.sort()
    text = "\n".join(line for _, line in rows) + "\n"
    with gzip.GzipFile(OUT / "cities.tsv.gz", "wb", compresslevel=9, mtime=0) as handle:
        handle.write(text.encode("utf-8"))

    countries = sorted(
        (code, info["name"]) for code, info in cache.get_countries().items()
    )
    (OUT / "countries.tsv").write_text(
        "".join(f"{code}\t{name}\n" for code, name in countries), encoding="utf-8"
    )
    print(f"cities: {len(rows)}  countries: {len(countries)}")


def build_land() -> None:
    step = 1.0 / CELLS_PER_DEGREE
    lats = 90 - step / 2 - np.arange(180 * CELLS_PER_DEGREE) * step
    lons = -180 + step / 2 + np.arange(360 * CELLS_PER_DEGREE) * step
    lon_grid, lat_grid = np.meshgrid(lons, lats)
    mask = globe.is_land(lat_grid, lon_grid)
    packed = np.packbits(mask.astype(np.uint8), axis=1).tobytes()
    (OUT / "land.bin").write_bytes(zlib.compress(packed, 9))
    print(f"land: {mask.shape}, {mask.mean():.1%} land")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    build_cities()
    build_land()
