"""Dibuja el fondo del mar del mapa (`src/pages/sea-{dark,light}.webp`): transparente en la costa, oscuro donde es hondo.

Solo hace falta para cambiarlo. Necesita numpy y Pillow. Datos: ETOPO1 de NOAA, de dominio público:
  curl -g -o etopo.nc 'https://coastwatch.pfeg.noaa.gov/erddap/griddap/etopo180.nc?altitude[(-90):5:(90)][(-180):5:(180)]'
  python3 ui/sea.py etopo.nc
"""

import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageFilter

SIZE = 2048
ROWS, COLUMNS = 2161, 4321
# metros de hondo → qué tanto tapa
DEPTH = [0, 60, 200, 1000, 2500, 4000, 5500, 8000]
COVER = [0, 0.04, 0.16, 0.42, 0.62, 0.8, 0.93, 1]
DEEP = {"dark": (12, 22, 52), "light": (62, 146, 228)}

raw = Path(sys.argv[1]).read_bytes()
size = ROWS * COLUMNS * 2
start = len(raw) - size - size % 4  # NetCDF clásico: la altura es lo último, y termina en múltiplo de 4
height = np.frombuffer(raw[start : start + size], ">i2").reshape(ROWS, COLUMNS).astype(np.float32)

# de latitud a Mercator, como las teselas
y = (np.arange(SIZE) + 0.5) / SIZE
lat = np.degrees(np.arctan(np.sinh(np.pi * (1 - 2 * y))))
row = (lat + 90) * 12
column = (np.arange(SIZE) + 0.5) / SIZE * 4320
r0, c0 = np.floor(row).astype(int), np.floor(column).astype(int)
fr, fc = (row - r0)[:, None], (column - c0)[None, :]
at = lambda r, c: height[np.ix_(np.minimum(r, ROWS - 1), np.minimum(c, COLUMNS - 1))]
meters = (at(r0, c0) * (1 - fc) + at(r0, c0 + 1) * fc) * (1 - fr) + (at(r0 + 1, c0) * (1 - fc) + at(r0 + 1, c0 + 1) * fc) * fr

cover = Image.fromarray((np.interp(-meters, DEPTH, COVER) * 255).astype(np.uint8))
# la tierra cuenta como llano: al difuminar, la costa queda clara
soft = cover.filter(ImageFilter.GaussianBlur(7))
shore = cover.filter(ImageFilter.MinFilter(3)).filter(ImageFilter.GaussianBlur(1))
alpha = np.minimum(np.asarray(soft), np.asarray(shore).astype(int) * 2).clip(0, 255).astype(np.uint8)
for name, color in DEEP.items():
    out = Image.new("RGB", (SIZE, SIZE), color)
    out.putalpha(Image.fromarray(alpha))
    target = Path(__file__).parent / f"src/pages/sea-{name}.webp"
    out.save(target, quality=60, alpha_quality=70, method=6, exact=True)
    print(target, target.stat().st_size // 1024, "KB")
