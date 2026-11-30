"""Draws Lanely's app icons from the logo's geometry (the same shapes as crates/hub/web/icons/logo.svg).

    python scripts/make-icons.py

Three lines (machines) meet in one lit point (the board). Needs Pillow.
"""
import os
from PIL import Image, ImageDraw

OUT = os.path.join(os.path.dirname(__file__), "..", "crates", "hub", "web", "icons")
GROUND, INK, LAMP = (23, 25, 28, 255), (228, 233, 238, 255), (76, 194, 127, 255)
SS = 4  # drawn this many times larger, then scaled down, for smooth edges


def bezier(p0, p1, p2, p3, n=120):
    for i in range(n + 1):
        t = i / n
        u = 1 - t
        yield (u**3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t**3 * p3[0],
               u**3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t**3 * p3[1])


# The mark in a 64 x 64 box: the lines' centre lines (width 5, round ends) and the lamp.
LINES = [list(bezier((10, 14), (28, 14), (30, 32), (46, 32))),
         [(10, 32), (46, 32)],
         list(bezier((10, 50), (28, 50), (30, 32), (46, 32)))]
STROKE, NODE, NODE_R = 5, (48, 32), 8
MARK_CENTER = (31.75, 32)  # the middle of what is drawn, so the mark sits centred in an icon


def icon(size, mark, radius, name):
    """`mark`: the 64-unit box's share of the icon's width. `radius`: corner radius as a share (0 = square)."""
    n = size * SS
    im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, n - 1, n - 1], radius=int(n * radius), fill=GROUND)
    k = n * mark / 64
    at = lambda p: (n / 2 + (p[0] - MARK_CENTER[0]) * k, n / 2 + (p[1] - MARK_CENTER[1]) * k)
    dot = lambda p, r, c: d.ellipse([at(p)[0] - r * k, at(p)[1] - r * k, at(p)[0] + r * k, at(p)[1] + r * k], fill=c)
    for line in LINES:
        steps = [line[0]]
        for a, b in zip(line, line[1:]):  # dots close together make a line with round ends
            m = max(2, int(max(abs(b[0] - a[0]), abs(b[1] - a[1])) * k / 2))
            steps += [(a[0] + (b[0] - a[0]) * i / m, a[1] + (b[1] - a[1]) * i / m) for i in range(1, m + 1)]
        for p in steps:
            dot(p, STROKE / 2, INK)
    dot(NODE, NODE_R, LAMP)
    im.resize((size, size), Image.LANCZOS).save(os.path.join(OUT, name), optimize=True)


icon(192, 0.72, 0.22, "icon-192.png")
icon(512, 0.72, 0.22, "icon-512.png")
icon(512, 0.56, 0, "icon-maskable-512.png")  # full bleed; the mark stays inside the safe middle
icon(180, 0.70, 0, "apple-touch-icon.png")   # iOS rounds the corners itself
print("icons written to", os.path.normpath(OUT))
