# SPDX-License-Identifier: BSD-3-Clause
"""Add the emoji that Mozilla's Twemoji font lacks, drawn from the SVG files of Twemoji.

The font stopped at Unicode 14. fetch_assets.py calls complete(); fontTools
comes from the wheel in assets.lock, so nothing has to be installed. Same
inputs, same bytes.

Only what the missing pictures use is understood: filled paths, circles and
ellipses in plain colours, transformations, lines with round ends. Anything else
stops the build instead of drawing something wrong.
"""
import io
import math
import re
import sys
import xml.etree.ElementTree as ET

UNITS, TOP, SIZE = 512, 448, 36        # of the font: em, y of the upper edge; of the SVG: its width
SVG = "{http://www.w3.org/2000/svg}"
ATTRIBUTES = {"fill", "stroke", "stroke-linecap", "stroke-miterlimit", "transform", "clip-path", "fill-rule", "d", "cx", "cy", "r",
              "rx", "ry", "id", "viewBox", "{http://www.w3.org/XML/1998/namespace}space"}


def rgb(text: str) -> tuple[int, int, int]:
    if m := re.fullmatch(r"#([0-9a-fA-F])([0-9a-fA-F])([0-9a-fA-F])", text):
        return tuple(int(c * 2, 16) for c in m.groups())
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", text):
        raise ValueError(f"colour {text}")
    return tuple(int(text[i:i + 2], 16) for i in (1, 3, 5))


def transformation(text: str):
    from fontTools.misc.transform import Identity
    t = Identity
    for name, args in re.findall(r"(\w+)\s*\(([^)]*)\)", text):
        a = [float(x) for x in re.findall(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", args)]
        if name == "matrix":
            t = t.transform(a)
        elif name == "translate":
            t = t.translate(*a)
        elif name == "scale":
            t = t.scale(*a)
        elif name == "rotate":
            x, y = a[1:] or (0, 0)
            t = t.translate(x, y).rotate(math.radians(a[0])).translate(-x, -y)
        else:
            raise ValueError(f"transformation {name}")
    return t


def ellipse(pen, cx, cy, rx, ry):
    k = 4 / 3 * (math.sqrt(2) - 1)
    pen.moveTo((cx + rx, cy))
    for (ax, ay), (bx, by) in (((1, 0), (0, 1)), ((0, 1), (-1, 0)), ((-1, 0), (0, -1)), ((0, -1), (1, 0))):
        pen.curveTo((cx + rx * (ax + k * bx), cy + ry * (ay + k * by)), (cx + rx * (bx + k * ax), cy + ry * (by + k * ay)),
                    (cx + rx * bx, cy + ry * by))
    pen.closePath()


def round_line(pen, draw, width):
    """The outline of a line with round ends: overlapping pieces that all turn the same way."""
    from fontTools.pens.recordingPen import RecordingPen
    record, steps, r, lines = RecordingPen(), 8, width / 2, []
    draw(record)
    for op, args in record.value:
        if op == "moveTo":
            lines.append([args[0]])
        elif op == "lineTo":
            lines[-1].append(args[0])
        elif op == "curveTo" and len(args) == 3:
            p = [lines[-1][-1], *args]
            for i in range(1, steps + 1):
                t = i / steps
                w = ((1 - t) ** 3, 3 * t * (1 - t) ** 2, 3 * t * t * (1 - t), t ** 3)
                lines[-1].append(tuple(sum(k * q[axis] for k, q in zip(w, p)) for axis in (0, 1)))
        elif op != "endPath":
            raise ValueError(f"{op} in a line")
    for points in lines:
        for x, y in points:
            ellipse(pen, x, y, r, r)
        for (x0, y0), (x1, y1) in zip(points, points[1:]):
            if long := math.hypot(x1 - x0, y1 - y0):
                nx, ny = (y0 - y1) / long * r, (x1 - x0) / long * r
                pen.moveTo((x0 - nx, y0 - ny))
                for corner in ((x1 - nx, y1 - ny), (x1 + nx, y1 + ny), (x0 + nx, y0 + ny)):
                    pen.lineTo(corner)
                pen.closePath()


def layers(svg: str):
    """(colour, function that draws to a pen in SVG units) for every shape, from the back to the front."""
    from fontTools.misc.transform import Identity
    from fontTools.pens.recordingPen import RecordingPen
    from fontTools.pens.transformPen import TransformPen
    from fontTools.svgLib.path import parse_path
    out = []

    def walk(e, colour, t):
        if e.tag == SVG + "defs" or e.tag == SVG + "clipPath":
            return                       # see below
        if strange := set(e.keys()) - ATTRIBUTES:
            raise ValueError(f"attribute {strange}")
        colour = e.get("fill", colour)
        t = t.transform(transformation(e.get("transform", "")))
        # A clip-path is left out: in these pictures it only cuts at the edge of
        # the square, and nothing goes beyond that.
        if e.tag in (SVG + "svg", SVG + "g"):
            for child in e:
                walk(child, colour, t)
            return
        if e.tag == SVG + "path":
            def draw(pen):
                parse_path(e.get("d"), pen)
        elif e.tag in (SVG + "circle", SVG + "ellipse"):
            cx, cy, r, rx, ry = (float(e.get(k, 0)) for k in ("cx", "cy", "r", "rx", "ry"))

            def draw(pen):
                ellipse(pen, cx, cy, r or rx, r or ry)
        else:
            raise ValueError(f"element {e.tag}")
        if e.get("fill-rule") == "evenodd":
            shape = RecordingPen()
            draw(shape)
            if sum(op == "moveTo" for op, _ in shape.value) > 1:
                raise ValueError("evenodd with several contours")      # fonts only know nonzero
        if colour != "none":
            out.append((rgb(colour), lambda pen: draw(TransformPen(pen, t))))
        if e.get("stroke", "none") != "none":
            if e.get("stroke-linecap") != "round" or t != Identity:
                raise ValueError("this kind of line")
            out.append((rgb(e.get("stroke")), lambda pen: round_line(pen, draw, 1)))

    root = ET.fromstring(svg)
    if root.get("viewBox") != f"0 0 {SIZE} {SIZE}":
        raise ValueError(f"viewBox {root.get('viewBox')}")
    walk(root, "#000", Identity)
    return out


def missing(font, emoji: list[str]) -> list[str]:
    cmap = font.getBestCmap()
    known = {(first, *l.Component) for lookup in font["GSUB"].table.LookupList.Lookup for sub in lookup.SubTable
             for first, ligatures in sub.ligatures.items() for l in ligatures}
    coloured = font["COLR"].ColorLayers

    def there(text):
        names = tuple(cmap.get(ord(c)) for c in text)
        return names in known or len(names) == 1 and names[0] in coloured
    return [e for e in emoji if not there(e) and not there(e.replace("\ufe0f", ""))]


def complete(data: bytes, wheel, pictures: dict[str, str]) -> tuple[bytes, list[str]]:
    """The font with every emoji of "pictures" (emoji -> SVG), and which of them are new."""
    sys.path.insert(0, str(wheel))
    from fontTools.pens.cu2quPen import Cu2QuPen
    from fontTools.pens.transformPen import TransformPen
    from fontTools.pens.ttGlyphPen import TTGlyphPen
    from fontTools.ttLib import TTFont
    from fontTools.ttLib.tables.C_O_L_R_ import LayerRecord
    from fontTools.ttLib.tables.C_P_A_L_ import Color
    from fontTools.ttLib.tables.otTables import Ligature

    font = TTFont(io.BytesIO(data), recalcTimestamp=False)
    glyf, widths, coloured, order = font["glyf"], font["hmtx"], font["COLR"].ColorLayers, list(font.getGlyphOrder())
    palette, = font["CPAL"].palettes
    colours = {(c.red, c.green, c.blue): i for i, c in enumerate(palette) if c.alpha == 255}
    lookup, = font["GSUB"].table.LookupList.Lookup
    table, = lookup.SubTable
    cmap = font.getBestCmap()
    scale = UNITS / SIZE
    shapes = {}                          # the skin tones share most of them

    def add(name, glyph):
        order.append(name)
        font.setGlyphOrder(order)
        glyf.glyphOrder = order
        glyf.glyphs[name] = glyph
        glyph.recalcBounds(glyf)
        widths[name] = (UNITS, getattr(glyph, "xMin", 0))

    def picture(name, svg):
        add(name, TTGlyphPen(None).glyph())
        coloured[name] = []
        for n, (colour, draw) in enumerate(layers(svg)):
            pen = TTGlyphPen(None)
            draw(TransformPen(Cu2QuPen(pen, 0.5), (scale, 0, 0, -scale, 0, TOP)))
            glyph = pen.glyph()
            shape = glyph.compile(glyf)
            if shape not in shapes:
                shapes[shape] = f"{name}_layer{n}"
                add(shapes[shape], glyph)
            if colour not in colours:
                colours[colour] = len(palette)
                palette.append(Color(red=colour[0], green=colour[1], blue=colour[2], alpha=255))
            coloured[name].append(LayerRecord(shapes[shape], colours[colour]))

    def glyph_name(emoji):
        return "u" + "_".join(f"{ord(c):x}" for c in emoji if c != "\ufe0f")

    new = missing(font, list(pictures))
    for emoji in new:
        plain, name = emoji.replace("\ufe0f", ""), glyph_name(emoji)
        if len(plain) == 1:
            if ord(plain) in cmap:
                raise ValueError(f"{name} is in the font, but has no colours")
            for sub in font["cmap"].tables:
                if sub.isUnicode() and (sub.format == 12 or ord(plain) < 0x10000):
                    sub.cmap[ord(plain)] = name
            cmap[ord(plain)] = name
        picture(name, pictures[emoji])
    for emoji in new:                    # now every part has a glyph
        for text in dict.fromkeys((emoji, emoji.replace("\ufe0f", ""))):
            if len(text) > 1:
                first, *rest = (cmap[ord(c)] for c in text)
                ligature = Ligature()
                ligature.Component, ligature.LigGlyph = rest, glyph_name(emoji)
                table.ligatures.setdefault(first, []).append(ligature)
    for ligatures in table.ligatures.values():
        ligatures.sort(key=lambda l: -len(l.Component))        # the first that fits wins
    font["CPAL"].numPaletteEntries = len(palette)
    for record in font["name"].names:
        if record.nameID == 5:
            record.string = f"{record.toUnicode()}; {len(new)} emoji added by notpwdmgr"
    if left := missing(font, list(pictures)):
        raise ValueError(f"still missing: {left}")
    # Digits, # and * are here only as the first part of a keycap, and empty. When
    # the settings of a system put emoji fonts first, a number would be invisible.
    for sub in font["cmap"].tables:
        for blank in "0123456789#*":
            sub.cmap.pop(ord(blank), None)
    for code, name in font.getBestCmap().items():
        joins = code in (0x200d, 0x20e3) or 0xfe00 <= code <= 0xfe0f or 0xe0000 <= code <= 0xe007f
        if name not in coloured and not glyf[name].numberOfContours and not joins:
            raise ValueError(f"U+{code:04X} is invisible")
    out = io.BytesIO()
    font.save(out)
    return out.getvalue(), new
