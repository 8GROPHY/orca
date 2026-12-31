"""Drawing helpers: smooth outlines, animation tags and text as outlines."""
import math

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

BONE = "#e9eeee"  # white markings, headings
RED = "#ff4a2b"  # eye, bugs, anything ORCA stops or locks onto
ICE = "#9db7c1"  # sonar and sea floor
RIM = "#5b7683"  # light on black skin

still = False  # True draws one frame without motion
fonts = "node_modules/@fontsource/"  # set by build.py
FONT = {
    "mono": "jetbrains-mono/files/jetbrains-mono-latin-500-normal.woff2",
    "monob": "jetbrains-mono/files/jetbrains-mono-latin-700-normal.woff2",
    "disp": "chakra-petch/files/chakra-petch-latin-600-normal.woff2",
    "dispm": "chakra-petch/files/chakra-petch-latin-500-normal.woff2",
}


def num(v):
    s = f"{v:.1f}".removesuffix(".0")
    return "0" if s == "-0" else s


def curve(pts, closed=True):
    """A smooth path through pts. A third item of 1 marks a sharp corner."""
    n = len(pts)
    P = [(p[0], p[1]) for p in pts]

    def tangent(i):
        if len(pts[i]) > 2 and pts[i][2]:
            return None
        a = P[(i - 1) % n] if closed or i > 0 else P[i]
        b = P[(i + 1) % n] if closed or i < n - 1 else P[i]
        p = P[i]
        d1, d2 = math.dist(a, p) or 1, math.dist(p, b) or 1
        return ((p[0] - a[0]) / d1 + (b[0] - p[0]) / d2) / 2, ((p[1] - a[1]) / d1 + (b[1] - p[1]) / d2) / 2

    out = [f"M{num(P[0][0])} {num(P[0][1])}"]
    for i in range(n if closed else n - 1):
        j = (i + 1) % n
        a, b, d = P[i], P[j], math.dist(P[i], P[j]) / 3
        ta, tb = tangent(i), tangent(j)
        c1 = (a[0] + ta[0] * d, a[1] + ta[1] * d) if ta else (a[0] + (b[0] - a[0]) / 3, a[1] + (b[1] - a[1]) / 3)
        c2 = (b[0] - tb[0] * d, b[1] - tb[1] * d) if tb else (b[0] - (b[0] - a[0]) / 3, b[1] - (b[1] - a[1]) / 3)
        out.append("C" + " ".join(num(v) for v in (*c1, *c2, *b)))
    return "".join(out).replace(" -", "-") + ("Z" if closed else "")


def anim(attr, values, dur, extra=""):
    if still:
        return ""
    v = ";".join(map(str, values))
    return f'<animate attributeName="{attr}" dur="{num(dur)}s" repeatCount="indefinite" values="{v}"{" " * bool(extra)}{extra}/>'


def move(kind, values, dur, extra=""):
    if still:
        return ""
    v = ";".join(values)
    return (f'<animateTransform attributeName="transform" type="{kind}" dur="{num(dur)}s" repeatCount="indefinite" '
            f'values="{v}"{" " * bool(extra)}{extra}/>')


_loaded = {}


def _font(name):
    if name not in _loaded:
        t = TTFont(fonts + FONT[name])
        _loaded[name] = t.getGlyphSet(), t.getBestCmap(), t["head"].unitsPerEm
    return _loaded[name]


def text_width(s, font, size):
    glyphs, cmap, em = _font(font)
    return sum(glyphs[cmap[ord(c)]].width for c in s) * size / em


def text(s, font, x, y, size, anchor="start"):
    """Text as outlines, so it looks the same where the font is missing."""
    glyphs, cmap, em = _font(font)
    k = size / em
    x -= {"start": 0, "middle": .5, "end": 1}[anchor] * text_width(s, font, size)
    out = []
    for c in s:
        g = glyphs[cmap[ord(c)]]
        pen = SVGPathPen(glyphs, ntos=num)
        g.draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
        out.append(pen.getCommands())
        x += g.width * k
    return "".join(out)
