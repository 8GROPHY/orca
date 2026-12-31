"""Builds every picture in docs/assets.

    pip install fonttools brotli numpy contourpy
    npm install --prefix /tmp/fonts @fontsource/jetbrains-mono @fontsource/chakra-petch
    python build.py /tmp/fonts/node_modules/@fontsource/

The banner text and layouts are in WIDE, TALL and SHARE. The mascot is in
mascot.py. social-preview.png is a 1280x640 screenshot of social-preview.svg,
which this script writes to the current directory.
"""
import math
import pathlib
import random
import sys

import contourpy
import numpy as np

import draw
from draw import BONE, ICE, RED, anim, move, num, text, text_width
from mascot import BEAT, GRADIENTS, bug, orca, sonar_origin, wordmark

HERE = pathlib.Path(__file__).parent
OUT = HERE.parent


def sea_floor(w, h, seed, levels, step):
    """Depth contours of a random sea floor."""
    rng = np.random.default_rng(seed)
    gx, gy = np.arange(-40, w + 41, step), np.arange(-40, h + 41, step)
    X, Y = np.meshgrid(gx, gy)
    Z = np.zeros_like(X, float)
    for _ in range(26):
        cx, cy, s = rng.uniform(-100, w + 100), rng.uniform(-60, h + 120), rng.uniform(70, 210)
        Z += rng.uniform(-1, 1.1) * np.exp(-((X - cx) ** 2 + ((Y - cy) * 1.5) ** 2) / (2 * s * s))
    gen, out = contourpy.contour_generator(gx, gy, Z), []
    for level in np.linspace(Z.min(), Z.max(), levels + 2)[1:-1]:
        for line in gen.lines(level):
            if len(line) < 7:
                continue
            p = [(round(float(a)), round(float(b))) for a, b in (line[::2] if len(line) > 14 else line)]
            if math.dist(line[0], line[-1]) < 1:
                p = (p[:-1] if p[0] == p[-1] else p) + p[:2]
            mid = [(round((a[0] + b[0]) / 2), round((a[1] + b[1]) / 2)) for a, b in zip(p, p[1:])]
            out.append(f"M{mid[0][0]} {mid[0][1]}" + "".join(f"Q{a[0]} {a[1]} {m[0]} {m[1]}" for a, m in zip(p[1:], mid[1:])))
    return "".join(out).replace(" -", "-")


# ---------------------------------------------------------------- banner

WIDE = dict(
    size=(1280, 580), orca=(562, 296, .585), light=(860, 60, 820), word=(66, 158, 130), bug=(452, 470, 1), floor=11, snow=4,
    lines=[("Scope-locked recon", 68, 350, 37), ("for bug bounty hunters", 68, 396, 37)],
    paths=[("/api/v2/profile", 70, 96, 19), ("/login", 330, 70, 19), ("?access_token=", 196, 470, 19), ("/static/app.js", 80, 520, 19),
           ("/v1/users?id=7", 410, 112, 19), ("/old/report.php", 520, 540, 19), ("/graphql", 660, 60, 19), ("/from-robots", 930, 540, 19),
           ("/search?page&q", 960, 54, 19), ("/v1/orders", 1130, 470, 19)],
    rays=[("M760-20L840-20L700 560L520 560Z", .7, 9), ("M900-20L1010-20L960 560L800 560Z", .8, 12), ("M1080-20L1130-20L1190 560L1060 560Z", .55, 10)])
TALL = dict(
    size=(760, 940), orca=(34, 640, .61), light=(470, 330, 760), word=(48, 62, 164), bug=(118, 846, 1.25), floor=23, snow=7,
    lines=[("Scope-locked recon", 50, 300, 50), ("for bug bounty hunters", 50, 360, 50)],
    paths=[("/api/v2/profile", 470, 440, 25), ("/login", 52, 440, 25), ("/static/app.js", 500, 900, 25), ("?id=7", 52, 512, 25),
           ("/graphql", 560, 820, 25), ("/old/report.php", 220, 905, 25), ("?page&q", 600, 500, 25)],
    rays=[("M400-20L500-20L360 900L140 900Z", .6, 9), ("M560-20L680-20L640 900L460 900Z", .7, 12)])
SHARE = dict(
    WIDE, size=(1280, 640), orca=(558, 330, .585), light=(860, 80, 860), word=(66, 178, 132), bug=(452, 512, 1.05),
    lines=[("Scope-locked recon", 68, 374, 38), ("for bug bounty hunters", 68, 421, 38)])


def banner(L, corner=18):
    (w, h), (ox, oy, scale), (bx, by, bs) = L["size"], L["orca"], L["bug"]
    mx, my = sonar_origin()
    cx, cy = ox + mx * scale, oy + my * scale
    reach = max(math.dist((cx, cy), c) for c in ((0, 0), (0, h), (w, 0), (w, h))) + 60
    rnd = random.Random(L["snow"])

    def ring(width, opacity, lag):  # the lit band behind the sonar front
        return (f'<circle cx="{num(cx)}" cy="{num(cy)}" r="{num(reach * .42 - lag)}" stroke-width="{width}" opacity="{opacity}">'
                f'{anim("r", [0, num(reach)], BEAT)}</circle>')

    def snow(n, width, opacity, dur):
        dots = [(rnd.randrange(w), rnd.randrange(h)) for _ in range(n)]
        d = "".join(f"M{x} {y}h0M{x + w} {y}h0" for x, y in dots)
        return (f'<g transform="translate(-{w} 0)">{move("translate", [f"-{w} 0", "0 0"], dur)}<path stroke="#c8d6db" '
                f'stroke-linecap="round" stroke-width="{width}" opacity="{opacity}" d="{d}"/></g>')

    # The reticle closes when the sonar front reaches the bug.
    hit = math.dist((bx, by), (cx, cy)) / reach
    when = f'keyTimes="0;{hit:.3f};{hit + .05:.3f};.93;1"'
    r, e = 46 * bs, 30 * bs
    reticle = "".join(f"M{num(x * r)} {num(y * e)}V{num(y * r)}H{num(x * e)}" for x in (-1, 1) for y in (-1, 1))
    rays = "".join(f'<path d="{d}" fill="url(#ray)" opacity="{o}">{anim("opacity", [o, num(o * .45), o], dur)}</path>' for d, o, dur in L["rays"])
    lines = "".join(text(s, "disp", x, y, size) for s, x, y, size in L["lines"])
    paths = "".join(text(s, "mono", x, y, size) for s, x, y, size in L["paths"])
    ease = ";".join([".4 0 .6 1"] * 4)
    bob = move("translate", ["0 0", "0 -7", "0 0", "0 7", "0 0"], BEAT, f'calcMode="spline" keySplines="{ease}"')
    seen = 1 if draw.still else 0
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" aria-labelledby="t d"><title id="t">ORCA: scope-locked recon for bug bounty hunters</title><desc id="d">A scarred black orca with a glowing red eye swims through dark water. Its sonar sweeps the sea floor, uncovers hidden URL paths and locks onto a bug.</desc><defs>
{GRADIENTS}
<radialGradient id="bg" gradientUnits="userSpaceOnUse" cx="{L['light'][0]}" cy="{L['light'][1]}" r="{L['light'][2]}"><stop offset="0" stop-color="#2f4551"/><stop offset=".5" stop-color="#121d24"/><stop offset="1" stop-color="#05080b"/></radialGradient>
<linearGradient id="ray" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#a9c3cd" stop-opacity=".22"/><stop offset="1" stop-color="#a9c3cd" stop-opacity="0"/></linearGradient>
<linearGradient id="deep" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#05080b" stop-opacity="0"/><stop offset="1" stop-color="#05080b"/></linearGradient>
<path id="floor" d="{sea_floor(w, h, L['floor'], 9, 20)}" fill="none" stroke="{ICE}"/>
<path id="paths" d="{paths}" fill="#dfeaec"/>
<clipPath id="c"><rect width="{w}" height="{h}" rx="{corner}"/></clipPath>
<mask id="lit" maskUnits="userSpaceOnUse" x="0" y="0" width="{w}" height="{h}"><g fill="none" stroke="#fff">{ring(200, .28, 90)}{ring(110, .4, 45)}{ring(44, .8, 14)}</g></mask></defs>
<g clip-path="url(#c)"><rect width="{w}" height="{h}" fill="url(#bg)"/>{rays}<use href="#floor" opacity=".1"/>
<rect y="{num(h * .55)}" width="{w}" height="{num(h * .45)}" fill="url(#deep)"/><use href="#paths" opacity=".14"/>
<g mask="url(#lit)"><use href="#floor" opacity=".6"/><use href="#paths"/></g>{snow(46, 2, .35, 70)}
<circle cx="{num(cx)}" cy="{num(cy)}" r="{num(reach * .42)}" fill="none" stroke="{ICE}" stroke-width="1.6" opacity=".5">{anim("r", [0, num(reach)], BEAT)}{anim("opacity", [.9, .45, 0], BEAT)}</circle>
<g transform="translate({bx} {by})"><g transform="scale({bs})" opacity="{seen or .5}">{anim("opacity", [.12, .12, 1, 1, .12], BEAT, when)}{bug()}</g>
<g opacity="{seen}">{anim("opacity", [0, 0, 1, 1, 0], BEAT, when)}<path d="{reticle}" fill="none" stroke="{RED}" stroke-width="{num(2.6 * bs)}">{move("scale", ["1.9", "1.9", "1", "1", "1"], BEAT, when)}</path></g></g>
<g transform="translate({ox} {oy}) scale({scale})"><g>{bob}{orca()}</g></g>{snow(16, 3.6, .3, 34)}
<path d="{wordmark(*L['word'])}" fill="{BONE}" fill-rule="evenodd"/><path d="{lines}" fill="#c3d0d4"/></g></svg>
'''


# -------------------------------------------------------------- emblem

def emblem():
    ticks = "".join(f"M{num(256 + x * 204)} {num(256 + y * 204)}L{num(256 + x * 250)} {num(256 + y * 250)}" for x, y in ((1, 0), (0, 1), (-1, 0), (0, -1)))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-labelledby="t"><title id="t">ORCA emblem: the orca inside a targeting reticle</title><defs>
{GRADIENTS}
<radialGradient id="bg" cx=".55" cy=".3" r=".75"><stop offset="0" stop-color="#34505e"/><stop offset=".6" stop-color="#121d24"/><stop offset="1" stop-color="#05080b"/></radialGradient><clipPath id="c"><circle cx="256" cy="256" r="226"/></clipPath></defs>
<circle cx="256" cy="256" r="250" fill="#05080b"/><circle cx="256" cy="256" r="226" fill="url(#bg)"/><g clip-path="url(#c)"><g transform="translate(74 306) scale(.64)">{orca(19)}</g></g>
<circle cx="256" cy="256" r="238" fill="none" stroke="{BONE}" stroke-width="6" stroke-dasharray="320 53.85" stroke-dashoffset="-26.9"/><path d="{ticks}" stroke="{RED}" stroke-width="7" stroke-linecap="round"/></svg>
'''


# ------------------------------------------------------------ workflow

def box(x, y, w, h, title, notes=(), gate=False, size=25, small=19):
    top = y + h / 2 - (size * .72 + len(notes) * small * 1.4) / 2 + size * .72
    fill, line, width = ("#1a0d0a", RED, 2) if gate else ("#0e161b", "#334650", 1.5)
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{line}" stroke-width="{width}"/>'
    s += f'<path d="{text(title, "disp", x + w / 2, top, size, "middle")}" fill="{BONE}"/>'
    for i, n in enumerate(notes, 1):
        s += f'<path d="{text(n, "dispm", x + w / 2, top + small * 1.4 * i, small, "middle")}" fill="#93a5ad"/>'
    return s


def group(x, y, w, h):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="15" fill="#0a1014" stroke="#22303a" stroke-width="1.5"/>'


def flow(d, dur, n=1):
    """A dotted line with dots travelling along it."""
    s = f'<path d="{d}" fill="none" stroke="#3f5662" stroke-width="2" stroke-dasharray="2 7" stroke-linecap="round"/>'
    if draw.still:
        return s
    for i in range(n):
        t = f'dur="{dur}s" begin="{-dur * i / n:.2f}s" repeatCount="indefinite"'
        s += (f'<circle r="4.5" fill="{BONE}" opacity="0"><animateMotion {t} path="{d}"/>'
              f'<animate attributeName="opacity" {t} values="0;1;1;0" keyTimes="0;.12;.88;1"/></circle>')
    return s


def refused(d, x, y, delay=0):
    """A red dot that ends in a cross at the scope proxy."""
    cross = f'd="M{x - 9} {y - 9}L{x + 9} {y + 9}M{x + 9} {y - 9}L{x - 9} {y + 9}" stroke="{RED}" stroke-width="4" stroke-linecap="round"'
    if draw.still:
        return f"<path {cross}/>"
    t = f'dur="4.6s" begin="{-delay}s" repeatCount="indefinite"'
    return (f'<circle r="5" fill="{RED}" opacity="0"><animateMotion {t} path="{d}" keyPoints="0;1;1" keyTimes="0;.45;1" calcMode="linear"/>'
            f'<animate attributeName="opacity" {t} values="0;1;1;0;0" keyTimes="0;.06;.44;.46;1"/></circle>'
            f'<path {cross} opacity="0"><animate attributeName="opacity" {t} values="0;0;1;1;0;0" keyTimes="0;.44;.46;.74;.88;1"/></path>')


def note(rows, x, y, size, step):
    return f'<path d="{"".join(text(r, "dispm", x, y + i * step, size, "end") for i, r in enumerate(rows))}" fill="#ff8d78"/>'


STOP = ("Out-of-scope requests", "and redirects stop here")


def workflow(w, h, body, seed):
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" aria-labelledby="t d"><title id="t">How ORCA works</title><desc id="d">Targets pass a scope check. Katana and GoSpider reach the target only through ORCA's scope proxy, which refuses out-of-scope requests. URLFinder asks web archives. All findings become one record per URL in SQLite, exported as TXT, JSONL, JSON and CSV.</desc><clipPath id="c"><rect width="{w}" height="{h}" rx="14"/></clipPath><g clip-path="url(#c)"><rect width="{w}" height="{h}" fill="#070b0e"/><path d="{sea_floor(w, h, seed, 6, 26)}" fill="none" stroke="{ICE}" opacity=".07"/>
{body}</g></svg>
'''


def workflow_wide():
    s = flow("M190 445H240", 1.6) + flow("M430 445H480", 1.6) + flow("M968 445H1018", 1.6)
    s += flow("M545 402V262", 1.6) + flow("M545 186V122", 1.6) + flow("M695 402V262", 1.95) + flow("M695 186V122", 1.95)
    s += flow("M878 402V122", 3.6, 2) + refused("M595 402V276", 595, 268) + refused("M745 402V276", 745, 268, 2.1)
    s += box(30, 390, 160, 110, "Targets", ["hosts, URLs"]) + box(240, 390, 190, 110, "Scope check", ["exclusions win"], True)
    s += group(480, 372, 488, 146) + box(498, 390, 142, 110, "Katana", ["crawls"]) + box(652, 390, 142, 110, "GoSpider", ["crawls"])
    s += box(806, 390, 144, 110, "URLFinder", ["looks up"]) + box(498, 186, 296, 76, "Scope proxy", ["checks every request"], True)
    s += box(498, 40, 296, 82, "Target") + box(806, 40, 164, 82, "Web archives", size=23)
    s += box(1018, 390, 232, 110, "One record per URL", ["SQLite, then TXT,", "JSONL, JSON, CSV"], size=23) + note(STOP, 470, 216, 21, 28)
    return workflow(1280, 560, s, 5)


def workflow_tall():
    f = dict(size=32, small=25)
    s = flow("M190 140V190", 1.6) + flow("M190 294V344", 1.6) + flow("M190 700V750", 1.6)
    s += flow("M340 390H430", 1.6) + flow("M480 390H550", 1.6) + flow("M340 502H430", 1.95) + flow("M480 502H550", 1.95)
    s += flow("M340 634H520", 3, 2) + refused("M340 430H412", 416, 430) + refused("M340 542H412", 416, 542, 2.1)
    s += box(40, 36, 300, 104, "Targets", ["hosts, URLs"], **f) + box(40, 190, 300, 104, "Scope check", ["exclusions win"], True, **f)
    s += group(24, 344, 332, 356) + box(40, 360, 300, 100, "Katana", ["crawls"], **f) + box(40, 472, 300, 100, "GoSpider", ["crawls"], **f)
    s += box(40, 584, 300, 100, "URLFinder", ["looks up"], **f) + box(430, 360, 50, 212, "", gate=True)
    s += f'<g transform="translate(464 466) rotate(-90)"><path d="{text("Scope proxy", "disp", 0, 0, 28, "middle")}" fill="{BONE}"/></g>'
    s += box(550, 360, 146, 212, "Target", **f) + box(520, 584, 176, 100, "Web", ["archives"], **f)
    s += box(40, 750, 656, 124, "One record per URL", ["SQLite, then TXT, JSONL, JSON, CSV"], **f) + note(STOP, 696, 268, 25, 34)
    return workflow(720, 910, s, 8)


# ------------------------------------------------------------ terminal

SIZE, ROW, LEFT = 20, 25, 30
TYPE = .025  # seconds per typed character
TREE = {"│": "M5.2-19h1.600V6h-1.600Z", "─": "M0-7.300H12V-5.700H0Z", "├": "M5.2-19h1.600V-7.300H12V-5.700H6.800V6H5.200Z",
        "└": "M5.2-19h1.600V-7.300H12V-5.700H5.200Z"}  # drawn to touch the next row


def terminal(pages, w=824):
    """Plays pages of a recorded session. Lines starting with $ are typed."""
    adv, glyphs, clips = text_width("M", "mono", SIZE), {}, []
    h = 58 + max(map(len, pages)) * ROW + 20

    def row(s, font, x, y, fill):
        u = ""
        for i, c in enumerate(s):
            if c != " ":
                name, _ = glyphs.setdefault((font, c), (f"g{len(glyphs)}", TREE.get(c) or text(c, font, 0, 0, SIZE)))
                u += f'<use href="#{name}" x="{num(x + i * adv)}"/>'
        return f'<g fill="{fill}" transform="translate(0 {y})">{u}</g>'

    def style(s):
        if s.startswith("OUT OF SCOPE:"):
            return row(s[:13], "monob", LEFT, y, RED) + row(s[13:], "mono", LEFT + 13 * adv, y, "#93a5ad")
        if s.startswith(("  Unique", "  Requests")):
            return row(s, "monob", LEFT, y, BONE)
        return row(s, "mono", LEFT, y, BONE if s.startswith("Run ") else "#93a5ad")

    # First pass: when each line appears. Second pass: draw, now that the length is known.
    # The first command and its output are there from the start, so the window never opens empty.
    t, times = 0, []
    for n, page in enumerate(pages):
        for i, s in enumerate(page):
            times.append(t)
            if n or "" in page[:i]:
                t += len(s) * TYPE + .4 if s.startswith("$") else .13 if s else 0
            elif not s:
                t = 1
        t += 5.5
        times.append(t)
    total, times, body = t, iter(times), ""

    def at(*moments):
        return f'keyTimes="{";".join(["0"] + [f"{m / total:.4f}" for m in moments])}" calcMode="discrete"'

    begin = 0
    for n, page in enumerate(pages):
        lines = ""
        for i, s in enumerate(page):
            y, start = 58 + ROW * (i + 1) - 6, next(times)
            show = lambda m: anim("visibility", ["hidden", "visible"], total, at(m))
            if s and not start:
                lines += row("$", "monob", LEFT, y, RED) + row(s[2:], "monob", LEFT + 2 * adv, y, BONE) if s.startswith("$") else style(s)
            elif s.startswith("$"):
                cmd, x = s[2:], LEFT + 2 * adv
                widths = [num(adv * k) for k in range(len(cmd))] + [num(adv * len(cmd) + 4)]
                grow = anim("width", [0, *widths], total, at(*(start + TYPE * k for k in range(len(cmd) + 1))))
                clips.append(f'<clipPath id="q{n}{i}"><rect x="{num(x)}" y="{y - 20}" width="{widths[-1]}" height="28">{grow}</rect></clipPath>')
                lines += f'<g>{show(max(start - .4, .01))}{row("$", "monob", LEFT, y, RED)}</g><g clip-path="url(#q{n}{i})">{row(cmd, "monob", x, y, BONE)}</g>'
            elif s:
                lines += f"<g>{show(start)}{style(s)}</g>"
        end = next(times)
        first = n == 0
        switch = anim("opacity", [1, 0] if first else [0, 1], total, at(end if first else begin)) if len(pages) > 1 else ""
        body += f'<g opacity="{int(first)}">{switch}{lines}</g>\n'
        begin = end
    defs = "".join(f'<path id="{i}" d="{d}"/>' for i, d in glyphs.values()) + "".join(clips)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" aria-labelledby="t d"><title id="t">ORCA in a terminal</title><desc id="d">A recorded run against a local test site. The scope check refuses an excluded host, the crawlers finish, 15 unique URLs are found and 12 requests are blocked. Then the results are printed as a tree.</desc><defs>{defs}</defs>
<rect x=".5" y=".5" width="{w - 1}" height="{h - 1}" rx="14" fill="#070b0e" stroke="#22303a"/><path d="M.5 48H{w - .5}" stroke="#22303a"/>
<path d="M30 38C36 27 44 18 56 12C54 18 53.5 22 53.8 26L51 28L54 30C55 33 58 36 62 38Z" fill="{BONE}"/><path d="{text("orca", "monob", 74, 34, 17)}" fill="#c3d0d4"/><path d="{text("local test site", "mono", w - 30, 34, 15, "end")}" fill="#7f929b"/>
{body}</svg>
'''


def recorded_run():
    """demo-run.txt is real output. Two kinds of long lines are left out."""
    pages = (HERE / "demo-run.txt").read_text().split("\f")
    return [[s for s in p.strip("\n").split("\n") if not s.startswith("Started") and "more links" not in s] for p in pages]


# --------------------------------------------------------------- icons

ICONS = {  # bone strokes, red strokes
    "scope": ('<circle cx="28" cy="28" r="13"/><path d="M28 9v8M28 39v8M9 28h8M39 28h8"/>', f'<circle cx="28" cy="28" r="3" fill="{RED}"/>'),
    "merge": ('<path d="M11 14h7l12 14M11 28h19M11 42h7l12-14"/>', f'<path d="M30 28h11"/><circle cx="43" cy="28" r="3" fill="{RED}"/>'),
    "tree": ('<path d="M15 11v32h11M15 20h11M15 32h11M31 20h14M31 32h8"/>', '<path d="M31 43h12"/>'),
    "resume": ('<path d="M43 28a15 15 0 1 1-5-11.200M39 9v9h-9"/>', f'<path d="M24 22v12l10-6z" fill="{RED}"/>'),
    "limits": ('<path d="M12 38a17 17 0 1 1 32 0M12 38h5M39 38h5M28 14v5"/>', '<path d="M28 36l8-10"/>'),
    "redact": ('<path d="M11 16h34M11 40h20"/>', '<path d="M11 28h34" stroke-width="9" stroke-linecap="butt"/>'),
}


def icon(bone, red):
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 56 56" width="56" height="56">'
            '<rect x=".75" y=".75" width="54.5" height="54.5" rx="11.25" fill="#0b1318" stroke="#334650" stroke-width="1.5"/>'
            f'<g fill="none" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><g stroke="{BONE}">{bone}</g><g stroke="{RED}">{red}</g></g></svg>\n')


def main():
    if len(sys.argv) > 1:
        draw.fonts = sys.argv[1].rstrip("/") + "/"
    for folder in ("still", "icons"):
        (OUT / folder).mkdir(exist_ok=True)
    for draw.still, folder in ((False, OUT), (True, OUT / "still")):  # still/ is for readers who turned motion off
        (folder / "hero.svg").write_text(banner(WIDE))
        (folder / "hero-mobile.svg").write_text(banner(TALL))
        (folder / "workflow.svg").write_text(workflow_wide())
        (folder / "workflow-mobile.svg").write_text(workflow_tall())
        (folder / "demo.svg").write_text(terminal(recorded_run()))
    (OUT / "emblem.svg").write_text(emblem())
    for name, art in ICONS.items():
        (OUT / "icons" / f"{name}.svg").write_text(icon(*art))
    pathlib.Path("social-preview.svg").write_text(banner(SHARE, corner=0))


if __name__ == "__main__":
    main()
