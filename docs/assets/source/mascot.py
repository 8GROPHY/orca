"""The ORCA mascot: outlines at rest, a swimming spine and the shaded drawing.

The rest drawing faces left. x runs from the snout (0) to the tail (about
1100), y is the height above or below the spine. Pose bends every point along
the spine, so all shapes move together.
"""
import math

import draw
from draw import BONE, RED, RIM, anim, curve, move, num

BEAT = 5  # seconds for one tail beat
LOOP = 2 * BEAT  # the jaw opens once in two beats
FRAMES = 12  # drawings per beat

UP = [(10, 32, 1), (1, 12), (4, -22), (26, -60), (74, -92), (148, -115), (240, -131), (345, -141), (440, -139),
    (540, -123), (650, -94), (760, -62), (860, -38), (945, -23)]
LOW = [(945, 21), (860, 37), (760, 67), (650, 103), (540, 127), (430, 139), (330, 139), (248, 131), (200, 116),
    (176, 92)]
LIP = [(166, 48, 1), (138, 58), (92, 56), (46, 44)]
BODY = UP+[(985, 0)]+LOW+LIP
JAW = [(168, 52, 1), (128, 66), (78, 63), (22, 46, 1), (14, 58), (34, 80), (84, 102), (150, 120), (214, 131),
    (262, 130, 1), (214, 84)]
JAWSH = [(14, 58, 1), (34, 80), (84, 102), (150, 120), (214, 131), (262, 130, 1), (204, 112), (140, 102), (84, 84), (40, 64)]
HINGE = (170, 58)
DORSAL = [(330, -130, 1), (372, -196), (420, -284), (458, -350), (500, -412, 1), (496, -366), (490, -326, 1),
    (476, -316, 1), (488, -300, 1), (485, -262), (486, -238, 1), (470, -226, 1), (488, -212, 1), (500, -176),
    (526, -140), (560, -112, 1)]
DORSALRIM = [(338, -140, 1), (372, -196), (420, -284), (458, -350), (500, -412, 1), (466, -342), (434, -276),
    (394, -194), (368, -134, 1)]
PEC = [(244, 70), (232, 104), (240, 158), (264, 226), (312, 292), (374, 336), (416, 334), (424, 296), (404, 232),
    (382, 170), (376, 112), (352, 66), (296, 48)]
PECRIM = [(233, 96, 1), (240, 158), (264, 226), (312, 292), (374, 336), (416, 334, 1), (376, 322), (324, 280),
    (280, 214), (256, 150)]
PECF = [(196, 110, 1), (188, 172), (204, 232), (240, 280), (280, 294), (296, 268), (288, 216), (278, 164),
    (276, 118, 1)]
FLK = [(880, -34, 1), (960, -46), (1024, -84), (1080, -120), (1146, -146, 1), (1106, -92), (1066, -44), (1034, -4),
    (1014, 20, 1), (1042, 62), (1068, 112), (1088, 184, 1), (1050, 124), (1004, 80), (950, 50), (880, 33, 1)]
FLKP = [(950, 2, 1), (1014, 20, 1), (1042, 62), (1068, 112), (1088, 184, 1), (1044, 110), (1000, 56)]
FLFRIM = [(900, -32, 1), (960, -46), (1024, -84), (1080, -120), (1146, -146, 1), (1084, -108), (1028, -70),
    (966, -32)]
PATCH = [(186, -28, 1), (204, -56), (246, -82), (302, -92), (368, -82, 1), (324, -60), (314, -52, 1), (328, -46, 1),
    (278, -30), (226, -18)]
PATCHSH = [(186, -28, 1), (236, -44), (290, -54), (324, -60, 1), (314, -52, 1), (328, -46, 1), (278, -30), (226, -18)]
EYE = [(160, 20, 1), (182, 2), (214, -10, 1), (218, 6), (202, 19), (180, 24)]
BROW = [(140, 14, 1), (176, -12), (224, -26, 1), (216, -12), (180, 2), (158, 18, 1)]
BELLY = [(176, 62, 1), (206, 84), (256, 100), (330, 114), (400, 116), (480, 108), (548, 86), (604, 52), (656, 18),
    (716, -8, 1), (696, 24), (672, 50), (652, 72), (700, 66), (770, 48), (850, 30, 1), (804, 53), (760, 66),
    (650, 102), (540, 126), (430, 138), (330, 138), (248, 132), (198, 118), (176, 94)]
BELLYSH = [(206, 108, 1), (256, 120), (330, 127), (430, 126), (540, 112), (650, 86), (760, 56), (850, 30, 1),
    (804, 53), (760, 66), (650, 102), (540, 126), (430, 138), (330, 138), (248, 130), (210, 120)]
SADDLE = [(536, -122, 1), (574, -116), (630, -100), (690, -76, 1), (642, -72), (600, -54), (566, -42, 1),
    (550, -68), (510, -88), (462, -96, 1), (494, -112)]
RIM_LIGHT = [(5, -26, 1), (27, -60), (74, -91), (148, -114), (240, -130), (345, -140), (440, -138), (540, -122),
    (650, -93), (760, -61), (860, -37), (945, -22, 1), (860, -28), (760, -48), (650, -78), (540, -106), (440, -123),
    (345, -126), (240, -118), (148, -101), (78, -76), (34, -46)]
FLANK = [(24, -30, 1), (78, -70), (150, -92), (240, -108), (345, -116), (440, -112), (540, -94), (650, -68),
    (760, -42), (900, -16, 1), (760, -16), (650, -30), (540, -34), (440, -40), (345, -34), (270, -14), (236, 0),
    (222, -20), (180, -26), (136, -2), (80, -12)]
TEETH_U = [(20, 35, 15), (33, 41, 21), (47, 46, 22), (61, 50, 20), (75, 53, 19), (89, 55, 17), (103, 56, 15),
    (117, 57, 13), (130, 57, 10), (142, 56, 7)]
TEETH_L = [(28, 49, 14), (41, 55, 19), (55, 60, 18), (69, 63, 17), (83, 65, 16), (97, 66, 14), (111, 66, 12),
    (124, 65, 9)]
SCARS = [[(566, -24), (612, -4), (668, 2)], [(580, -40), (630, -20), (688, -16)], [(600, -54), (648, -36),
    (702, -32)]]
SCARH = [[(70, -44), (92, -18), (98, 12)], [(86, -50), (107, -25), (113, -1)]]
TRACES = [[(350, 8), (404, 8), (436, -24), (520, -24)], [(404, 8), (470, 8), (488, 26), (548, 26)], [(436, -24),
    (462, -50), (496, -50)], [(470, 8), (500, -2), (530, -2)], [(404, 8), (434, 44), (478, 44)]]
NODES = [(350, 8, 7), (520, -24, 5), (548, 26, 5), (496, -50, 5), (530, -2, 4), (478, 44, 5)]
TAG = [(414, -214, 1), (440, -226, 1), (452, -200, 1), (426, -188, 1)]


class Pose:
    """The spine at one moment. phase 0..1 is one tail beat."""

    REST = ((0, -20), (300, -13), (620, -2), (900, 9), (1100, 17))  # x, angle in degrees
    STEP = 11

    def __init__(self, phase):
        self.phase = phase
        ang = [self.angle(i * self.STEP) for i in range(111)]
        X, Y = [0], [0]
        for a, b in zip(ang, ang[1:]):
            r = math.radians((a + b) / 2)
            X.append(X[-1] + math.cos(r) * self.STEP)
            Y.append(Y[-1] + math.sin(r) * self.STEP)
        ox, oy = X[34], Y[34]  # keep the shoulders in place
        self.X, self.Y = [x - ox + 380 for x in X], [y - oy for y in Y]

    def angle(self, x):
        for (x0, a0), (x1, a1) in zip(self.REST, self.REST[1:]):
            if x <= x1:
                break
        r = max(0, x) / 1000
        wave = (2.2 + 15 * r**2.2) * math.sin(2 * math.pi * self.phase - r * 3.3)
        return a0 + (a1 - a0) * (x - x0) / (x1 - x0) + wave

    def point(self, x, y):
        i = max(0, min(len(self.X) - 2, math.floor(x / self.STEP)))
        t, a = x / self.STEP - i, math.radians(self.angle(x))
        X = self.X[i] + (self.X[i + 1] - self.X[i]) * t
        Y = self.Y[i] + (self.Y[i + 1] - self.Y[i]) * t
        return X - math.sin(a) * y, Y + math.cos(a) * y

    def bend(self, pts):
        return [(*self.point(p[0], p[1]), *p[2:]) for p in pts]


def turn(pts, center, deg):
    a = math.radians(deg)
    ca, sa = math.cos(a), math.sin(a)
    return [(center[0] + (p[0] - center[0]) * ca - (p[1] - center[1]) * sa,
             center[1] + (p[0] - center[0]) * sa + (p[1] - center[1]) * ca, *p[2:]) for p in pts]


def frame(phase, jaw):
    """All outlines at one moment, with the jaw open by the given degrees."""
    pose = Pose(phase)
    fin = math.sin(2 * math.pi * phase) * 8

    def smooth(pts, closed=True):
        return curve(pose.bend(pts), closed)

    def lines(pts):
        return "M" + "L".join(f"{num(x)} {num(y)}" for x, y in pose.bend(pts))

    def dot(x, y, r):
        x, y = pose.point(x, y)
        return f"M{num(x - r)} {num(y)}a{r} {r} 0 1 0 {2 * r} 0a{r} {r} 0 1 0-{2 * r} 0Z"

    def swing(pts):
        return turn(pts, HINGE, -jaw)

    def teeth(rows, up):
        out = ""
        for x, y, h in rows:
            w, s = 6.6 if h > 12 else 5, -1 if up else 1
            tooth = [(x - w, y - 3 * s), (x + 1.5, y + h * s), (x + w, y - 2 * s)]
            out += lines(swing(tooth) if up else tooth) + "Z"
        return out.replace(" -", "-")

    shapes = dict(flk=FLK, flkp=FLKP, flfrim=FLFRIM, dorsal=DORSAL, dorsalrim=DORSALRIM, body=BODY, flank=FLANK, rim=RIM_LIGHT,
                  belly=BELLY, bellysh=BELLYSH, saddle=SADDLE, patch=PATCH, patchsh=PATCHSH, eye=EYE, brow=BROW, tag=TAG)
    o = {k: smooth(v) for k, v in shapes.items()}
    o["pecf"] = smooth(turn(PECF, (236, 110), 4 - fin * .8))
    o["pec"] = smooth(turn(PEC, (296, 100), fin))
    o["pecrim"] = smooth(turn(PECRIM, (296, 100), fin))
    o["jaw"], o["jawsh"] = smooth(swing(JAW)), smooth(swing(JAWSH))
    floor = [(x, y + 6) for x, y in swing([(128, 66), (78, 63), (22, 46)])]
    o["mouth"] = smooth([(10, 32, 1), (46, 42), (92, 54), (138, 56), (180, 50, 1), (190, 74, 1), *floor])
    o["tu"], o["tl"] = teeth(TEETH_U, False), teeth(TEETH_L, True)
    o["scars"] = "".join(smooth(s, False) for s in SCARS + SCARH)
    o["traces"] = "".join(lines(t) for t in TRACES)
    o["nodes"] = "".join(dot(*n) for n in NODES)
    o["ant"] = lines([(440, -222), (470, -276)])
    o["@tag"], o["@eye"] = pose.point(433, -207), pose.point(192, 6)
    return o


def sonar_origin():
    return Pose(0).point(-10, -30)


def jaw_angle(t):
    """A slow snarl, then a bite. t is 0..1 of LOOP."""
    keys = [(0, 7), (.12, 6), (.3, 9), (.5, 21), (.62, 23), (.7, 3), (.76, 6), (1, 7)]
    for (a, x), (b, y) in zip(keys, keys[1:]):
        if t <= b:
            u = (t - a) / (b - a)
            return x + (y - x) * u * u * (3 - 2 * u)


GRADIENTS = f'''<linearGradient id="b" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1b272e"/><stop offset=".45" stop-color="#0a0f13"/><stop offset="1" stop-color="#040608"/></linearGradient>
<linearGradient id="fl" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2d3f4a"/><stop offset="1" stop-color="#0a0f13" stop-opacity="0"/></linearGradient>
<linearGradient id="w" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#eef2f2"/><stop offset=".5" stop-color="#c3ced1"/><stop offset="1" stop-color="#66787f"/></linearGradient>
<linearGradient id="m" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#8c1c12"/><stop offset="1" stop-color="#1c0504"/></linearGradient>
<linearGradient id="pc" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#070b0e"/><stop offset="1" stop-color="#1a262e"/></linearGradient>
<radialGradient id="gl"><stop offset="0" stop-color="{RED}" stop-opacity=".75"/><stop offset=".4" stop-color="{RED}" stop-opacity=".18"/><stop offset="1" stop-color="{RED}" stop-opacity="0"/></radialGradient>'''


def orca(still_jaw=17):
    """The mascot as SVG shapes. Needs GRADIENTS in the document."""
    if draw.still:
        swim = bite = [frame(0, still_jaw)]
    else:
        swim = [frame(i % FRAMES / FRAMES, 7) for i in range(FRAMES + 1)]
        bite = [frame(i % FRAMES / FRAMES, jaw_angle(i / (2 * FRAMES))) for i in range(2 * FRAMES + 1)]

    def part(key, attrs, extra=""):
        d = [f[key] for f in swim]
        return f'<path {attrs} d="{d[0]}">{anim("d", d, BEAT)}{extra}</path>'

    def jaw(key, attrs):
        d = [f[key] for f in bite]
        return f'<path {attrs} d="{d[0]}">{anim("d", d, LOOP)}</path>'

    def riding(key, inner):  # keeps its shape and follows the body
        p = [f"{num(f[key][0])} {num(f[key][1])}" for f in swim]
        return f'<g transform="translate({p[0]})">{move("translate", p, BEAT)}{inner}</g>'

    pulse = anim("stroke-dashoffset", [26, -200], 2.5)  # a signal along the tree tattoo
    blink = anim("opacity", [1, 1, .12, .12, 1], 2.5, 'keyTimes="0;.12;.3;.9;1"')
    return "".join([
        part("flk", 'fill="url(#b)"'), part("flkp", 'fill="#1f2d35"'), part("flfrim", f'fill="{RIM}"'),
        part("pecf", 'fill="#070b0e"'), part("dorsal", 'fill="url(#b)"'), part("dorsalrim", f'fill="{RIM}"'),
        jaw("mouth", 'fill="url(#m)"'), jaw("tl", 'fill="#cfd8d6"'), jaw("jaw", 'fill="url(#w)"'),
        jaw("jawsh", 'fill="#40525b" opacity=".6"'),
        part("body", 'fill="url(#b)"'), part("flank", 'fill="url(#fl)"'), part("rim", f'fill="{RIM}"'),
        part("belly", 'fill="url(#w)"'), part("bellysh", 'fill="#40525b" opacity=".5"'), part("saddle", 'fill="#7b8d96"'),
        part("tu", 'fill="#f2f5f2"'), part("patch", 'fill="#f1f4f3"'), part("patchsh", 'fill="#a9b8be"'),
        part("brow", 'fill="#2a3b45"'),
        riding("@eye", f'<circle r="86" fill="url(#gl)">{anim("opacity", [.75, 1, .8, 1, .75], BEAT)}</circle>'),
        part("eye", f'fill="{RED}"'), riding("@eye", '<circle cx="2" cy="-1" r="7" fill="#ffd9c9"/>'),
        part("scars", 'stroke="#7d929c" stroke-width="3.4" fill="none" stroke-linecap="round"'),
        part("traces", f'stroke="{RED}" stroke-width="3" fill="none" opacity=".4"'),
        "" if draw.still else part("traces", 'stroke="#ffb199" stroke-width="3.6" fill="none" stroke-dasharray="26 400" stroke-dashoffset="26"', pulse),
        part("nodes", f'fill="{RED}"'), part("pec", 'fill="url(#pc)"'), part("pecrim", 'fill="#4a616d"'),
        part("ant", 'stroke="#7b8d96" stroke-width="2.6" fill="none"'),
        part("tag", 'fill="#2b3942" stroke="#7b8d96" stroke-width="2"'),
        riding("@tag", f'<g>{blink}<circle r="46" fill="url(#gl)"/><circle r="6" fill="{RED}"/></g>'),
    ])


def wordmark(x, y, height):
    """ORCA in chamfered letters. The A is the dorsal fin with its notches."""
    k = height / 160

    def poly(dx, *pts):
        return "M" + "L".join(f"{num(x + (dx + a) * k)} {num(y + b * k)}" for a, b in pts) + "Z"

    def at(*pts):
        return " ".join(f"{num(x + (424 + a) * k)} {num(y + b * k)}" for a, b in pts)

    o = (poly(0, (30, 0), (100, 0), (130, 30), (130, 130), (100, 160), (30, 160), (0, 130), (0, 30))
         + poly(0, (42, 48), (42, 112), (52, 122), (78, 122), (88, 112), (88, 48), (78, 38), (52, 38)))
    r = (poly(150, (0, 0), (96, 0), (126, 30), (126, 76), (104, 98), (130, 160), (84, 160), (62, 104), (42, 104), (42, 160), (0, 160))
         + poly(150, (42, 38), (42, 70), (74, 70), (88, 52), (80, 38)))
    c = poly(300, (30, 0), (118, 0), (104, 38), (52, 38), (42, 48), (42, 112), (52, 122), (104, 122), (118, 160), (30, 160), (0, 130), (0, 30))
    a = (f"M{at((0, 160))}C{at((26, 104), (66, 40), (122, -14))}C{at((112, 10), (108, 30), (109, 50))}L{at((98, 57))}L{at((110, 66))}"
         f"C{at((111, 78), (113, 88), (117, 98))}L{at((105, 106))}L{at((121, 112))}C{at((129, 132), (141, 148), (156, 160))}Z")
    return (o + r + c + a).replace(" -", "-")


def bug():
    legs = "".join(f"M{s * 9} {y}L{s * 17} {y + dy}L{s * 22} {num(y + dy * 2.4)}" for s in (-1, 1) for y, dy in ((-7, -4), (1, 1), (9, 5)))
    return (f'<path d="{legs}M-3-17L-9-26M3-17L9-26" stroke="{RED}" stroke-width="2.4" fill="none" stroke-linejoin="round"/>'
            '<path d="M0-20C7-20 8-13 8-11L-8-11C-8-13-7-20 0-20ZM-1.4-9L-1.4 20C-14 17-13-4-9-9ZM1.4-9L1.4 20C14 17 13-4 9-9Z" '
            f'fill="{RED}"/>')
