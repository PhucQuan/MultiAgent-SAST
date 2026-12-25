"""Thư viện vẽ sơ đồ kiểu phác tay (nền ấm, khối bo góc, biểu tượng tự vẽ, mũi tên cam) -> PNG qua Chromium."""
import html
from pathlib import Path

FONT = "'Segoe Print', 'Comic Sans MS', sans-serif"
ORANGE = "#e2711d"
INK = "#1f1f1f"
CARD = {  # nền, viền
    "y": ("#fde9a6", "#d9a521"), "g": ("#d9efcf", "#5f9e4f"), "r": ("#f6c9c7", "#c0504d"),
    "s": ("#e4e4e4", "#7b7b7b"), "b": ("#d6e6f7", "#4a78c0"), "w": ("#ffffff", "#2b2b2b"),
    "p": ("#e6dcf5", "#7a5cc0"), "o": ("#fde2c8", "#d9822b"),
}


def esc(t):
    return html.escape(t)


class Sketch:
    def __init__(self, w, h, bg=True):
        self.w, self.h, self.el = w, h, []
        if bg:
            self.el.append(f"<rect x='4' y='4' width='{w-8}' height='{h-8}' rx='36' fill='url(#bg)' stroke='#efc56b' stroke-width='3'/>")

    # ---------- khối ----------
    def panel(self, x, y, w, h, title="", fs=24, fill="#ffffff", stroke="#2b2b2b", dash=False, title_lines=None):
        d = " stroke-dasharray='10 7'" if dash else ""
        self.el.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='26' fill='{fill}' stroke='{stroke}' stroke-width='3'{d}/>")
        lines = title_lines or ([title] if title else [])
        for i, t in enumerate(lines):
            self.el.append(self._t(x + w / 2, y + 38 + i * (fs + 6), t, fs, bold=True))

    def card(self, x, y, w, h, c="w", title="", sub="", icon=None, fs=22, sub_fs=18, icon_size=58, layout="icon-top"):
        fill, stroke = CARD[c]
        self.el.append(f"<rect x='{x+4}' y='{y+5}' width='{w}' height='{h}' rx='18' fill='#00000018'/>")
        self.el.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='18' fill='{fill}' stroke='{stroke}' stroke-width='2.6'/>")
        subs = [s for s in sub.split("\n") if s] if sub else []
        titles = title.split("\n") if title else []
        if icon and layout == "icon-top":
            text_h = len(titles) * (fs + 4) + len(subs) * (sub_fs + 4)
            total = icon_size + 10 + text_h
            top = y + (h - total) / 2
            self.el.append(ICONS[icon](x + w / 2, top + icon_size / 2, icon_size))
            ty = top + icon_size + 10 + fs
        elif icon and layout == "icon-left":
            self.el.append(ICONS[icon](x + 18 + icon_size / 2, y + h / 2, icon_size))
            text_h = len(titles) * (fs + 4) + len(subs) * (sub_fs + 4)
            ty = y + (h - text_h) / 2 + fs
            cx = x + 30 + icon_size + (w - 30 - icon_size) / 2
            for t in titles:
                self.el.append(self._t(cx, ty, t, fs, bold=True)); ty += fs + 4
            for s in subs:
                self.el.append(self._t(cx, ty, s, sub_fs, color="#333")); ty += sub_fs + 4
            return
        else:
            text_h = len(titles) * (fs + 4) + len(subs) * (sub_fs + 4)
            ty = y + (h - text_h) / 2 + fs
        for t in titles:
            self.el.append(self._t(x + w / 2, ty, t, fs, bold=True)); ty += fs + 4
        for s in subs:
            self.el.append(self._t(x + w / 2, ty, s, sub_fs, color="#333")); ty += sub_fs + 4

    def cloud(self, cx, cy, w, h):
        rx, ry = w / 2, h / 2
        bumps = [(-0.62, 0.15, 0.42), (-0.35, -0.38, 0.45), (0.05, -0.55, 0.48), (0.42, -0.35, 0.44), (0.66, 0.12, 0.40),
                 (0.38, 0.45, 0.42), (-0.05, 0.52, 0.45), (-0.42, 0.45, 0.40)]
        circ = "".join(f"<ellipse cx='{cx+bx*rx}' cy='{cy+by*ry}' rx='{r*rx*0.75}' ry='{r*ry*0.95}'/>" for bx, by, r in bumps)
        core = f"<ellipse cx='{cx}' cy='{cy}' rx='{rx*0.72}' ry='{ry*0.62}'/>"
        self.el.append(f"<g fill='#ffffff' stroke='{INK}' stroke-width='5'>{circ}{core}</g>")
        self.el.append(f"<g fill='#ffffff' stroke='none'>{circ}{core}</g>")

    def diamond(self, x, y, w, h, lines, fs=18, c="y"):
        fill, stroke = CARD[c]
        cx, cy = x + w / 2, y + h / 2
        self.el.append(f"<polygon points='{cx},{y} {x+w},{cy} {cx},{y+h} {x},{cy}' fill='{fill}' stroke='{stroke}' stroke-width='2.6'/>")
        ty = cy - (len(lines) - 1) * (fs + 3) / 2 + fs / 3
        for i, t in enumerate(lines):
            self.el.append(self._t(cx, ty + i * (fs + 3), t, fs, bold=(i == 0)))

    def text(self, x, y, t, fs=16, bold=False, anchor="middle", color=INK, italic=False):
        self.el.append(self._t(x, y, t, fs, bold, anchor, color, italic))

    def _t(self, x, y, t, fs, bold=False, anchor="middle", color=INK, italic=False):
        it = " font-style='italic'" if italic else ""
        return (f"<text x='{x}' y='{y}' font-size='{fs}' font-weight='{700 if bold else 400}' text-anchor='{anchor}' "
                f"fill='{color}'{it}>{esc(t)}</text>")

    # ---------- mũi tên ----------
    def arrow(self, pts, dash=False, both=False, curve=False, width=5, color=ORANGE, label="", lpos=None, lfs=15):
        if curve and len(pts) == 3:
            (x1, y1), (qx, qy), (x2, y2) = pts
            d = f"M{x1},{y1} Q{qx},{qy} {x2},{y2}"
        elif curve and len(pts) == 4:
            (x1, y1), (ax, ay), (bx, by), (x2, y2) = pts
            d = f"M{x1},{y1} C{ax},{ay} {bx},{by} {x2},{y2}"
        else:
            d = " ".join(f"{'M' if i == 0 else 'L'}{x},{y}" for i, (x, y) in enumerate(pts))
        da = " stroke-dasharray='14 10'" if dash else ""
        mid = "ahd" if dash else "ah"
        ms = f" marker-start='url(#{mid})'" if both else ""
        self.el.append(f"<path d='{d}' fill='none' stroke='{color}' stroke-width='{width}' stroke-linecap='round' "
                       f"stroke-linejoin='round' marker-end='url(#{mid})'{ms}{da}/>")
        if label:
            lx, ly = lpos
            self.el.append(f"<text x='{lx}' y='{ly}' font-size='{lfs}' text-anchor='middle' fill='#7a3a06' "
                           f"style='paint-order:stroke' stroke='#fff6e0' stroke-width='6'>{esc(label)}</text>")

    def thin(self, pts, dash=True, both=False, curve=False, label="", lpos=None):
        self.arrow(pts, dash=dash, both=both, curve=curve, width=2.5, color=INK, label=label, lpos=lpos)

    def svg(self):
        defs = ("<defs><linearGradient id='bg' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='#fff8e8'/>"
                "<stop offset='1' stop-color='#f8d98f'/></linearGradient>"
                f"<marker id='ah' viewBox='0 0 10 10' refX='7' refY='5' markerWidth='4.2' markerHeight='4.2' orient='auto-start-reverse'>"
                f"<path d='M0,0 L10,5 L0,10 z' fill='{ORANGE}'/></marker>"
                f"<marker id='ahd' viewBox='0 0 10 10' refX='7' refY='5' markerWidth='4.2' markerHeight='4.2' orient='auto-start-reverse'>"
                f"<path d='M0,0 L10,5 L0,10 z' fill='{ORANGE}'/></marker></defs>")
        return (f"<svg xmlns='http://www.w3.org/2000/svg' width='{self.w}' height='{self.h}' font-family=\"{FONT}\">"
                + defs + "".join(self.el) + "</svg>")


# ---------- biểu tượng tự vẽ (không dùng logo thương hiệu) ----------
def _g(cx, cy, s, body, vb=100):
    k = s / vb
    return f"<g transform='translate({cx - s/2},{cy - s/2}) scale({k})' stroke-linejoin='round' stroke-linecap='round'>{body}</g>"


def ic_user(cx, cy, s):
    return _g(cx, cy, s, "<circle cx='42' cy='30' r='20' fill='#f2a33a'/><path d='M8,92 C8,60 76,60 76,92 Z' fill='#f2a33a'/>"
              "<circle cx='70' cy='68' r='15' fill='#fff' stroke='#f2a33a' stroke-width='7'/><path d='M81,79 L94,92' stroke='#f2a33a' stroke-width='8'/>")


def ic_folder(cx, cy, s):
    return _g(cx, cy, s, "<path d='M6,24 L38,24 L46,34 L94,34 L94,84 L6,84 Z' fill='#f6b93b' stroke='#d08f12' stroke-width='4'/>"
              "<path d='M6,42 L94,42 L94,84 L6,84 Z' fill='#fdd146' stroke='#d08f12' stroke-width='4'/>")


def ic_gear(cx, cy, s):
    teeth = "".join(f"<rect x='44' y='6' width='12' height='18' rx='3' fill='none' stroke='#e2711d' stroke-width='5' transform='rotate({a} 50 50)'/>" for a in range(0, 360, 45))
    return _g(cx, cy, s, teeth + "<circle cx='50' cy='50' r='28' fill='#fff' stroke='#e2711d' stroke-width='6'/><circle cx='50' cy='50' r='10' fill='none' stroke='#e2711d' stroke-width='6'/>")


def ic_brain(cx, cy, s):
    return _g(cx, cy, s, "<path d='M50,14 C30,8 12,22 16,40 C4,48 8,70 24,72 C26,88 46,92 50,82 C54,92 74,88 76,72 C92,70 96,48 84,40 C88,22 70,8 50,14 Z' "
              "fill='#fff' stroke='#222' stroke-width='5'/><path d='M50,16 L50,82 M30,34 C38,36 40,44 50,44 M70,34 C62,36 60,44 50,44 M28,58 C38,56 42,62 50,62 M72,58 C62,56 58,62 50,62' "
              "fill='none' stroke='#29a37a' stroke-width='4'/>")


def ic_search(cx, cy, s):
    return _g(cx, cy, s, "<circle cx='42' cy='42' r='26' fill='#fff' stroke='#e2711d' stroke-width='9'/><path d='M62,62 L90,90' stroke='#e2711d' stroke-width='12'/>")


def ic_detective(cx, cy, s):
    return _g(cx, cy, s, "<path d='M20,40 L80,40 L72,14 L28,14 Z' fill='#444' stroke='#222' stroke-width='4'/><rect x='10' y='38' width='80' height='8' rx='4' fill='#222'/>"
              "<circle cx='50' cy='58' r='16' fill='#f4d2b0' stroke='#222' stroke-width='4'/><rect x='34' y='52' width='32' height='9' rx='4' fill='#222'/>"
              "<path d='M18,96 C18,72 82,72 82,96 Z' fill='#555' stroke='#222' stroke-width='4'/>")


def ic_shield(cx, cy, s):
    return _g(cx, cy, s, "<path d='M50,6 L88,20 L88,48 C88,72 70,88 50,96 C30,88 12,72 12,48 L12,20 Z' fill='#fff' stroke='#222' stroke-width='6'/>"
              "<path d='M32,52 L46,66 L70,38' fill='none' stroke='#3d9b4a' stroke-width='9'/>")


def ic_wrench(cx, cy, s):
    return _g(cx, cy, s, "<path d='M66,10 C52,10 44,24 50,36 L14,72 C8,78 16,90 24,84 L60,48 C72,54 88,44 88,30 L76,38 L64,32 L62,20 Z' "
              "fill='#fff' stroke='#2f7d3a' stroke-width='6'/>")


def ic_tree(cx, cy, s):
    return _g(cx, cy, s, "<rect x='36' y='6' width='28' height='18' rx='4' fill='#fff' stroke='#4a78c0' stroke-width='5'/>"
              "<rect x='6' y='70' width='26' height='18' rx='4' fill='#fff' stroke='#4a78c0' stroke-width='5'/><rect x='37' y='70' width='26' height='18' rx='4' fill='#fff' stroke='#4a78c0' stroke-width='5'/>"
              "<rect x='68' y='70' width='26' height='18' rx='4' fill='#fff' stroke='#4a78c0' stroke-width='5'/><path d='M50,24 L50,46 M19,70 L19,46 L81,46 L81,70 M50,46 L50,70' fill='none' stroke='#4a78c0' stroke-width='5'/>")


def ic_bug(cx, cy, s):
    return _g(cx, cy, s, "<ellipse cx='50' cy='58' rx='22' ry='30' fill='#333'/><circle cx='50' cy='24' r='12' fill='#333'/>"
              "<path d='M28,46 L8,38 M28,60 L6,60 M30,74 L10,86 M72,46 L92,38 M72,60 L94,60 M70,74 L90,86 M44,14 L36,4 M56,14 L64,4' stroke='#333' stroke-width='6'/>"
              "<path d='M50,32 L50,86' stroke='#fff' stroke-width='3'/>")


def ic_flow(cx, cy, s):
    return _g(cx, cy, s, "<circle cx='16' cy='20' r='11' fill='#e2711d'/><circle cx='84' cy='80' r='11' fill='#c0504d'/>"
              "<rect x='40' y='40' width='20' height='20' rx='4' fill='#fff' stroke='#333' stroke-width='5'/>"
              "<path d='M24,26 C36,34 36,40 40,46 M60,56 C66,62 70,70 76,74' fill='none' stroke='#333' stroke-width='5' stroke-dasharray='6 5'/>")


def ic_doc(cx, cy, s):
    return _g(cx, cy, s, "<path d='M18,6 L64,6 L84,26 L84,94 L18,94 Z' fill='#fff' stroke='#333' stroke-width='5'/><path d='M64,6 L64,26 L84,26' fill='none' stroke='#333' stroke-width='5'/>"
              "<path d='M30,44 L72,44 M30,58 L72,58 M30,72 L60,72' stroke='#888' stroke-width='5'/>")


def ic_scale(cx, cy, s):
    return _g(cx, cy, s, "<path d='M50,10 L50,88 M28,88 L72,88 M14,24 L86,24' stroke='#333' stroke-width='6'/>"
              "<path d='M14,24 L2,54 L26,54 Z M86,24 L74,54 L98,54 Z' fill='#fde9a6' stroke='#333' stroke-width='4'/>")


def ic_box(cx, cy, s):
    return _g(cx, cy, s, "<path d='M50,8 L90,28 L90,74 L50,94 L10,74 L10,28 Z' fill='#222'/><path d='M10,28 L50,48 L90,28 M50,48 L50,94' fill='none' stroke='#fff' stroke-width='4'/>"
              "<path d='M30,18 L70,38 L70,52' fill='none' stroke='#fff' stroke-width='4'/>")


def ic_target(cx, cy, s):
    return _g(cx, cy, s, "<circle cx='46' cy='54' r='38' fill='#fff' stroke='#c0504d' stroke-width='6'/><circle cx='46' cy='54' r='24' fill='#fff' stroke='#c0504d' stroke-width='6'/>"
              "<circle cx='46' cy='54' r='9' fill='#c0504d'/><path d='M46,54 L88,12 M76,10 L90,10 L90,24' fill='none' stroke='#333' stroke-width='6'/>")


def ic_check(cx, cy, s):
    return _g(cx, cy, s, "<rect x='8' y='8' width='84' height='84' rx='16' fill='#fff' stroke='#3d9b4a' stroke-width='6'/>"
              "<path d='M26,52 L44,70 L76,32' fill='none' stroke='#3d9b4a' stroke-width='10'/>")


def ic_db(cx, cy, s):
    return _g(cx, cy, s, "<path d='M14,20 L14,80 C14,96 86,96 86,80 L86,20' fill='#cfe0f5' stroke='#2f5d9b' stroke-width='5'/>"
              "<ellipse cx='50' cy='20' rx='36' ry='12' fill='#e8f0fb' stroke='#2f5d9b' stroke-width='5'/>"
              "<path d='M14,40 C14,56 86,56 86,40 M14,60 C14,76 86,76 86,60' fill='none' stroke='#2f5d9b' stroke-width='5'/>")


def ic_graph(cx, cy, s):
    return _g(cx, cy, s, "<path d='M20,24 L50,50 L80,20 M50,50 L28,82 M50,50 L80,76' stroke='#4a78c0' stroke-width='5'/>"
              "<circle cx='20' cy='24' r='11' fill='#fde9a6' stroke='#333' stroke-width='4'/><circle cx='80' cy='20' r='11' fill='#f6c9c7' stroke='#333' stroke-width='4'/>"
              "<circle cx='50' cy='50' r='13' fill='#d6e6f7' stroke='#333' stroke-width='4'/><circle cx='28' cy='82' r='11' fill='#d9efcf' stroke='#333' stroke-width='4'/>"
              "<circle cx='80' cy='76' r='11' fill='#e4e4e4' stroke='#333' stroke-width='4'/>")


def ic_branch(cx, cy, s):
    return _g(cx, cy, s, "<circle cx='26' cy='18' r='11' fill='#fff' stroke='#333' stroke-width='6'/><circle cx='26' cy='82' r='11' fill='#fff' stroke='#333' stroke-width='6'/>"
              "<circle cx='74' cy='34' r='11' fill='#fff' stroke='#333' stroke-width='6'/><path d='M26,29 L26,71 M74,45 C74,64 30,56 28,71' fill='none' stroke='#333' stroke-width='6'/>")


def ic_report(cx, cy, s):
    return _g(cx, cy, s, "<path d='M50,6 L88,20 L88,48 C88,72 70,88 50,96 C30,88 12,72 12,48 L12,20 Z' fill='#fff' stroke='#222' stroke-width='6'/>"
              "<circle cx='50' cy='40' r='12' fill='none' stroke='#f2a33a' stroke-width='6'/><path d='M28,74 C28,56 72,56 72,74' fill='none' stroke='#f2a33a' stroke-width='6'/>")


def ic_api(cx, cy, s):
    return _g(cx, cy, s, "<path d='M20,80 L36,64 M64,36 L80,20' stroke='#e2711d' stroke-width='7'/>"
              "<rect x='30' y='38' width='22' height='34' rx='6' fill='#fff' stroke='#e2711d' stroke-width='6' transform='rotate(45 41 55)'/>"
              "<rect x='48' y='22' width='22' height='34' rx='6' fill='#fff' stroke='#e2711d' stroke-width='6' transform='rotate(45 59 39)'/>")


ICONS = {"user": ic_user, "folder": ic_folder, "gear": ic_gear, "brain": ic_brain, "search": ic_search, "detective": ic_detective,
         "shield": ic_shield, "wrench": ic_wrench, "tree": ic_tree, "bug": ic_bug, "flow": ic_flow, "doc": ic_doc, "scale": ic_scale,
         "box": ic_box, "target": ic_target, "check": ic_check, "db": ic_db, "graph": ic_graph, "branch": ic_branch,
         "report": ic_report, "api": ic_api}


def render(figs: dict, out_dir: Path, scale=2.0):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch()
        for name, fn in figs.items():
            fig = fn()
            pg = b.new_page(viewport={"width": fig.w, "height": fig.h}, device_scale_factor=scale)
            pg.set_content(f"<html><body style='margin:0;background:#fff'>{fig.svg()}</body></html>")
            pg.locator("svg").screenshot(path=str(out_dir / f"{name}.png"))
            pg.close()
            print("ok", name)
        b.close()
