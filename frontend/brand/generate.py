"""Generates the Cataphract brand marks (run: python frontend/brand/generate.py).

The mark: an escutcheon covered in hanging armour scales (the cataphract's lorica squamata),
each scale engraved with concentric lines in intaglio technique. Rows overlap the way real
scale armour does: every row covers the top of the row beneath it. One geometry, drawn at
designed sizes:
  mark.svg          full mark, intaglio green on paper (>= 40px)
  mark-reverse.svg  paper on intaglio green (the navigation rail)
  favicon.svg       16-32px: solid shield, three scale arcs (fine engraving cannot survive)
  seal.svg          the verification seal: a banknote rosette (hypotrochoid) in seal ink
  sprite.html       <symbol>s inlined into index.html (cp-mark, cp-seal)
"""
import math
from pathlib import Path

HERE = Path(__file__).parent
INK, PAPER, SEAL = "#0f3b33", "#f8f9f5", "#7a1f3d"
SHIELD = "M6 5H58V31C58 47 46 57 32 63C18 57 6 47 6 31Z"
W, ROW_H, LINES, GAP, TOP = 16.0, 9.0, 3, 1.9, 2.0


def scale_rows():
    """[(row_index, [(x, y), ...])] scale anchors (left end of each scale's top edge)."""
    rows, y, i = [], TOP, 0
    while y < 66:
        x = 32 - W / 2 - W * 4 + (W / 2 if i % 2 else 0)
        xs = []
        while x < 70:
            xs.append((x, y))
            x += W
        rows.append((i, xs))
        y += ROW_H
        i += 1
    return rows


def scales_svg(ink: str, paper: str, lines: int = LINES, outer_w: float = 0.75, inner_w: float = 0.5) -> str:
    r = W / 2
    parts = []
    for _, xs in reversed(scale_rows()):  # bottom rows first: each upper row overlaps the one below
        for x, y in xs:
            body = f"M{x:.1f} {y - ROW_H:.1f}V{y:.1f}A{r:.1f} {r:.1f} 0 0 0 {x + W:.1f} {y:.1f}V{y - ROW_H:.1f}Z"
            fill = "none" if paper == "none" else paper
            parts.append(f'<path d="{body}" fill="{fill}" stroke="none"/>')
            for k in range(lines):
                rr = r - k * GAP
                parts.append(f'<path d="M{x + k * GAP:.1f} {y:.1f}A{rr:.1f} {rr:.1f} 0 0 0 {x + W - k * GAP:.1f} {y:.1f}" '
                             f'fill="none" stroke="{ink}" stroke-width="{outer_w if k == 0 else inner_w}"/>')
    return "".join(parts)


def mark(fg, bg, size=64, title="Cataphract", clip_id="cp-shield-clip", small=False):
    """small=True: the 20-47px cut, one heavy line per scale and a heavier border."""
    inner = scales_svg(fg, bg, lines=1, outer_w=2.1) if small else scales_svg(fg, bg)
    border = 4.2 if small else 2.8
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="{size}" height="{size}" role="img" aria-label="{title}">'
            f'<title>{title}</title><defs><clipPath id="{clip_id}"><path d="{SHIELD}"/></clipPath></defs>'
            f'<path d="{SHIELD}" fill="{bg}"/><g clip-path="url(#{clip_id})">{inner}</g>'
            f'<path d="{SHIELD}" fill="none" stroke="{fg}" stroke-width="{border}" stroke-linejoin="round"/></svg>\n')


FAVICON = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path d="{SHIELD}" fill="{INK}"/>'
           f'<g fill="none" stroke="{PAPER}" stroke-width="4.6" stroke-linecap="round">'
           '<path d="M8 15a8 8 0 0 0 16 0"/><path d="M24 15a8 8 0 0 0 16 0"/><path d="M40 15a8 8 0 0 0 16 0"/>'
           '<path d="M16 30a8 8 0 0 0 16 0"/><path d="M32 30a8 8 0 0 0 16 0"/><path d="M24 45a8 8 0 0 0 16 0"/></g></svg>\n')


def rosette(cx, cy, scale, R=15, r=7, d=5.5, steps_per_turn=96):
    turns = r // math.gcd(R, r)
    n = steps_per_turn * turns
    pts = []
    for i in range(n + 1):
        t = 2 * math.pi * turns * i / n
        x = (R - r) * math.cos(t) + d * math.cos((R - r) / r * t)
        y = (R - r) * math.sin(t) - d * math.sin((R - r) / r * t)
        pts.append(f"{cx + x * scale:.1f} {cy + y * scale:.1f}")
    return "M" + " L".join(pts) + "Z"


def seal(color=SEAL):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48" role="img" aria-label="Verified">'
            f'<g fill="none" stroke="{color}" stroke-linejoin="round">'
            f'<circle cx="24" cy="24" r="22.5" stroke-width="1.6"/><circle cx="24" cy="24" r="20" stroke-width=".6"/>'
            f'<path class="seal-rose" pathLength="1000" d="{rosette(24, 24, 1.25)}" stroke-width=".8"/>'
            f'<circle cx="24" cy="24" r="3" fill="{color}" stroke="none"/></g></svg>\n')


def symbol(svg: str, sid: str) -> str:
    body = svg.split(">", 1)[1].rsplit("</svg>", 1)[0]
    body = body.replace("<title>Cataphract</title>", "")
    vb = svg.split('viewBox="')[1].split('"')[0]
    return f'<symbol id="{sid}" viewBox="{vb}">{body.strip()}</symbol>'


if __name__ == "__main__":
    (HERE / "mark.svg").write_text(mark(INK, PAPER), encoding="utf-8")
    (HERE / "mark-reverse.svg").write_text(mark(PAPER, INK, clip_id="cp-shield-clip-r"), encoding="utf-8")
    (HERE / "mark-small.svg").write_text(mark(INK, PAPER, clip_id="cp-shield-clip-s", small=True), encoding="utf-8")
    (HERE.parent / "favicon.svg").write_text(FAVICON, encoding="utf-8")
    (HERE / "seal.svg").write_text(seal(), encoding="utf-8")
    sprite = ('<svg xmlns="http://www.w3.org/2000/svg" style="position:absolute;width:0;height:0;overflow:hidden" aria-hidden="true">'
              + symbol(mark(PAPER, INK, clip_id="cp-sprite-clip", small=True), "cp-mark") + symbol(seal("currentColor"), "cp-seal") + "</svg>")
    (HERE / "sprite.html").write_text(sprite, encoding="utf-8")
    print("sprite bytes", len(sprite), "| mark bytes", len(mark(INK, PAPER)))
