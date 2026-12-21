"""Animated startup splash for ADReach.

The splash is a pure-stdlib terminal animation: a wireframe cube made of six
square frames assembles at the centre of the screen, then contracts into a
compact centred lockup (icon + ADReach wordmark + tagline).  It is rendered
with Unicode braille cells and 24-bit colour when the terminal advertises it.
"""

from __future__ import annotations

import math
import os
import shutil
import sys
import time
from typing import TextIO

from . import __version__

BANNER = r"""
    _   ___  ____                 _     
   / \ / _ \|  _ \ _ __ ___  __ _| |__  
  / _ \ | | | |_) | '__/ _ \/ _` | '_ \ 
 / ___ \ |_| |  _ <| | |  __/ (_| | | | |
/_/   \_\___/|_| \_\_|  \___|\__,_|_| |_|
"""

BANNER_LINES = [line.rstrip() for line in BANNER.strip("\n").splitlines()]
BANNER_WIDTH = max(len(line) for line in BANNER_LINES)

_BG_BASE = (0.016, 0.024, 0.043)

# Braille dot bit for (column, row) inside a 2x4 cell.
_DOT_BITS = (
    (0x01, 0x02, 0x04, 0x40),
    (0x08, 0x10, 0x20, 0x80),
)

_FACES: list[tuple[int, int, tuple[float, float, float], tuple[float, float, float],
                    tuple[float, float, float], tuple[float, float, float]]] = []
_AXIS_COLORS = (
    (0.20, 0.92, 0.78),  # x -> teal
    (0.24, 0.62, 1.00),  # y -> azure
    (0.52, 0.46, 1.00),  # z -> indigo
)
for _axis in range(3):
    for _sign in (-1, 1):
        _normal = [0.0, 0.0, 0.0]
        _normal[_axis] = 1.0 * _sign
        _u = [0.0, 0.0, 0.0]
        _v = [0.0, 0.0, 0.0]
        _u[(_axis + 1) % 3] = 1.0
        _v[(_axis + 2) % 3] = 1.0
        _col = _AXIS_COLORS[_axis]
        _factor = 1.0 if _sign > 0 else 0.82
        _FACES.append((
            _axis, _sign,
            tuple(_normal), tuple(_u), tuple(_v),
            tuple(c * _factor for c in _col),
        ))

# ---------------------------------------------------------------------------
# Geometry / rasterisation
# ---------------------------------------------------------------------------

def _rotate(x: float, y: float, z: float, pitch: float, yaw: float, roll: float):
    cp, sp = math.cos(pitch), math.sin(pitch)
    y, z = y * cp - z * sp, y * sp + z * cp
    cy, sy = math.cos(yaw), math.sin(yaw)
    x, z = x * cy + z * sy, -x * sy + z * cy
    cr, sr = math.cos(roll), math.sin(roll)
    x, y = x * cr - y * sr, x * sr + y * cr
    return x, y, z


def _frame_segments():
    """Edges of one square frame; the six frames share the twelve cube edges."""
    outer = [(-1.0, -1.0), (1.0, -1.0), (1.0, 1.0), (-1.0, 1.0)]
    segments = []
    for a in range(4):
        segments.append((outer[a], outer[(a + 1) % 4]))
    return segments


_FACE_SEGMENTS = _frame_segments()


def _project_points(cols: int, rows: int, centre_y: float, scale: float,
                    offset: float, pitch: float, yaw: float, roll: float,
                    *, cull_back: bool = False):
    """Project every frame segment to subpixel coordinates."""
    sw = cols * 2
    cx = sw / 2.0
    projected = []
    for _axis, sign, normal, u, v, color in _FACES:
        _nx, _ny, nz = _rotate(normal[0], normal[1], normal[2], pitch, yaw, roll)
        if cull_back and nz >= -0.02:
            continue  # back-facing frame: keep the small cube solid and readable
        depth = sign * offset
        pts = []
        for seg_pts in _FACE_SEGMENTS:
            out = []
            for a, b in seg_pts:
                x = u[0] * a + v[0] * b + normal[0] * depth
                y = u[1] * a + v[1] * b + normal[1] * depth
                z = u[2] * a + v[2] * b + normal[2] * depth
                rx, ry, rz = _rotate(x, y, z, pitch, yaw, roll)
                persp = 1.0 / (1.0 + rz * 0.16)
                sx = cx + rx * scale * persp
                sy = centre_y - ry * scale * persp
                out.append((sx, sy, rz))
            pts.append(tuple(out))
        projected.append((pts, color))
    return projected


def _add_pixel(buf_r, buf_g, buf_b, idx: int, r: float, g: float, b: float):
    buf_r[idx] += r
    buf_g[idx] += g
    buf_b[idx] += b


def _draw_segment(buf_r, buf_g, buf_b, sw: int, sh: int,
                  p0, p1, color, boost: float):
    x0, y0 = p0[0], p0[1]
    x1, y1 = p1[0], p1[1]
    dx, dy = x1 - x0, y1 - y0
    steps = int(max(abs(dx), abs(dy)))
    if steps < 1:
        steps = 1
    cr, cg, cb = color[0] * boost, color[1] * boost, color[2] * boost
    last = None
    for i in range(steps + 1):
        t = i / steps
        x = int(round(x0 + dx * t))
        y = int(round(y0 + dy * t))
        if (x, y) == last:
            continue
        last = (x, y)
        if 0 <= x < sw and 0 <= y < sh:
            idx = y * sw + x
            _add_pixel(buf_r, buf_g, buf_b, idx, cr, cg, cb)
            # soft halo on the 4-neighbourhood; below the braille threshold
            halo = 0.20
            if x > 0:
                _add_pixel(buf_r, buf_g, buf_b, idx - 1, cr * halo, cg * halo, cb * halo)
            if x + 1 < sw:
                _add_pixel(buf_r, buf_g, buf_b, idx + 1, cr * halo, cg * halo, cb * halo)
            if y > 0:
                _add_pixel(buf_r, buf_g, buf_b, idx - sw, cr * halo, cg * halo, cb * halo)
            if y + 1 < sh:
                _add_pixel(buf_r, buf_g, buf_b, idx + sw, cr * halo, cg * halo, cb * halo)


# ---------------------------------------------------------------------------
# Layout and timeline
# ---------------------------------------------------------------------------

def _final_rotation() -> tuple[float, float, float]:
    # Classic isometric view along a body diagonal (three-fold symmetry).
    return (0.6154797086703874, 0.7853981633974483, 0.0)


def _fit_tagline(cols: int) -> str:
    candidates = (
        f"Active Directory path-of-least-privilege auditor · v{__version__}",
        f"AD path-of-least-privilege auditor · v{__version__}",
        f"ADReach v{__version__}",
    )
    for text in candidates:
        if len(text) <= cols - 2:
            return text
    return ""


def lockup_layout(cols: int, rows: int) -> dict:
    """Compute the centred final lockup geometry for a terminal size."""
    use_icon = rows >= 15 and cols >= 44
    banner = BANNER_LINES if cols >= BANNER_WIDTH + 2 else ["A D R e a c h"]
    tagline = _fit_tagline(cols)
    icon_rows = 7 if use_icon else 0
    gap_icon = 1 if use_icon else 0
    gap_tag = 1 if tagline else 0
    total = icon_rows + gap_icon + len(banner) + gap_tag + (1 if tagline else 0)
    top = max(0, (rows - total) // 2)
    banner_top = top + icon_rows + gap_icon
    tagline_top = banner_top + len(banner) + gap_tag
    icon_center_y = ((top + icon_rows / 2.0) * 4.0) if use_icon else (rows * 4.0) / 2.0
    return {
        "use_icon": use_icon,
        "icon_rows": icon_rows,
        "icon_center_y": icon_center_y,
        "banner": banner,
        "banner_top": banner_top,
        "tagline": tagline,
        "tagline_top": tagline_top,
        "cols": cols,
        "rows": rows,
    }


def _small_icon_scale(rows: int, centre_y: float, icon_rows: int = 7) -> float:
    """Scale so the final icon fits inside its icon_rows slot."""
    pitch, yaw, roll = _final_rotation()
    # unit-scale bounding height of the visible faces at the final angle
    min_y = 1e9
    max_y = -1e9
    for pts, _color in _project_points(4, rows, centre_y, 1.0, 1.0, pitch, yaw, roll,
                                       cull_back=True):
        for (p0, p1) in pts:
            for _x, y, _z in (p0, p1):
                min_y = min(min_y, y)
                max_y = max(max_y, y)
    unit_h = max(max_y - min_y, 1e-6)
    target_h = 4 * icon_rows - 5
    return target_h / unit_h


def _ease_out_cubic(p: float) -> float:
    p = min(1.0, max(0.0, p))
    return 1.0 - (1.0 - p) ** 3


def _ease_in_out_cubic(p: float) -> float:
    p = min(1.0, max(0.0, p))
    return 4 * p * p * p if p < 0.5 else 1 - ((-2 * p + 2) ** 3) / 2


def _frame_state(cols: int, rows: int, progress: float) -> dict:
    """Map progress 0..1 to geometry, camera and text reveal state."""
    layout = lockup_layout(cols, rows)
    sw, sh = cols * 2, rows * 4
    s_full = min(sw, sh) * 0.19
    centre_full = sh / 2.0
    final_pitch, final_yaw, final_roll = _final_rotation()
    p_split, p_hold, p_shrink = 0.40, 0.60, 0.86
    p = min(1.0, max(0.0, progress))

    if p < p_split:
        q = _ease_out_cubic(p / p_split)
        offset = q
        scale = s_full * (0.30 + 0.70 * q)
        centre_y = centre_full
        reveal = 0.0
    elif p < p_hold:
        offset = 1.0
        breathe = (p - p_split) / (p_hold - p_split)
        scale = s_full * (1.0 + 0.018 * math.sin(breathe * math.pi))
        centre_y = centre_full
        reveal = 0.0
    elif p < p_shrink:
        q = _ease_in_out_cubic((p - p_hold) / (p_shrink - p_hold))
        offset = 1.0
        s_small = (
            _small_icon_scale(rows, layout["icon_center_y"], layout["icon_rows"])
            if layout["use_icon"] else s_full * 0.22
        )
        scale = s_full + (s_small - s_full) * q
        centre_y = centre_full + (layout["icon_center_y"] - centre_full) * q
        reveal = 0.0
    else:
        q = _ease_out_cubic((p - p_shrink) / (1.0 - p_shrink))
        offset = 1.0
        s_small = (
            _small_icon_scale(rows, layout["icon_center_y"], layout["icon_rows"])
            if layout["use_icon"] else s_full * 0.22
        )
        scale = s_small
        centre_y = layout["icon_center_y"]
        reveal = q

    # Continuous rotation around the body diagonal (keeps the cube on a corner
    # view so its three faces stay visible) and settles onto the isometric angle.
    spin = 1.0 - _ease_out_cubic(p)
    pitch = final_pitch + 0.35 * spin
    yaw = final_yaw + 0.15 * spin + 0.45 * math.sin(spin * math.pi)
    roll = final_roll + 2.4 * spin
    return {
        "layout": layout,
        "scale": scale,
        "centre_y": centre_y,
        "offset": offset,
        "pitch": pitch,
        "yaw": yaw,
        "roll": roll,
        "reveal": reveal,
        "progress": p,
    }


# ---------------------------------------------------------------------------
# ANSI rendering
# ---------------------------------------------------------------------------

def _clamp(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _to_255(v: float) -> int:
    return int(round(_clamp(v) * 255))


def _xterm256(r: float, g: float, b: float) -> int:
    """Approximate an RGB colour with the xterm 256-colour cube."""
    ri, gi, bi = _to_255(r), _to_255(g), _to_255(b)
    v2 = (0, 95, 135, 175, 215, 255)

    def q(c: int) -> int:
        return min(range(6), key=lambda i: abs(v2[i] - c))

    if abs(ri - gi) < 8 and abs(gi - bi) < 8:
        gray = int(round((ri + gi + bi) / 3))
        if gray < 8:
            return 16
        idx = min(23, max(0, round((gray - 8) / 10)))
        return 232 + idx
    return 16 + 36 * q(ri) + 6 * q(gi) + q(bi)


def _color_code(r: float, g: float, b: float, truecolor: bool, bg: bool) -> str:
    lead = "48" if bg else "38"
    if truecolor:
        return f"\x1b[{lead};2;{_to_255(r)};{_to_255(g)};{_to_255(b)}m"
    return f"\x1b[{lead};5;{_xterm256(r, g, b)}m"


def supports_truecolor() -> bool:
    term = os.environ.get("TERM", "").lower()
    colorterm = os.environ.get("COLORTERM", "").lower()
    if colorterm in ("truecolor", "24bit"):
        return True
    return any(token in term for token in ("direct", "kitty", "wezterm", "alacritty", "ghostty"))


def render_frame(cols: int, rows: int, progress: float, *,
                 truecolor: bool | None = None) -> str:
    """Render one full-screen animation frame as an ANSI string."""
    if truecolor is None:
        truecolor = supports_truecolor()
    state = _frame_state(cols, rows, progress)
    layout = state["layout"]
    sw, sh = cols * 2, rows * 4

    buf_r = [0.0] * (sw * sh)
    buf_g = [0.0] * (sw * sh)
    buf_b = [0.0] * (sw * sh)

    s_full = min(sw, sh) * 0.19
    cull_back = state["scale"] <= s_full * 0.58
    projected = _project_points(
        cols, rows, state["centre_y"], state["scale"], state["offset"],
        state["pitch"], state["yaw"], state["roll"], cull_back=cull_back,
    )
    for pts, color in projected:
        for (p0, p1) in pts:
            depth_fade = 0.74 + 0.26 * _clamp(0.5 - (p0[2] + p1[2]) * 0.22)
            _draw_segment(buf_r, buf_g, buf_b, sw, sh, p0, p1, color, depth_fade)

    glyphs = [[" "] * cols for _ in range(rows)]
    fgs: list[list[tuple[float, float, float] | None]] = [[None] * cols for _ in range(rows)]
    bold_rows: set[int] = set()

    # Cube -> braille cells
    for row in range(rows):
        y_base = row * 4
        for col in range(cols):
            x_base = col * 2
            bits = 0
            peak = 0.0
            best_color = None
            for dx in (0, 1):
                for dy in range(4):
                    idx = (y_base + dy) * sw + (x_base + dx)
                    r, g, b = buf_r[idx], buf_g[idx], buf_b[idx]
                    val = max(r, g, b)
                    if val > 0.55:
                        bits |= _DOT_BITS[dx][dy]
                    if val > peak:
                        peak = val
                        best_color = (r, g, b)
            if bits:
                glyphs[row][col] = chr(0x2800 + bits)
                if best_color is not None:
                    # normalise hue to a bright, saturated foreground
                    br, bg, bb = best_color
                    m = max(br, bg, bb, 1e-6)
                    gain = 0.78 + 0.22 * min(1.0, m)
                    fgs[row][col] = (
                        _clamp(br / m * gain),
                        _clamp(bg / m * gain),
                        _clamp(bb / m * gain),
                    )

    # Text overlay (final lockup)
    reveal = state["reveal"]
    glow_gain = min(1.0, state["scale"] / (s_full * 0.55))
    text_rows = layout["banner_top"]
    banner = layout["banner"]
    tagline = layout["tagline"]

    def put_line(row: int, text: str, color_fn, alpha: float, bold: bool) -> None:
        if not text or row < 0 or row >= rows or alpha <= 0.0:
            return
        start = max(0, (cols - len(text)) // 2)
        for i, ch in enumerate(text):
            col = start + i
            if col >= cols:
                break
            if ch == " ":
                continue
            base = color_fn(i, len(text))
            glyphs[row][col] = ch
            fgs[row][col] = (base[0] * alpha, base[1] * alpha, base[2] * alpha)
        if bold:
            bold_rows.add(row)

    if reveal > 0.0:
        for i, line in enumerate(banner):
            line_alpha = _clamp((reveal * (len(banner) + 2) - i) / 1.4)
            def grad(j: int, n: int, _i: int = i) -> tuple[float, float, float]:
                t = j / max(1, n - 1)
                r = 0.25 + 0.50 * t
                g = 0.91 - 0.28 * t
                b = 0.78 + 0.22 * t
                shade = 0.86 + 0.14 * (1.0 - _i / max(1, len(banner)))
                return (r * shade, g * shade, b * shade)
            put_line(text_rows + i, line, grad, line_alpha, True)
        if tagline:
            tag_alpha = _clamp((reveal - 0.55) / 0.45)
            put_line(layout["tagline_top"], tagline,
                     lambda _j, _n: (0.60, 0.72, 0.86), tag_alpha, False)

    # Emit ANSI row by row
    out_lines: list[str] = []
    for row in range(rows):
        y_base = row * 4
        parts: list[str] = []
        cur_fg: tuple[float, float, float, bool] | None = None
        cur_bg: tuple[float, float, float, bool] | None = None
        for col in range(cols):
            # background: base + subtle cell glow
            x_base = col * 2
            e_sum = 0.0
            for dy in range(4):
                idx = (y_base + dy) * sw + x_base
                e_sum += buf_r[idx] + buf_g[idx] + buf_b[idx]
                idx += 1
                e_sum += buf_r[idx] + buf_g[idx] + buf_b[idx]
            glow = min(0.16, e_sum * 0.045) * glow_gain
            if glow > 0.0:
                # tint the glow with the cell's foreground hue when available
                fg_guess = fgs[row][col]
                if fg_guess is not None:
                    gr, gg, gb = (fg_guess[0] * glow + _BG_BASE[0],
                                  fg_guess[1] * glow + _BG_BASE[1],
                                  fg_guess[2] * glow + _BG_BASE[2])
                else:
                    gr, gg, gb = (glow * 0.3 + _BG_BASE[0],
                                  glow * 0.7 + _BG_BASE[1],
                                  glow + _BG_BASE[2])
            else:
                gr, gg, gb = _BG_BASE

            fg = fgs[row][col]
            fg_key = (fg[0], fg[1], fg[2], True) if fg is not None else None
            bg_key = (round(gr, 4), round(gg, 4), round(gb, 4), True)
            if bg_key != cur_bg:
                parts.append(_color_code(gr, gg, gb, truecolor, bg=True))
                cur_bg = bg_key
            if fg_key != cur_fg:
                if fg_key is None:
                    parts.append("\x1b[39m")
                else:
                    parts.append(_color_code(fg[0], fg[1], fg[2], truecolor, bg=False))
                    if row in bold_rows:
                        parts.append("\x1b[1m")
                    else:
                        parts.append("\x1b[22m")
                cur_fg = fg_key
            parts.append(glyphs[row][col])
        out_lines.append("".join(parts))
    return "\r\n".join(out_lines)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def should_animate(stream: TextIO | None = None) -> bool:
    """True when the splash should play on this stream."""
    if os.environ.get("ADREACH_NO_ANIM", "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    out = stream if stream is not None else sys.stdout
    try:
        return bool(out.isatty())
    except Exception:
        return False


def _final_frame_ansi(cols: int, rows: int, truecolor: bool) -> list[str]:
    """Return the final lockup as plain coloured lines for a non-TTY / replay."""
    layout = lockup_layout(cols, rows)
    lines: list[str] = []
    for _ in range(max(0, layout["banner_top"])):
        lines.append("")
    if layout["use_icon"]:
        # tiny ASCII cube glyph centred in the icon slot
        icon = ["  ▄▄▄  ", " ▟███▙ ", " ▜███▛ ", "  ▀▀▀  "]
        width = max(len(x) for x in icon)
        pad = " " * max(0, (cols - width) // 2)
        for i in range(layout["icon_rows"]):
            line = icon[i] if i < len(icon) else " " * width
            lines.append(pad + _color_code(0.20, 0.85, 0.80, truecolor, False) + line + "\x1b[0m")
    for i, line in enumerate(layout["banner"]):
        if not line:
            continue
        rendered = []
        for j, ch in enumerate(line):
            t = j / max(1, len(line) - 1)
            r = 0.25 + 0.50 * t
            g = 0.91 - 0.28 * t
            b = 0.78 + 0.22 * t
            rendered.append(_color_code(r, g, b, truecolor, False) + ch)
        pad = " " * max(0, (cols - len(line)) // 2)
        lines.append(pad + "\x1b[1m" + "".join(rendered) + "\x1b[0m")
    if layout["tagline"]:
        lines.append(" " * max(0, (cols - len(layout["tagline"])) // 2)
                     + _color_code(0.60, 0.72, 0.86, truecolor, False)
                     + layout["tagline"] + "\x1b[0m")
    return lines


def print_lockup(stream: TextIO | None = None) -> None:
    """Print the compact centred lockup (used when animation is unavailable)."""
    out = stream if stream is not None else sys.stdout
    size = shutil.get_terminal_size((80, 24))
    truecolor = supports_truecolor()
    for line in _final_frame_ansi(size.columns, size.lines, truecolor):
        out.write(line + "\n")
    out.flush()


def animate(stream: TextIO | None = None, *, duration: float = 2.1,
            fps: int = 30, hold: float = 0.55) -> bool:
    """Play the full-screen splash.  Returns False if the stream is not a TTY."""
    out = stream if stream is not None else sys.stdout
    if not should_animate(out):
        return False
    size = shutil.get_terminal_size((80, 24))
    cols, rows = max(20, size.columns), max(10, size.lines)
    if cols < 2 or rows < 2:
        return False
    truecolor = supports_truecolor()
    fps = max(1, fps)
    frames = max(2, int(round(duration * fps)))
    enter = "\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J\x1b[H"
    leave = "\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l"
    out.write(enter)
    out.flush()
    frame_dt = duration / frames
    try:
        start = time.monotonic()
        for i in range(frames + 1):
            progress = i / frames
            frame = render_frame(cols, rows, progress, truecolor=truecolor)
            out.write("\x1b[H" + frame)
            out.flush()
            remaining = start + (i + 1) * frame_dt - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
        if hold > 0:
            time.sleep(hold)
    except KeyboardInterrupt:
        pass
    finally:
        out.write(leave)
        out.flush()
    return True
