"""Deterministic artwork generator for Peko icons and macOS animated menu-bar frames."""

import math
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

MACOS_TRAY_SIZE = 44
MACOS_TRAY_FRAMES = 8
TRAY_STATUS_SIZE = 64
WIN_OVERLAY_SIZE = 16
MACOS_DOCK_SIZE = 256

SOLID_CONCEPTS = {
    'app-blue-transparent.png': (0x33, 0x99, 0xFF),
    'system-orange-transparent.png': (0xE0, 0x7A, 0x2F),
    'tun-green-transparent.png': (0x2B, 0x9B, 0x78),
}


def _cubic(p0, p1, p2, p3, steps=22):
    pts = []
    for i in range(steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = (mt**3) * p0[0] + 3 * (mt**2) * t * p1[0] + 3 * mt * (t**2) * p2[0] + (t**3) * p3[0]
        y = (mt**3) * p0[1] + 3 * (mt**2) * t * p1[1] + 3 * mt * (t**2) * p2[1] + (t**3) * p3[1]
        pts.append((x, y))
    return pts


def _transform(pt, cx, cy, dx=0.0, dy=0.0, rot_deg=0.0, sx=1.0, sy=1.0):
    x = (pt[0] - cx) * sx
    y = (pt[1] - cy) * sy
    rad = math.radians(rot_deg)
    ca, sa = math.cos(rad), math.sin(rad)
    return (x * ca - y * sa + cx + dx, x * sa + y * ca + cy + dy)


def _draw_thick_curve(draw, pts, width, fill):
    r = width / 2.0
    if len(pts) < 2:
        if pts:
            x, y = pts[0]
            draw.ellipse((x - r, y - r, x + r, y + r), fill=fill)
        return
    for i in range(len(pts) - 1):
        x0, y0 = pts[i]
        x1, y1 = pts[i + 1]
        dist = math.hypot(x1 - x0, y1 - y0)
        steps = max(1, int(dist / max(0.7, r * 0.25)))
        for s in range(steps + 1):
            t = s / steps
            x = x0 + (x1 - x0) * t
            y = y0 + (y1 - y0) * t
            draw.ellipse((x - r, y - r, x + r, y + r), fill=fill)


def _build_head_points(left_ear_twitch=0.0, right_ear_twitch=0.0, ear_droop=0.0):
    le_dx = -1.6 * left_ear_twitch - 1.5 * ear_droop
    le_dy = 2.0 * left_ear_twitch + 3.2 * ear_droop
    re_dx = 1.6 * right_ear_twitch + 1.5 * ear_droop
    re_dy = 2.0 * right_ear_twitch + 3.2 * ear_droop

    segs = [
        ((26.5, 75.5), (25.9, 72.0), (25.4, 69.8), (25.0, 68.0)),
        ((25.0, 68.0), (20.4, 60.0), (20.8, 49.0), (25.6, 41.8)),
        ((25.6, 41.8), (24.4, 34.0), (25.2, 24.5), (29.2 + le_dx, 24.6 + le_dy)),
        ((29.2 + le_dx, 24.6 + le_dy), (32.8 + le_dx * 0.5, 24.8 + le_dy * 0.5), (37.8, 28.8), (40.8, 32.4)),
        ((40.8, 32.4), (46.8, 30.8), (53.2, 30.8), (59.2, 32.4)),
        ((59.2, 32.4), (62.2, 28.8), (67.2 + re_dx * 0.5, 24.8 + re_dy * 0.5), (70.8 + re_dx, 24.6 + re_dy)),
        ((70.8 + re_dx, 24.6 + re_dy), (74.8, 24.5), (75.6, 34.0), (74.4, 41.8)),
        ((74.4, 41.8), (79.2, 49.0), (79.6, 60.0), (75.0, 68.0)),
        ((75.0, 68.0), (74.6, 69.8), (74.1, 72.0), (73.5, 75.5)),
    ]
    pts = []
    for idx, (p0, p1, p2, p3) in enumerate(segs):
        c = _cubic(p0, p1, p2, p3, steps=22)
        pts.extend(c if idx == 0 else c[1:])
    return pts


def _pill_outline_points(cx, cy, rx, ry):
    straight = max(0.0, ry - rx)
    pts = []
    for i in range(17):
        ang = math.pi + math.pi * i / 16
        pts.append((cx + rx * math.cos(ang), cy - straight + rx * math.sin(ang)))
    for i in range(17):
        ang = math.pi * i / 16
        pts.append((cx + rx * math.cos(ang), cy + straight + rx * math.sin(ang)))
    pts.append(pts[0])
    return pts


def _render_monochrome_mask(size: int, *, stroke_w: float, tight_scale: float, ss: int,
                            head_dy=0.0, head_rot=0.0, head_sx=1.0, head_sy=1.0,
                            eye_dx=0.0, eye_dy=0.0, eye_mode='dot', blink_factor=1.0,
                            left_ear_tw=0.0, right_ear_tw=0.0, ear_droop=0.0,
                            paw_l_dy=0.0, paw_r_dy=0.0,
                            ledge_gap=None, bubble=None, halo=None) -> Image.Image:
    S = size * ss
    scale = S / 100.0

    def tx(pt):
        x = (pt[0] - 50.0) * tight_scale + 50.0
        y = (pt[1] - 50.0) * tight_scale + 50.0
        return (x * scale, y * scale)

    sw_px = stroke_w * tight_scale * scale
    ledge_y = 68.3

    mask = Image.new('L', (S, S), 0)
    draw = ImageDraw.Draw(mask)

    if halo is not None:
        r_halo, w_halo = halo
        cx, cy = tx((50.0, 51.0))
        rr = r_halo * tight_scale * scale
        draw.ellipse((cx - rr, cy - rr, cx + rr, cy + rr), outline=255, width=max(1, int(w_halo * tight_scale * scale)))

    # Head layer clipped cleanly at ledge_y
    head_layer = Image.new('L', (S, S), 0)
    hd = ImageDraw.Draw(head_layer)
    raw_head = _build_head_points(left_ear_tw, right_ear_tw, ear_droop)
    head_pts = [_transform(p, 50.0, 68.0, 0.0, head_dy, head_rot, head_sx, head_sy) for p in raw_head]
    head_px = [tx(p) for p in head_pts]

    # Knock out halo/interior inside head silhouette so background stays clean
    bottom_y = tx((50.0, 85.0))[1]
    poly_closed = head_px + [(head_px[-1][0], bottom_y), (head_px[0][0], bottom_y)]
    hd.polygon(poly_closed, fill=0)
    # Apply the same interior knockout onto mask first (clears halo inside head)
    clip_y = int(tx((50.0, ledge_y))[1])
    knockout = Image.new('L', (S, S), 255)
    kd = ImageDraw.Draw(knockout)
    kd.polygon(poly_closed, fill=0)
    kd.rectangle((0, clip_y, S, S), fill=255)
    mask = Image.composite(mask, Image.new('L', (S, S), 0), knockout)
    draw = ImageDraw.Draw(mask)

    _draw_thick_curve(hd, head_px, sw_px, 255)

    for base_ex in (38.7, 61.3):
        ex, ey = _transform((base_ex + eye_dx, 53.6 + eye_dy), 50.0, 68.0, 0.0, head_dy, head_rot, head_sx, head_sy)
        ex_px, ey_px = tx((ex, ey))
        if eye_mode == 'dot':
            rx = 3.25 * tight_scale * scale
            ry = max(0.85 * tight_scale * scale, 3.25 * blink_factor * tight_scale * scale)
            hd.ellipse((ex_px - rx, ey_px - ry, ex_px + rx, ey_px + ry), fill=255)
        elif eye_mode == 'sleep':
            arc_pts = []
            for k in range(13):
                ang = math.radians(20 + 140 * k / 12)
                px = ex + 3.8 * math.cos(ang)
                py = ey - 0.8 + 2.6 * math.sin(ang)
                arc_pts.append(tx((px, py)))
            _draw_thick_curve(hd, arc_pts, 2.8 * tight_scale * scale, 255)
        elif eye_mode == 'focus':
            rx = 3.55 * tight_scale * scale
            ry = 2.85 * tight_scale * scale
            hd.ellipse((ex_px - rx, ey_px - ry, ex_px + rx, ey_px + ry), fill=255)
            gr = 1.15 * tight_scale * scale
            gx, gy = tx((ex - 1.1, ey - 0.7))
            hd.ellipse((gx - gr, gy - gr, gx + gr, gy + gr), fill=0)
        elif eye_mode == 'cross':
            s = 2.9 * tight_scale * scale
            _draw_thick_curve(hd, [(ex_px - s, ey_px - s), (ex_px + s, ey_px + s)], 2.8 * tight_scale * scale, 255)
            _draw_thick_curve(hd, [(ex_px + s, ey_px - s), (ex_px - s, ey_px + s)], 2.8 * tight_scale * scale, 255)

    hd.rectangle((0, clip_y, S, S), fill=0)
    mask = Image.composite(Image.new('L', (S, S), 255), mask, head_layer)
    draw = ImageDraw.Draw(mask)

    # Ledge line (with optional animated traveling gap for monochrome TUN motion)
    lx0, lx1, ly = 14.5, 85.5, ledge_y
    if ledge_gap is None:
        _draw_thick_curve(draw, [tx((lx0, ly)), tx((lx1, ly))], sw_px, 255)
    else:
        g0, g1 = ledge_gap
        if g0 > lx0:
            _draw_thick_curve(draw, [tx((lx0, ly)), tx((min(lx1, g0), ly))], sw_px, 255)
        if g1 < lx1:
            _draw_thick_curve(draw, [tx((max(lx0, g1), ly)), tx((lx1, ly))], sw_px, 255)
        # Small moving packet bead centered in the gap
        mid = (g0 + g1) * 0.5
        if lx0 <= mid <= lx1:
            _draw_thick_curve(draw, [tx((mid, ly))], sw_px * 1.15, 255)

    if bubble is not None:
        bx, by, br = bubble
        bpx, bpy = tx((bx, by))
        br_px = br * tight_scale * scale
        draw.ellipse((bpx - br_px, bpy - br_px, bpx + br_px, bpy + br_px), outline=255, width=max(1, int(2.2 * tight_scale * scale)))

    # Paws: clear interior (so ledge never cuts through) then stroke perimeter cleanly
    for cx, dy in ((32.0, paw_l_dy), (68.0, paw_r_dy)):
        cy = 68.8 + dy
        rx, ry = 4.9, 6.4
        ix0, iy0 = tx((cx - rx + 0.3, cy - ry + 0.3))
        ix1, iy1 = tx((cx + rx - 0.3, cy + ry - 0.3))
        draw.rounded_rectangle((ix0, iy0, ix1, iy1), radius=(rx - 0.3) * tight_scale * scale, fill=0)
        outline_pts = [tx(p) for p in _pill_outline_points(cx, cy, rx, ry)]
        _draw_thick_curve(draw, outline_pts, sw_px, 255)

    return mask.resize((size, size), Image.Resampling.LANCZOS)


def _render_solid_icon(size: int, rgb: tuple[int, int, int], **mask_kwargs) -> Image.Image:
    alpha = _render_monochrome_mask(size, stroke_w=4.1, tight_scale=1.22, ss=2, **mask_kwargs)
    icon = Image.new('RGBA', (size, size), rgb)
    icon.putalpha(alpha)
    return icon


def _draw_ledge_segment(layer: Image.Image, x0: float, x1: float, y: float,
                        stroke_w: float, tight_scale: float, rgba: tuple[int, int, int, int]):
    size = layer.size[0]
    scale = size / 100.0
    draw = ImageDraw.Draw(layer)
    def tx(x, yy):
        return (((x - 50.0) * tight_scale + 50.0) * scale, ((yy - 50.0) * tight_scale + 50.0) * scale)
    _draw_thick_curve(draw, [tx(x0, y), tx(x1, y)], stroke_w * tight_scale * scale, rgba)


def _render_status_tray_icon(visual: int, size: int = TRAY_STATUS_SIZE) -> Image.Image:
    """Render 64x64 colored RGBA cat icon for Windows and Linux system trays."""
    if visual == 0:  # Idle: sleeping slate gray cat + bubble
        return _render_solid_icon(
            size, (0x8A, 0x94, 0xA6),
            head_dy=4.4, head_sx=1.02, head_sy=0.96,
            eye_mode='sleep', eye_dy=1.4, bubble=(82.0, 27.0, 2.5),
        )
    if visual == 1:  # Starting / Reloading: perky bouncing amber cat
        return _render_solid_icon(
            size, (0xF0, 0xA0, 0x20),
            head_dy=-2.0, head_rot=2.5, eye_dx=3.0, eye_dy=-0.4, paw_l_dy=-1.3,
        )
    if visual == 2:  # LocalProxy: brand sky-blue cat + terracotta ledge highlight
        icon = _render_solid_icon(size, (0x33, 0x99, 0xFF))
        accent = Image.new('RGBA', (size, size), (0, 0, 0, 0))
        _draw_ledge_segment(accent, 41.5, 58.5, 68.3, 4.1, 1.22, (0xC6, 0x61, 0x3F, 255))
        icon.alpha_composite(accent)
        return icon
    if visual == 3:  # SystemProxy / PAC: warm orange cat
        return _render_solid_icon(size, (0xE0, 0x7A, 0x2F))
    if visual == 4:  # Tun: raised alert emerald-green cat + tunnel pulse gap & bead
        return _render_solid_icon(
            size, (0x2B, 0x9B, 0x78),
            head_dy=-1.5, ledge_gap=(43.5, 56.5),
        )
    if visual == 5:  # Guard: crouched focused terracotta cat + outer shield halo
        alpha = _render_monochrome_mask(
            size, stroke_w=4.3, tight_scale=1.10, ss=2,
            head_dy=1.2, paw_l_dy=0.5, paw_r_dy=0.5,
            eye_mode='focus', halo=(41.0, 2.5),
        )
        icon = Image.new('RGBA', (size, size), (0xC6, 0x61, 0x3F))
        icon.putalpha(alpha)
        return icon
    # 6: Error: confused tilted danger-red cat + droopy ears + X eyes
    return _render_solid_icon(
        size, (0xE0, 0x4F, 0x5F),
        head_rot=-7.5, head_dy=1.4, ear_droop=0.75, eye_mode='cross',
    )


def _render_win_overlay_icon(visual: int, size: int = WIN_OVERLAY_SIZE) -> Image.Image:
    """Render 16x16 crisp Windows taskbar overlay badge."""
    if visual == 0:
        return Image.new('RGBA', (size, size), (0, 0, 0, 0))
    ss = 4
    S = size * ss
    canvas = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)
    pad = 4
    if visual == 5:  # Guard: terracotta shield
        shield = [
            (S * 0.50, pad),
            (S - pad - 2, S * 0.24),
            (S - pad - 4, S * 0.56),
            (S * 0.50, S - pad),
            (pad + 4, S * 0.56),
            (pad + 2, S * 0.24),
        ]
        draw.polygon(shield, fill=(0xC6, 0x61, 0x3F, 255), outline=(255, 255, 255, 245))
        # Crisp white border stroke around shield
        draw.line(shield + [shield[0]], fill=(255, 255, 255, 245), width=max(2, ss))
        # Inner bright dot
        r = S * 0.13
        draw.ellipse((S * 0.5 - r, S * 0.44 - r, S * 0.5 + r, S * 0.44 + r), fill=(255, 255, 255, 255))
        return canvas.resize((size, size), Image.Resampling.LANCZOS)

    colors = {
        1: (0xF0, 0xA0, 0x20, 255),  # Starting: amber
        2: (0x33, 0x99, 0xFF, 255),  # LocalProxy: sky blue
        3: (0xE0, 0x7A, 0x2F, 255),  # SystemProxy: warm orange
        4: (0x2B, 0x9B, 0x78, 255),  # Tun: emerald green
        6: (0xE0, 0x4F, 0x5F, 255),  # Error: danger red
    }
    fill = colors[visual]
    draw.ellipse((pad, pad, S - pad, S - pad), fill=fill, outline=(255, 255, 255, 245), width=max(3, int(ss * 1.1)))
    if visual == 1:
        r = S * 0.13
        draw.ellipse((S * 0.5 - r, S * 0.5 - r, S * 0.5 + r, S * 0.5 + r), fill=(255, 255, 255, 255))
    elif visual == 4:
        r = S * 0.16
        draw.ellipse((S * 0.5 - r, S * 0.5 - r, S * 0.5 + r, S * 0.5 + r), outline=(255, 255, 255, 240), width=max(2, int(ss * 0.85)))
    elif visual == 6:
        m = S * 0.34
        n = S * 0.66
        w = max(3, int(ss * 1.1))
        draw.line([(m, m), (n, n)], fill=(255, 255, 255, 255), width=w)
        draw.line([(n, m), (m, n)], fill=(255, 255, 255, 255), width=w)
    return canvas.resize((size, size), Image.Resampling.LANCZOS)


def _render_macos_app_icon(size: int = 1024, *, status: int = 2) -> Image.Image:
    canvas = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    # Subtle drop shadow behind macOS squircle
    shadow = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    sd = ImageDraw.Draw(shadow)
    pad = int(size * 100 / 1024)
    radius = int(size * 184 / 1024)
    sd.rounded_rectangle((pad, pad + 10, size - pad, size - pad + 10), radius=radius, fill=(20, 18, 16, 46))
    shadow = shadow.filter(ImageFilter.GaussianBlur(radius=max(1, int(size * 18 / 1024))))
    canvas.alpha_composite(shadow)

    # Off-white rounded-square base card
    card = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    cd = ImageDraw.Draw(card)
    card_fill = (0xF3, 0xF2, 0xEE, 255) if status == 0 else (0xFA, 0xF9, 0xF6, 255)
    cd.rounded_rectangle(
        (pad, pad, size - pad, size - pad),
        radius=radius,
        fill=card_fill,
        outline=(0xE2, 0xDF, 0xD5, 255),
        width=max(2, int(size * 5 / 1024)),
    )
    canvas.alpha_composite(card)

    tight = 0.86 if status == 4 else 0.92
    if status == 0:  # Idle: sleeping slate cat
        alpha = _render_monochrome_mask(
            size, stroke_w=3.8, tight_scale=tight, ss=2,
            head_dy=4.4, head_sx=1.02, head_sy=0.96,
            eye_mode='sleep', eye_dy=1.4, bubble=(82.0, 27.0, 2.4),
        )
        ink_rgb = (0x76, 0x7D, 0x8C)
        accent_spec = None
    elif status == 1:  # Starting: perky bounce + amber accent
        alpha = _render_monochrome_mask(
            size, stroke_w=3.8, tight_scale=tight, ss=2,
            head_dy=-2.0, head_rot=2.5, eye_dx=3.0, eye_dy=-0.4, paw_l_dy=-1.3,
        )
        ink_rgb = (0x1A, 0x1A, 0x18)
        accent_spec = (36.0, 64.0, (0xF0, 0xA0, 0x20, 255))
    elif status == 3:  # Tun: raised poise + emerald tunnel ledge pulse
        alpha = _render_monochrome_mask(
            size, stroke_w=3.8, tight_scale=tight, ss=2,
            head_dy=-1.5, ledge_gap=(43.5, 56.5),
        )
        ink_rgb = (0x1A, 0x1A, 0x18)
        accent_spec = (44.0, 56.0, (0x2B, 0x9B, 0x78, 255))
    elif status == 4:  # Guard: crouched focused cat + terracotta shield halo
        alpha = _render_monochrome_mask(
            size, stroke_w=3.9, tight_scale=tight, ss=2,
            head_dy=1.2, paw_l_dy=0.5, paw_r_dy=0.5,
            eye_mode='focus', halo=(41.5, 2.3),
        )
        ink_rgb = (0x1A, 0x1A, 0x18)
        accent_spec = (41.5, 58.5, (0xC6, 0x61, 0x3F, 255))
    elif status == 5:  # Error: tilted droopy cat + danger red accent
        alpha = _render_monochrome_mask(
            size, stroke_w=3.8, tight_scale=tight, ss=2,
            head_rot=-7.5, head_dy=1.4, ear_droop=0.75, eye_mode='cross',
        )
        ink_rgb = (0xB4, 0x34, 0x43)
        accent_spec = (35.0, 65.0, (0xE0, 0x4F, 0x5F, 255))
    else:  # 2: Proxy (default app-macos.png icon)
        alpha = _render_monochrome_mask(size, stroke_w=3.8, tight_scale=tight, ss=2)
        ink_rgb = (0x1A, 0x1A, 0x18)
        accent_spec = (41.5, 58.5, (0xC6, 0x61, 0x3F, 255))

    ink = Image.new('RGBA', (size, size), ink_rgb)
    ink.putalpha(alpha)
    canvas.alpha_composite(ink)

    if accent_spec is not None:
        x0, x1, rgba = accent_spec
        accent_layer = Image.new('RGBA', (size, size), (0, 0, 0, 0))
        _draw_ledge_segment(accent_layer, x0, x1, 68.3, 3.8, tight, rgba)
        canvas.alpha_composite(accent_layer)
    return canvas


def _macos_menu_bar_frame(status: int, frame: int) -> Image.Image:
    """Return 44x44 monochrome alpha mask for macOS template status bar icons."""
    t = frame / MACOS_TRAY_FRAMES
    tau = 2.0 * math.pi * t
    kw = dict(stroke_w=5.2, tight_scale=1.26, ss=4)

    if status == 0:  # Idle: cozy sunken sleeping kitty + bubble
        breath = 0.5 - 0.5 * math.cos(tau)
        by = 33.0 - 12.0 * (frame / MACOS_TRAY_FRAMES)
        bubble = (82.0, by, 2.2) if 1 <= frame <= 6 else None
        return _render_monochrome_mask(
            MACOS_TRAY_SIZE, **kw,
            head_dy=5.0 - 1.4 * breath,
            head_sx=1.02 - 0.02 * breath,
            head_sy=0.96 + 0.03 * breath,
            eye_mode='sleep', eye_dy=1.4, bubble=bubble,
        )
    if status == 1:  # Starting: perky bounce + scanning eyes + alternating paw tap
        bounce = abs(math.sin(tau * 2.0))
        return _render_monochrome_mask(
            MACOS_TRAY_SIZE, **kw,
            head_dy=-2.2 * bounce,
            head_rot=2.5 * math.sin(tau),
            eye_dx=3.4 * math.sin(tau),
            eye_dy=-0.5 * math.cos(tau * 2.0),
            paw_l_dy=-1.3 * max(0.0, math.sin(tau * 2.0)),
            paw_r_dy=-1.3 * max(0.0, -math.sin(tau * 2.0)),
        )
    if status == 2:  # Proxy: calm peek + ear twitch + blink
        left_ear = 0.9 if frame == 5 else 0.0
        blink = 0.16 if frame == 6 else 1.0
        breath = math.sin(tau)
        return _render_monochrome_mask(
            MACOS_TRAY_SIZE, **kw,
            head_dy=-0.7 * breath,
            left_ear_tw=left_ear,
            blink_factor=blink,
        )
    if status == 3:  # Tun: raised poise + traveling tunnel pulse gap across ledge
        pos = 18.0 + 64.0 * t
        return _render_monochrome_mask(
            MACOS_TRAY_SIZE, **kw,
            head_dy=-1.3 - 0.4 * math.sin(tau),
            blink_factor=0.18 if frame == 7 else 1.0,
            ledge_gap=(pos - 6.5, pos + 6.5),
        )
    if status == 4:  # Guard: crouched alert + pulsing outer shield halo
        pulse = 0.5 - 0.5 * math.cos(tau)
        return _render_monochrome_mask(
            MACOS_TRAY_SIZE, stroke_w=5.2, tight_scale=1.10, ss=4,
            head_dy=1.4 - 0.5 * pulse,
            paw_l_dy=0.5, paw_r_dy=0.5,
            eye_mode='focus',
            halo=(40.0 + 2.0 * pulse, 2.3),
        )
    # 5: Error: confused tilt + thick X eyes
    shake = math.sin(tau * 2.0) * (1.0 if frame < 4 else 0.25)
    return _render_monochrome_mask(
        MACOS_TRAY_SIZE, **kw,
        head_rot=-7.5 + 2.4 * shake,
        head_dy=1.4,
        ear_droop=0.75,
        eye_mode='cross',
    )


def generate_concepts_and_macos_assets(root: Path):
    concepts = root / 'resources/icon-concepts'
    icons = root / 'resources/icons'
    concepts.mkdir(parents=True, exist_ok=True)
    icons.mkdir(parents=True, exist_ok=True)

    for filename, rgb in SOLID_CONCEPTS.items():
        _render_solid_icon(1024, rgb).save(concepts / filename, optimize=True)

    _render_macos_app_icon(1024).save(icons / 'app-macos.png', optimize=True)

    dock_names = (
        (0, 'dock-idle.png'),
        (1, 'dock-starting.png'),
        (2, 'dock-proxy.png'),
        (3, 'dock-tun.png'),
        (4, 'dock-guard.png'),
        (5, 'dock-error.png'),
    )
    for status, filename in dock_names:
        _render_macos_app_icon(MACOS_DOCK_SIZE, status=status).save(icons / filename, optimize=True)

    tray_bytes = bytearray()
    overlay_bytes = bytearray()
    for visual in range(7):
        tray_img = _render_status_tray_icon(visual, TRAY_STATUS_SIZE)
        assert tray_img.size == (TRAY_STATUS_SIZE, TRAY_STATUS_SIZE)
        tray_bytes.extend(tray_img.tobytes())
        overlay_img = _render_win_overlay_icon(visual, WIN_OVERLAY_SIZE)
        assert overlay_img.size == (WIN_OVERLAY_SIZE, WIN_OVERLAY_SIZE)
        overlay_bytes.extend(overlay_img.tobytes())
    (icons / 'status-tray-rgba.bin').write_bytes(bytes(tray_bytes))
    (icons / 'win-overlay-rgba.bin').write_bytes(bytes(overlay_bytes))

    frames_bytes = bytearray()
    for status in range(6):
        for frame in range(MACOS_TRAY_FRAMES):
            mask = _macos_menu_bar_frame(status, frame)
            assert mask.size == (MACOS_TRAY_SIZE, MACOS_TRAY_SIZE)
            frames_bytes.extend(mask.tobytes())
    (icons / 'macos-tray-frames.bin').write_bytes(bytes(frames_bytes))
