//! Shared artwork for the sidebar, native window, and tray.

use std::time::{Duration, Instant};

pub const SIZE: u32 = 128;
pub const TRAY_STATUS_SIZE: u32 = 64;
pub const OVERLAY_SIZE: u32 = 16;
pub const MACOS_TRAY_SIZE: u32 = 44;
pub const MACOS_TRAY_FRAMES: usize = 8;

const APP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/app.rgba"
));
const SYSTEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/system.rgba"
));
const TUN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/tun.rgba"
));
const STATUS_TRAY_RGBA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/status-tray-rgba.bin"
));
const WIN_OVERLAY_RGBA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/win-overlay-rgba.bin"
));
const MACOS_TRAY_ALPHA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/macos-tray-frames.bin"
));
const DOCK_IDLE_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/dock-idle.png"
));
const DOCK_STARTING_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/dock-starting.png"
));
const DOCK_PROXY_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/dock-proxy.png"
));
const DOCK_TUN_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/dock-tun.png"
));
const DOCK_GUARD_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/dock-guard.png"
));
const DOCK_ERROR_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/dock-error.png"
));

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    App,
    SystemProxy,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Idle = 0,
    Starting = 1,
    Proxy = 2,
    Tun = 3,
    Guard = 4,
    Error = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisual {
    Idle = 0,
    Starting = 1,
    LocalProxy = 2,
    SystemProxy = 3,
    Tun = 4,
    Guard = 5,
    Error = 6,
}

pub fn pixels(kind: Kind) -> &'static [u8] {
    match kind {
        Kind::App => APP,
        Kind::SystemProxy => SYSTEM,
        Kind::Tun => TUN,
    }
}

pub fn tray_kind(system_proxy: bool, tun: bool) -> Kind {
    if tun {
        Kind::Tun
    } else if system_proxy {
        Kind::SystemProxy
    } else {
        Kind::App
    }
}

pub fn status_from_state(
    running: bool,
    starting: bool,
    reloading: bool,
    tun: bool,
    protected: bool,
    error: bool,
) -> Status {
    if starting || reloading {
        Status::Starting
    } else if error {
        Status::Error
    } else if protected {
        Status::Guard
    } else if !running {
        Status::Idle
    } else if tun {
        Status::Tun
    } else {
        Status::Proxy
    }
}

#[allow(clippy::too_many_arguments)]
pub fn tray_visual_from_state(
    running: bool,
    starting: bool,
    reloading: bool,
    system_proxy: bool,
    tun: bool,
    pac: bool,
    protected: bool,
    error: bool,
) -> TrayVisual {
    if starting || reloading {
        TrayVisual::Starting
    } else if error {
        TrayVisual::Error
    } else if protected {
        TrayVisual::Guard
    } else if !running {
        TrayVisual::Idle
    } else if tun {
        TrayVisual::Tun
    } else if system_proxy || pac {
        TrayVisual::SystemProxy
    } else {
        TrayVisual::LocalProxy
    }
}

pub fn status_tray_pixels(visual: TrayVisual) -> &'static [u8] {
    let stride = (TRAY_STATUS_SIZE as usize) * (TRAY_STATUS_SIZE as usize) * 4;
    let offset = (visual as usize) * stride;
    &STATUS_TRAY_RGBA[offset..offset + stride]
}

pub fn overlay_pixels(visual: TrayVisual) -> Option<&'static [u8]> {
    if visual == TrayVisual::Idle {
        return None;
    }
    let stride = (OVERLAY_SIZE as usize) * (OVERLAY_SIZE as usize) * 4;
    let offset = (visual as usize) * stride;
    Some(&WIN_OVERLAY_RGBA[offset..offset + stride])
}

pub fn macos_dock_png(status: Status) -> &'static [u8] {
    match status {
        Status::Idle => DOCK_IDLE_PNG,
        Status::Starting => DOCK_STARTING_PNG,
        Status::Proxy => DOCK_PROXY_PNG,
        Status::Tun => DOCK_TUN_PNG,
        Status::Guard => DOCK_GUARD_PNG,
        Status::Error => DOCK_ERROR_PNG,
    }
}

pub fn macos_frame_interval(status: Status) -> Duration {
    match status {
        Status::Idle => Duration::from_millis(420),
        Status::Starting => Duration::from_millis(160),
        Status::Proxy => Duration::from_millis(240),
        Status::Tun => Duration::from_millis(180),
        Status::Guard => Duration::from_millis(260),
        Status::Error => Duration::from_millis(200),
    }
}

pub fn macos_frame_rgba(status: Status, frame: usize) -> Vec<u8> {
    let stride = (MACOS_TRAY_SIZE as usize) * (MACOS_TRAY_SIZE as usize);
    let slot = (status as usize) * MACOS_TRAY_FRAMES + (frame % MACOS_TRAY_FRAMES);
    let offset = slot * stride;
    let alpha = &MACOS_TRAY_ALPHA[offset..offset + stride];
    let mut rgba = Vec::with_capacity(stride * 4);
    for &a in alpha {
        rgba.extend_from_slice(&[0, 0, 0, a]);
    }
    rgba
}

pub struct MacTrayAnimator {
    status: Status,
    frame: usize,
    last_step: Instant,
}

impl MacTrayAnimator {
    pub fn new(status: Status, now: Instant) -> Self {
        Self {
            status,
            frame: 0,
            last_step: now,
        }
    }

    pub fn sync(&mut self, status: Status, now: Instant) -> Option<(Status, usize)> {
        if self.status != status {
            self.status = status;
            self.frame = 0;
            self.last_step = now;
            Some((self.status, self.frame))
        } else {
            None
        }
    }

    pub fn current(&self) -> (Status, usize) {
        (self.status, self.frame)
    }

    pub fn poll(&mut self, now: Instant) -> Option<(Status, usize)> {
        if now.duration_since(self.last_step) >= macos_frame_interval(self.status) {
            self.frame = (self.frame + 1) % MACOS_TRAY_FRAMES;
            self.last_step = now;
            Some((self.status, self.frame))
        } else {
            None
        }
    }
}

pub fn format_compact_speed(bytes_per_sec: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes_per_sec < 1024 {
        format!("{bytes_per_sec} B/s")
    } else if (bytes_per_sec as f64) < MIB {
        let kb = bytes_per_sec as f64 / KIB;
        if kb < 10.0 {
            format!("{kb:.1} K/s")
        } else {
            format!("{kb:.0} K/s")
        }
    } else if (bytes_per_sec as f64) < GIB {
        let mb = bytes_per_sec as f64 / MIB;
        if mb < 100.0 {
            format!("{mb:.1} M/s")
        } else {
            format!("{mb:.0} M/s")
        }
    } else {
        let gb = bytes_per_sec as f64 / GIB;
        if gb < 100.0 {
            format!("{gb:.1} G/s")
        } else {
            format!("{gb:.0} G/s")
        }
    }
}

const SPEED_GLYPH_H: usize = 15;
const SPEED_BLOCK_W: usize = 92;
const SPEED_ARROW_W: usize = 10;
const SPEED_GAP_W: usize = 2;

fn glyph_width(ch: char) -> usize {
    match ch {
        '↑' | '↓' => SPEED_ARROW_W,
        'M' => 11,
        '0'..='9' | 'B' | 'K' | 'G' | 'T' => 9,
        's' => 8,
        '/' => 7,
        '.' | ' ' => 4,
        _ => 6,
    }
}

struct AlphaCanvas<'a> {
    buf: &'a mut [u8],
    w: usize,
    h: usize,
}

impl AlphaCanvas<'_> {
    fn fill_rect(&mut self, x0: usize, y0: usize, w: usize, h: usize, alpha: u8) {
        for y in y0..y0.saturating_add(h).min(self.h) {
            let row = y * self.w;
            for x in x0..x0.saturating_add(w).min(self.w) {
                let slot = &mut self.buf[row + x];
                if alpha > *slot {
                    *slot = alpha;
                }
            }
        }
    }

    fn put_px(&mut self, x: usize, y: usize, alpha: u8) {
        if x < self.w && y < self.h {
            let slot = &mut self.buf[y * self.w + x];
            if alpha > *slot {
                *slot = alpha;
            }
        }
    }

    fn draw_glyph(&mut self, gx: usize, gy: usize, ch: char) {
        let solid = 255u8;
        let soft = 140u8;
        match ch {
            '↑' => {
                self.fill_rect(gx + 4, gy + 1, 2, 13, solid);
                self.fill_rect(gx + 3, gy + 2, 4, 2, solid);
                self.fill_rect(gx + 2, gy + 4, 2, 2, solid);
                self.fill_rect(gx + 6, gy + 4, 2, 2, solid);
                self.put_px(gx + 1, gy + 5, soft);
                self.put_px(gx + 8, gy + 5, soft);
            }
            '↓' => {
                self.fill_rect(gx + 4, gy + 1, 2, 13, solid);
                self.fill_rect(gx + 3, gy + 11, 4, 2, solid);
                self.fill_rect(gx + 2, gy + 9, 2, 2, solid);
                self.fill_rect(gx + 6, gy + 9, 2, 2, solid);
                self.put_px(gx + 1, gy + 9, soft);
                self.put_px(gx + 8, gy + 9, soft);
            }
            '0' => {
                self.fill_rect(gx + 2, gy, 5, 2, solid);
                self.fill_rect(gx + 2, gy + 13, 5, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 11, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 11, solid);
                self.put_px(gx + 1, gy + 1, soft);
                self.put_px(gx + 7, gy + 1, soft);
                self.put_px(gx + 1, gy + 13, soft);
                self.put_px(gx + 7, gy + 13, soft);
            }
            '1' => {
                self.fill_rect(gx + 4, gy, 2, 13, solid);
                self.fill_rect(gx + 2, gy + 2, 2, 2, solid);
                self.fill_rect(gx + 1, gy + 13, 7, 2, solid);
            }
            '2' => {
                self.fill_rect(gx + 1, gy, 6, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 2, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 4, solid);
                self.fill_rect(gx + 2, gy + 6, 5, 2, solid);
                self.fill_rect(gx, gy + 8, 2, 5, solid);
                self.fill_rect(gx, gy + 13, 9, 2, solid);
            }
            '3' => {
                self.fill_rect(gx + 1, gy, 6, 2, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 4, solid);
                self.fill_rect(gx + 2, gy + 6, 5, 2, solid);
                self.fill_rect(gx + 7, gy + 8, 2, 5, solid);
                self.fill_rect(gx + 1, gy + 13, 6, 2, solid);
                self.put_px(gx + 7, gy + 1, soft);
                self.put_px(gx + 7, gy + 13, soft);
            }
            '4' => {
                self.fill_rect(gx + 6, gy, 2, 15, solid);
                self.fill_rect(gx, gy + 9, 9, 2, solid);
                self.fill_rect(gx + 4, gy + 1, 2, 2, solid);
                self.fill_rect(gx + 3, gy + 3, 2, 2, solid);
                self.fill_rect(gx + 1, gy + 5, 2, 4, solid);
            }
            '5' => {
                self.fill_rect(gx, gy, 9, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 4, solid);
                self.fill_rect(gx, gy + 6, 7, 2, solid);
                self.fill_rect(gx + 7, gy + 8, 2, 5, solid);
                self.fill_rect(gx, gy + 13, 7, 2, solid);
                self.put_px(gx + 7, gy + 7, soft);
                self.put_px(gx + 7, gy + 13, soft);
            }
            '6' => {
                self.fill_rect(gx + 2, gy, 6, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 11, solid);
                self.fill_rect(gx + 2, gy + 6, 5, 2, solid);
                self.fill_rect(gx + 7, gy + 8, 2, 5, solid);
                self.fill_rect(gx + 2, gy + 13, 5, 2, solid);
                self.put_px(gx + 1, gy + 1, soft);
                self.put_px(gx + 7, gy + 13, soft);
            }
            '7' => {
                self.fill_rect(gx, gy, 9, 2, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 3, solid);
                self.fill_rect(gx + 5, gy + 5, 2, 3, solid);
                self.fill_rect(gx + 3, gy + 8, 2, 7, solid);
            }
            '8' => {
                self.fill_rect(gx + 2, gy, 5, 2, solid);
                self.fill_rect(gx + 2, gy + 6, 5, 2, solid);
                self.fill_rect(gx + 2, gy + 13, 5, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 4, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 4, solid);
                self.fill_rect(gx, gy + 8, 2, 5, solid);
                self.fill_rect(gx + 7, gy + 8, 2, 5, solid);
            }
            '9' => {
                self.fill_rect(gx + 2, gy, 5, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 4, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 11, solid);
                self.fill_rect(gx + 2, gy + 6, 5, 2, solid);
                self.fill_rect(gx + 1, gy + 13, 6, 2, solid);
                self.put_px(gx + 7, gy + 13, soft);
            }
            '.' => {
                self.fill_rect(gx + 1, gy + 13, 2, 2, solid);
            }
            '/' => {
                for step in 0..13usize {
                    let px = gx + (12 - step) * 5 / 12;
                    let py = gy + 1 + step;
                    self.fill_rect(px, py, 2, 1, solid);
                }
            }
            'B' => {
                self.fill_rect(gx, gy, 2, 15, solid);
                self.fill_rect(gx + 2, gy, 5, 2, solid);
                self.fill_rect(gx + 2, gy + 6, 5, 2, solid);
                self.fill_rect(gx + 2, gy + 13, 5, 2, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 4, solid);
                self.fill_rect(gx + 7, gy + 8, 2, 5, solid);
            }
            'K' => {
                self.fill_rect(gx, gy, 2, 15, solid);
                self.fill_rect(gx + 6, gy, 2, 3, solid);
                self.fill_rect(gx + 4, gy + 3, 2, 3, solid);
                self.fill_rect(gx + 2, gy + 6, 2, 3, solid);
                self.fill_rect(gx + 4, gy + 9, 2, 3, solid);
                self.fill_rect(gx + 6, gy + 12, 2, 3, solid);
            }
            'M' => {
                self.fill_rect(gx, gy, 2, 15, solid);
                self.fill_rect(gx + 9, gy, 2, 15, solid);
                self.fill_rect(gx + 2, gy + 2, 2, 3, solid);
                self.fill_rect(gx + 7, gy + 2, 2, 3, solid);
                self.fill_rect(gx + 4, gy + 5, 3, 4, solid);
            }
            'G' => {
                self.fill_rect(gx + 2, gy, 6, 2, solid);
                self.fill_rect(gx, gy + 2, 2, 11, solid);
                self.fill_rect(gx + 2, gy + 13, 5, 2, solid);
                self.fill_rect(gx + 7, gy + 7, 2, 8, solid);
                self.fill_rect(gx + 5, gy + 7, 4, 2, solid);
            }
            'T' => {
                self.fill_rect(gx, gy, 9, 2, solid);
                self.fill_rect(gx + 3, gy + 2, 3, 13, solid);
            }
            's' => {
                self.fill_rect(gx + 1, gy + 4, 6, 2, solid);
                self.fill_rect(gx, gy + 6, 2, 2, solid);
                self.fill_rect(gx + 1, gy + 8, 6, 2, solid);
                self.fill_rect(gx + 6, gy + 10, 2, 3, solid);
                self.fill_rect(gx + 1, gy + 13, 6, 2, solid);
            }
            _ => {}
        }
    }

    fn draw_speed_row(&mut self, block_x: usize, row_y: usize, arrow: char, rate: &str) {
        self.draw_glyph(block_x, row_y, arrow);
        let text_w: usize = rate
            .chars()
            .enumerate()
            .map(|(i, c)| glyph_width(c) + if i > 0 { SPEED_GAP_W } else { 0 })
            .sum();
        let area_left = block_x + SPEED_ARROW_W + 4;
        let area_right = block_x + SPEED_BLOCK_W;
        let mut cursor_x = area_right.saturating_sub(text_w).max(area_left);
        for ch in rate.chars() {
            self.draw_glyph(cursor_x, row_y, ch);
            cursor_x += glyph_width(ch) + SPEED_GAP_W;
        }
    }
}

/// Renders a 2x Retina template image (height 44px, alpha-masked black `[0, 0, 0, alpha]`)
/// showing stacked upload (`↑`) and download (`↓`) speeds, optionally paired with the
/// animated Peko cat icon on the left.
pub fn macos_speed_rgba(
    up: u64,
    down: u64,
    icon_frame: Option<(Status, usize)>,
) -> (Vec<u8>, u32, u32) {
    let h = MACOS_TRAY_SIZE as usize;
    let (w, block_x) = if icon_frame.is_some() {
        (44 + 6 + SPEED_BLOCK_W + 4, 44 + 6)
    } else {
        (4 + SPEED_BLOCK_W + 4, 4)
    };
    let mut alpha_buf = vec![0u8; w * h];

    if let Some((status, frame)) = icon_frame {
        let icon_size = MACOS_TRAY_SIZE as usize;
        let stride = icon_size * icon_size;
        let slot = (status as usize) * MACOS_TRAY_FRAMES + (frame % MACOS_TRAY_FRAMES);
        let icon_alpha = &MACOS_TRAY_ALPHA[slot * stride..(slot + 1) * stride];
        for y in 0..icon_size {
            let src_row = &icon_alpha[y * icon_size..(y + 1) * icon_size];
            let dst_row = &mut alpha_buf[y * w..y * w + icon_size];
            dst_row.copy_from_slice(src_row);
        }
    }

    let up_text = format_compact_speed(up);
    let down_text = format_compact_speed(down);
    let mut canvas = AlphaCanvas {
        buf: &mut alpha_buf,
        w,
        h,
    };
    canvas.draw_speed_row(block_x, 5, '↑', &up_text);
    canvas.draw_speed_row(block_x, 5 + SPEED_GLYPH_H + 5, '↓', &down_text);

    let mut rgba = Vec::with_capacity(w * h * 4);
    for a in alpha_buf {
        rgba.extend_from_slice(&[0, 0, 0, a]);
    }
    (rgba, w as u32, h as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn macos_tray_frames_cover_all_six_states_with_distinct_animation_frames() {
        let stride = (MACOS_TRAY_SIZE as usize) * (MACOS_TRAY_SIZE as usize);
        assert_eq!(MACOS_TRAY_ALPHA.len(), 6 * MACOS_TRAY_FRAMES * stride);
        for status in [
            Status::Idle,
            Status::Starting,
            Status::Proxy,
            Status::Tun,
            Status::Guard,
            Status::Error,
        ] {
            let mut distinct = HashSet::new();
            for frame in 0..MACOS_TRAY_FRAMES {
                let rgba = macos_frame_rgba(status, frame);
                assert_eq!(rgba.len(), stride * 4);
                assert!(rgba.iter().skip(3).step_by(4).any(|&a| a > 0));
                distinct.insert(rgba);
            }
            assert!(
                distinct.len() > 1,
                "status {status:?} must have distinct animation frames"
            );
        }
    }

    #[test]
    fn status_priority_and_animator_stepping() {
        assert_eq!(
            status_from_state(false, false, false, false, false, false),
            Status::Idle
        );
        assert_eq!(
            status_from_state(false, true, false, false, true, true),
            Status::Starting
        );
        assert_eq!(
            status_from_state(true, false, true, true, false, false),
            Status::Starting
        );
        assert_eq!(
            status_from_state(true, false, false, true, true, true),
            Status::Error
        );
        assert_eq!(
            status_from_state(true, false, false, true, true, false),
            Status::Guard
        );
        assert_eq!(
            status_from_state(true, false, false, true, false, false),
            Status::Tun
        );
        assert_eq!(
            status_from_state(true, false, false, false, false, false),
            Status::Proxy
        );

        let t0 = Instant::now();
        let mut animator = MacTrayAnimator::new(Status::Idle, t0);
        assert_eq!(animator.poll(t0 + Duration::from_millis(100)), None);
        assert_eq!(
            animator.poll(t0 + macos_frame_interval(Status::Idle)),
            Some((Status::Idle, 1))
        );
        assert_eq!(
            animator.sync(Status::Tun, t0 + Duration::from_millis(500)),
            Some((Status::Tun, 0))
        );
        assert_eq!(
            animator.sync(Status::Tun, t0 + Duration::from_millis(550)),
            None
        );
    }

    #[test]
    fn desktop_tray_taskbar_and_macos_dock_assets_cover_all_states() {
        let tray_stride = (TRAY_STATUS_SIZE as usize) * (TRAY_STATUS_SIZE as usize) * 4;
        assert_eq!(STATUS_TRAY_RGBA.len(), 7 * tray_stride);
        let overlay_stride = (OVERLAY_SIZE as usize) * (OVERLAY_SIZE as usize) * 4;
        assert_eq!(WIN_OVERLAY_RGBA.len(), 7 * overlay_stride);

        let visuals = [
            TrayVisual::Idle,
            TrayVisual::Starting,
            TrayVisual::LocalProxy,
            TrayVisual::SystemProxy,
            TrayVisual::Tun,
            TrayVisual::Guard,
            TrayVisual::Error,
        ];
        let mut distinct_tray = HashSet::new();
        let mut distinct_overlay = HashSet::new();
        for visual in visuals {
            let pixels = status_tray_pixels(visual);
            assert_eq!(pixels.len(), tray_stride);
            assert!(pixels.iter().skip(3).step_by(4).any(|&a| a > 0));
            distinct_tray.insert(pixels);

            if visual == TrayVisual::Idle {
                assert!(overlay_pixels(visual).is_none());
            } else {
                let overlay = overlay_pixels(visual).expect("active visual has overlay badge");
                assert_eq!(overlay.len(), overlay_stride);
                assert!(overlay.iter().skip(3).step_by(4).any(|&a| a > 0));
                distinct_overlay.insert(overlay);
            }
        }
        assert_eq!(distinct_tray.len(), 7);
        assert_eq!(distinct_overlay.len(), 6);

        let mut distinct_dock = HashSet::new();
        for status in [
            Status::Idle,
            Status::Starting,
            Status::Proxy,
            Status::Tun,
            Status::Guard,
            Status::Error,
        ] {
            let png = macos_dock_png(status);
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
            distinct_dock.insert(png);
        }
        assert_eq!(distinct_dock.len(), 6);

        assert_eq!(
            tray_visual_from_state(false, false, false, false, false, false, false, false),
            TrayVisual::Idle
        );
        assert_eq!(
            tray_visual_from_state(false, true, false, false, false, false, true, true),
            TrayVisual::Starting
        );
        assert_eq!(
            tray_visual_from_state(true, false, true, false, true, false, false, false),
            TrayVisual::Starting
        );
        assert_eq!(
            tray_visual_from_state(true, false, false, false, true, false, true, true),
            TrayVisual::Error
        );
        assert_eq!(
            tray_visual_from_state(true, false, false, false, true, false, true, false),
            TrayVisual::Guard
        );
        assert_eq!(
            tray_visual_from_state(true, false, false, true, true, false, false, false),
            TrayVisual::Tun
        );
        assert_eq!(
            tray_visual_from_state(true, false, false, true, false, false, false, false),
            TrayVisual::SystemProxy
        );
        assert_eq!(
            tray_visual_from_state(true, false, false, false, false, true, false, false),
            TrayVisual::SystemProxy
        );
        assert_eq!(
            tray_visual_from_state(true, false, false, false, false, false, false, false),
            TrayVisual::LocalProxy
        );
    }

    #[test]
    fn macos_speed_template_renders_two_lines_with_and_without_icon() {
        assert_eq!(format_compact_speed(0), "0 B/s");
        assert_eq!(format_compact_speed(512), "512 B/s");
        assert_eq!(format_compact_speed(1536), "1.5 K/s");
        assert_eq!(format_compact_speed(25 * 1024), "25 K/s");
        assert_eq!(format_compact_speed(12 * 1024 * 1024), "12.0 M/s");
        assert_eq!(format_compact_speed(2 * 1024 * 1024 * 1024), "2.0 G/s");

        let (with_icon, w_icon, h_icon) =
            macos_speed_rgba(1536, 12_582_912, Some((Status::Tun, 0)));
        assert_eq!(h_icon, MACOS_TRAY_SIZE);
        assert_eq!(with_icon.len(), (w_icon * h_icon * 4) as usize);

        let (no_icon, w_text, h_text) = macos_speed_rgba(1536, 12_582_912, None);
        assert_eq!(h_text, MACOS_TRAY_SIZE);
        assert!(w_icon > w_text);
        assert_eq!(no_icon.len(), (w_text * h_text * 4) as usize);

        // Both top (upload) and bottom (download) rows must contain visible pixels.
        let top_alpha = no_icon
            .as_chunks::<4>()
            .0
            .iter()
            .take((w_text as usize) * 22)
            .any(|px| px[3] > 0);
        let bottom_alpha = no_icon
            .as_chunks::<4>()
            .0
            .iter()
            .skip((w_text as usize) * 22)
            .any(|px| px[3] > 0);
        assert!(top_alpha && bottom_alpha);

        // Width remains stable across rate magnitudes so the menu bar never jitters.
        let (_, w_small, _) = macos_speed_rgba(0, 0, None);
        let (_, w_large, _) = macos_speed_rgba(999 * 1024 * 1024, 9 * 1024 * 1024 * 1024, None);
        assert_eq!(w_small, w_large);
    }
}
