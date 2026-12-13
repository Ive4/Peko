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
}
