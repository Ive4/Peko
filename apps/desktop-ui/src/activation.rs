//! Showing a recreated window must wait for its native handle, then activate it.
use crate::{repaint, view_state};
use clash_client_ui::AppWindow;
use slint::{ComponentHandle, winit_030::WinitWindowAccessor};

pub(super) async fn show(window: &AppWindow) -> Result<(), slint::PlatformError> {
    #[cfg(windows)]
    {
        // On Windows, Slint creates the hidden winit window before `show()` maps it.
        // Subclassing first prevents the initial `ShowWindow` / `SWP_FRAMECHANGED` from
        // painting classic caption buttons before `reveal` runs.
        drop(window.window().winit_window().await?);
        if crate::process::is_closing() {
            return Ok(());
        }
        let dark = window.global::<clash_client_ui::Theme>().get_dark();
        window.window().with_winit_window(|native| {
            repaint::ensure_windows_subclass(native);
            apply_window_dark_mode(native, dark);
        });
    }
    window.show()?;
    // Slint may defer native window creation until the event loop is running.
    // Do not retain the returned Arc: that would prevent hide() destroying it.
    drop(window.window().winit_window().await?);
    #[cfg(target_os = "macos")]
    let mut corner_metrics = None;
    #[cfg(target_os = "macos")]
    window.window().with_winit_window(|native| {
        eprintln!(
            "Window activation: requested={}, visible={:?}, minimized={:?}, decorated={}, size={:?}, position={:?}",
            window.window().is_visible(),
            native.is_visible(),
            native.is_minimized(),
            native.is_decorated(),
            native.inner_size(),
            native.outer_position()
        );
    });
    if !window.window().is_visible() {
        return Ok(()); // A close command overtook this pending activation.
    }
    window.window().set_minimized(false);
    view_state::ensure_reachable(window);
    #[cfg(windows)]
    let dark = window.global::<clash_client_ui::Theme>().get_dark();
    #[cfg(windows)]
    let mut corner_metrics = None;
    #[cfg(target_os = "macos")]
    let maximized = window.window().is_maximized();
    window.window().with_winit_window(|native| {
        native.set_minimized(false);
        native.set_visible(true);
        #[cfg(windows)]
        {
            corner_metrics = Some(reveal(native));
            apply_window_dark_mode(native, dark);
        }
        #[cfg(target_os = "macos")]
        {
            corner_metrics = Some(apply_window_corners(native, maximized));
        }
        native.focus_window();
    });
    #[cfg(any(windows, target_os = "macos"))]
    if let Some(metrics) = corner_metrics {
        apply_corner_metrics(window, metrics);
    }
    repaint::invalidate(window.window());
    Ok(())
}

#[cfg(any(windows, target_os = "macos", test))]
pub(super) const WINDOW_CORNER_RADIUS_LOGICAL: f32 = 22.0;

#[cfg(any(windows, target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct WindowCornerMetrics {
    pub(super) radius: f32,
    pub(super) border_width: f32,
    pub(super) clip_extent: f32,
}

#[cfg(any(windows, target_os = "macos", test))]
fn sanitized_scale(scale: f64) -> f64 {
    if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    }
}

#[cfg(any(windows, target_os = "macos", test))]
pub(super) fn corner_physical_radius(scale: f64) -> i32 {
    let scale = sanitized_scale(scale);
    ((f64::from(WINDOW_CORNER_RADIUS_LOGICAL) * scale).round() as i32).max(8)
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn macos_layer_corner_radius(scale: f64, unrounded: bool) -> Option<f64> {
    if unrounded {
        return None;
    }
    let scale = sanitized_scale(scale);
    Some(f64::from(corner_physical_radius(scale)) / scale)
}

#[cfg(any(windows, target_os = "macos", test))]
pub(super) fn corner_metrics(scale: f64, unrounded: bool) -> WindowCornerMetrics {
    if unrounded {
        return WindowCornerMetrics {
            radius: 0.0,
            border_width: 0.0,
            clip_extent: 0.0,
        };
    }
    let scale = sanitized_scale(scale);
    let radius_phys = corner_physical_radius(scale);
    // Slint software renderer truncates `border-radius` and `border-width` via `as i16`;
    // a quarter-pixel bias keeps physical values aligned with `CreateRoundRectRgn`.
    let radius = ((f64::from(radius_phys) + 0.25) / scale) as f32;
    let straight_border_phys = (1.0_f32 * (scale as f32)) as i32;
    let (border_width, clip_extent) = if straight_border_phys < 2 {
        (
            ((2.0 + 0.25) / scale) as f32,
            (f64::from(radius_phys.saturating_sub(1)) / scale) as f32,
        )
    } else {
        (0.0, 0.0)
    };
    WindowCornerMetrics {
        radius,
        border_width,
        clip_extent,
    }
}

#[cfg(any(windows, target_os = "macos"))]
pub(super) fn apply_corner_metrics(window: &AppWindow, metrics: WindowCornerMetrics) {
    if window.get_window_corner_radius().to_bits() != metrics.radius.to_bits() {
        window.set_window_corner_radius(metrics.radius);
    }
    if window.get_window_corner_border_width().to_bits() != metrics.border_width.to_bits() {
        window.set_window_corner_border_width(metrics.border_width);
    }
    if window.get_window_corner_clip_extent().to_bits() != metrics.clip_extent.to_bits() {
        window.set_window_corner_clip_extent(metrics.clip_extent);
    }
}

#[cfg(any(windows, target_os = "macos"))]
pub(super) fn sync_window_corners(window: &AppWindow) {
    #[cfg(target_os = "macos")]
    let maximized = window.window().is_maximized();
    let mut metrics = None;
    let _ = window.window().with_winit_window(|native| {
        #[cfg(windows)]
        {
            metrics = Some(apply_window_corners(native));
        }
        #[cfg(target_os = "macos")]
        {
            metrics = Some(apply_window_corners(native, maximized));
        }
    });
    if let Some(metrics) = metrics {
        apply_corner_metrics(window, metrics);
    }
}

#[cfg(any(windows, target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CornerKey {
    hwnd: usize,
    width: u32,
    height: u32,
    scale_bits: u64,
    unrounded: bool,
}

#[cfg(any(windows, target_os = "macos", test))]
#[derive(Default)]
struct CornerCache {
    corner_preference_hwnd: usize,
    applied: Option<CornerKey>,
}

#[cfg(any(windows, target_os = "macos", test))]
impl CornerCache {
    fn needs_corner_preference(&mut self, hwnd: usize) -> bool {
        if self.corner_preference_hwnd == hwnd {
            false
        } else {
            self.corner_preference_hwnd = hwnd;
            true
        }
    }

    fn needs_region(&self, key: CornerKey) -> bool {
        self.applied != Some(key)
    }

    fn record_region(&mut self, key: CornerKey) {
        self.applied = Some(key);
    }
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct DarkModeCache {
    applied: Option<(usize, bool)>,
}

#[cfg(any(windows, test))]
impl DarkModeCache {
    fn needs_update(&mut self, hwnd: usize, dark: bool) -> bool {
        if self.applied == Some((hwnd, dark)) {
            false
        } else {
            self.applied = Some((hwnd, dark));
            true
        }
    }
}

#[cfg(target_os = "macos")]
thread_local! {
    static MACOS_CORNERS: std::cell::RefCell<CornerCache> =
        std::cell::RefCell::new(CornerCache::default());
}

#[cfg(target_os = "macos")]
pub(super) fn apply_window_corners(
    native: &slint::winit_030::winit::window::Window,
    maximized: bool,
) -> WindowCornerMetrics {
    use objc2::rc::Retained;
    use objc2_app_kit::{NSColor, NSView};
    use objc2_quartz_core::CATransaction;
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

    // Borderless macOS windows rely on Slint's tracked maximize state because
    // winit's `is_maximized()` temporarily mutates style masks when queried.
    let unrounded = maximized || native.fullscreen().is_some();
    let scale = native.scale_factor();
    let metrics = corner_metrics(scale, unrounded);
    let Ok(handle) = native.window_handle() else {
        return metrics;
    };
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
        return metrics;
    };
    // SAFETY: `handle.ns_view` is a live AppKit `NSView` borrowed from `native`
    // on the main UI event-loop thread.
    let view: &NSView = unsafe { handle.ns_view.cast::<NSView>().as_ref() };
    view.setWantsLayer(true);
    let Some(ns_window) = view.window() else {
        return metrics;
    };
    let window_key = Retained::as_ptr(&ns_window) as usize;
    if MACOS_CORNERS.with(|state| state.borrow_mut().needs_corner_preference(window_key)) {
        ns_window.setOpaque(false);
        ns_window.setBackgroundColor(Some(&NSColor::clearColor()));
    }
    let size = native.inner_size();
    let key = CornerKey {
        hwnd: window_key,
        width: size.width,
        height: size.height,
        scale_bits: scale.to_bits(),
        unrounded,
    };
    let has_bounds = size.width > 0 && size.height > 0;
    if (unrounded || has_bounds) && !MACOS_CORNERS.with(|state| state.borrow().needs_region(key)) {
        return metrics;
    }
    if let Some(layer) = view.layer() {
        CATransaction::begin();
        CATransaction::setDisableActions(true);
        if let Some(radius) = macos_layer_corner_radius(scale, unrounded) {
            layer.setCornerRadius(radius);
            layer.setMasksToBounds(true);
        } else {
            layer.setCornerRadius(0.0);
            layer.setMasksToBounds(false);
        }
        CATransaction::commit();
    }
    ns_window.setHasShadow(!unrounded);
    if !unrounded && has_bounds {
        ns_window.invalidateShadow();
    }
    if unrounded || has_bounds {
        MACOS_CORNERS.with(|state| state.borrow_mut().record_region(key));
    }
    metrics
}

#[cfg(windows)]
#[derive(Default)]
struct WindowsWindowState {
    corners: CornerCache,
    dark_mode: DarkModeCache,
}

#[cfg(windows)]
thread_local! {
    static WINDOWS_STATE: std::cell::RefCell<WindowsWindowState> =
        std::cell::RefCell::new(WindowsWindowState::default());
}

#[cfg(windows)]
#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: windows_sys::Win32::Foundation::HWND,
        dwattribute: u32,
        pvattribute: *const core::ffi::c_void,
        cbattribute: u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateRoundRectRgn(
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        w: i32,
        h: i32,
    ) -> *mut core::ffi::c_void;
    fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
}

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    fn SetWindowRgn(
        hwnd: windows_sys::Win32::Foundation::HWND,
        hrgn: *mut core::ffi::c_void,
        b_redraw: i32,
    ) -> i32;
}

#[cfg(windows)]
pub(super) fn apply_window_corners(
    native: &slint::winit_030::winit::window::Window,
) -> WindowCornerMetrics {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::HWND;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DONOTROUND: u32 = 1;

    repaint::ensure_windows_subclass(native);
    let unrounded = native.is_maximized() || native.fullscreen().is_some();
    let scale = native.scale_factor();
    let metrics = corner_metrics(scale, unrounded);
    let Ok(handle) = native.window_handle() else {
        return metrics;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return metrics;
    };
    let hwnd_raw = handle.hwnd.get() as usize;
    let hwnd = hwnd_raw as HWND;
    if WINDOWS_STATE.with(|state| state.borrow_mut().corners.needs_corner_preference(hwnd_raw)) {
        let preference = DWMWCP_DONOTROUND;
        // SAFETY: `hwnd` is a live Win32 window handle borrowed from `native` on the
        // UI event-loop thread, and `preference` is a valid, aligned `u32` whose exact
        // byte size is passed as `cbattribute` for `DWMWA_WINDOW_CORNER_PREFERENCE`.
        // Unsupported OS versions ignore the hint.
        let _ = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const preference).cast(),
                core::mem::size_of::<u32>() as u32,
            )
        };
    }
    let size = native.inner_size();
    if !unrounded && (size.width == 0 || size.height == 0) {
        return metrics;
    }
    let key = CornerKey {
        hwnd: hwnd_raw,
        width: size.width,
        height: size.height,
        scale_bits: scale.to_bits(),
        unrounded,
    };
    if !WINDOWS_STATE.with(|state| state.borrow().corners.needs_region(key)) {
        return metrics;
    }
    let applied = if unrounded {
        // SAFETY: `hwnd` is live on the UI thread; passing null removes any prior window region.
        unsafe { SetWindowRgn(hwnd, core::ptr::null_mut(), 1) != 0 }
    } else {
        let diameter = corner_physical_radius(scale) * 2;
        // SAFETY: `CreateRoundRectRgn` allocates a new GDI region; on non-zero `SetWindowRgn`
        // return, Windows takes ownership of the region handle so it must not be deleted here.
        unsafe {
            let region = CreateRoundRectRgn(
                0,
                0,
                size.width.saturating_add(1) as i32,
                size.height.saturating_add(1) as i32,
                diameter,
                diameter,
            );
            if region.is_null() {
                false
            } else if SetWindowRgn(hwnd, region, 1) == 0 {
                DeleteObject(region);
                false
            } else {
                true
            }
        }
    };
    if applied {
        WINDOWS_STATE.with(|state| state.borrow_mut().corners.record_region(key));
    }
    metrics
}

/// Applies Win11 dark-mode frame hint on the native window handle.
#[cfg(windows)]
pub(super) fn apply_window_dark_mode(native: &slint::winit_030::winit::window::Window, dark: bool) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::HWND;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;

    let Ok(handle) = native.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd_raw = handle.hwnd.get() as usize;
    if !WINDOWS_STATE.with(|state| state.borrow_mut().dark_mode.needs_update(hwnd_raw, dark)) {
        return;
    }
    let hwnd = hwnd_raw as HWND;
    let dark_flag: i32 = i32::from(dark);
    // SAFETY: `hwnd` is a live Win32 window handle borrowed from `native` on the
    // UI thread; `dark_flag` is a valid aligned `i32` matching `BOOL` size for
    // `DWMWA_USE_IMMERSIVE_DARK_MODE`.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark_flag).cast(),
            core::mem::size_of::<i32>() as u32,
        )
    };
}

#[cfg(windows)]
fn reveal(native: &slint::winit_030::winit::window::Window) -> WindowCornerMetrics {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::{
        Foundation::HWND,
        UI::WindowsAndMessaging::{IsIconic, SW_RESTORE, SW_SHOW, ShowWindow},
    };
    let metrics = apply_window_corners(native);
    let Ok(handle) = native.window_handle() else {
        return metrics;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return metrics;
    };
    let hwnd = handle.hwnd.get() as HWND;
    // Slint show() is a no-op when it already considers a window visible.
    // Restore the actual Win32 window too, preserving a maximized window.
    // SAFETY: `hwnd` is a live Win32 window handle on the UI event-loop thread.
    unsafe {
        ShowWindow(
            hwnd,
            if IsIconic(hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            },
        )
    };
    metrics
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_corner_and_dark_mode_caches_deduplicate_redundant_native_updates() {
        let mut corners = CornerCache::default();
        assert!(corners.needs_corner_preference(1));
        assert!(!corners.needs_corner_preference(1));
        assert!(corners.needs_corner_preference(2));

        let key = CornerKey {
            hwnd: 1,
            width: 950,
            height: 700,
            scale_bits: 1.0_f64.to_bits(),
            unrounded: false,
        };
        assert!(corners.needs_region(key));
        corners.record_region(key);
        assert!(!corners.needs_region(key));
        assert!(corners.needs_region(CornerKey { width: 1000, ..key }));
        assert!(corners.needs_region(CornerKey {
            scale_bits: 1.25_f64.to_bits(),
            ..key
        }));
        assert!(corners.needs_region(CornerKey {
            unrounded: true,
            ..key
        }));
        assert!(corners.needs_region(CornerKey { hwnd: 2, ..key }));

        let mut dark_mode = DarkModeCache::default();
        assert!(dark_mode.needs_update(1, true));
        assert!(!dark_mode.needs_update(1, true));
        assert!(dark_mode.needs_update(1, false));
        assert!(!dark_mode.needs_update(1, false));
        assert!(dark_mode.needs_update(2, false));
    }

    #[test]
    fn corner_metrics_align_physical_radius_and_reinforce_sub_2x_dpi() {
        for scale in [1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.25, 2.5, 3.0] {
            let sf = scale as f32;
            let radius_phys = corner_physical_radius(scale);
            let metrics = corner_metrics(scale, false);

            assert_eq!(
                (metrics.radius * sf) as i16,
                radius_phys as i16,
                "truncated Slint radius mismatch at scale {scale}"
            );
            if scale < 2.0 {
                assert_eq!(
                    (metrics.border_width * sf) as i16,
                    2,
                    "truncated corner border width mismatch at scale {scale}"
                );
                assert_eq!(
                    (metrics.clip_extent * sf).round() as i32,
                    radius_phys - 1,
                    "rounded clip extent mismatch at scale {scale}"
                );
            } else {
                assert_eq!(metrics.border_width, 0.0);
                assert_eq!(metrics.clip_extent, 0.0);
            }
        }

        assert_eq!(
            corner_metrics(1.25, true),
            WindowCornerMetrics {
                radius: 0.0,
                border_width: 0.0,
                clip_extent: 0.0,
            }
        );
        for invalid_scale in [0.0, -1.5, f64::NAN, f64::INFINITY] {
            assert_eq!(
                corner_metrics(invalid_scale, false),
                corner_metrics(1.0, false)
            );
        }
    }

    #[test]
    fn macos_layer_corner_radius_tracks_scale_and_unrounded_state() {
        assert_eq!(macos_layer_corner_radius(1.0, false), Some(22.0));
        assert_eq!(macos_layer_corner_radius(2.0, false), Some(22.0));
        assert_eq!(macos_layer_corner_radius(2.0, true), None);
        assert_eq!(macos_layer_corner_radius(0.0, false), Some(22.0));
    }
}
