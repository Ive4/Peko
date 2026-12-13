//! Windows taskbar status overlay badge and progress indicator.
use clash_client_ui::AppWindow;
use clash_desktop_shell::icons::{OVERLAY_SIZE, TrayVisual, overlay_pixels};
use slint::ComponentHandle;
use slint::winit_030::{
    WinitWindowAccessor,
    winit::raw_window_handle::{HasWindowHandle, RawWindowHandle},
};
use std::cell::RefCell;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{
    BI_BITFIELDS, BITMAPINFO, BITMAPV5HEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, HGDIOBJ,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::UI::Shell::{
    ITaskbarList3, TBPF_ERROR, TBPF_INDETERMINATE, TBPF_NOPROGRESS, TaskbarList,
};
use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, DestroyIcon, HICON, ICONINFO};
use windows::core::{PCWSTR, w};

struct OwnedGdi(HGDIOBJ);

impl Drop for OwnedGdi {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned GDI bitmap handle created by `CreateDIBSection`
            // or `CreateBitmap` and is not selected into any device context.
            let _ = unsafe { DeleteObject(self.0) };
        }
    }
}

struct OwnedIcon(HICON);

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned `HICON` created by `CreateIconIndirect`.
            let _ = unsafe { DestroyIcon(self.0) };
        }
    }
}

#[derive(Default)]
struct TaskbarState {
    list: Option<ITaskbarList3>,
    last_hwnd: usize,
    last_visual: Option<TrayVisual>,
    icons: [Option<OwnedIcon>; 7],
}

thread_local! {
    static TASKBAR: RefCell<TaskbarState> = RefCell::new(TaskbarState::default());
}

fn create_overlay_icon(rgba: &[u8]) -> Option<OwnedIcon> {
    let size = OVERLAY_SIZE as i32;
    let expected_len = (OVERLAY_SIZE as usize) * (OVERLAY_SIZE as usize) * 4;
    if rgba.len() != expected_len {
        return None;
    }
    let header = BITMAPV5HEADER {
        bV5Size: size_of::<BITMAPV5HEADER>() as u32,
        bV5Width: size,
        bV5Height: -size,
        bV5Planes: 1,
        bV5BitCount: 32,
        bV5Compression: BI_BITFIELDS,
        bV5RedMask: 0x00FF_0000,
        bV5GreenMask: 0x0000_FF00,
        bV5BlueMask: 0x0000_00FF,
        bV5AlphaMask: 0xFF00_0000,
        ..Default::default()
    };
    let mut bits: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: `header` is a valid `BITMAPV5HEADER` prefix-compatible with `BITMAPINFO`;
    // `bits` receives the pointer to the top-down 32bpp DIB section owned by `color_bmp`.
    let color_bmp = unsafe {
        CreateDIBSection(
            None,
            (&raw const header).cast::<BITMAPINFO>(),
            DIB_RGB_COLORS,
            &raw mut bits,
            None,
            0,
        )
    }
    .ok()?;
    let _color_guard = OwnedGdi(HGDIOBJ(color_bmp.0));
    if bits.is_null() {
        return None;
    }
    // SAFETY: `CreateDIBSection` succeeded and allocated `size * size * 4` bytes at `bits`,
    // aligned for `u8` and exclusively owned on this thread before `CreateIconIndirect`.
    let dst = unsafe { core::slice::from_raw_parts_mut(bits.cast::<u8>(), expected_len) };
    for (src_px, dst_px) in rgba
        .as_chunks::<4>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<4>().0.iter_mut())
    {
        dst_px[0] = src_px[2];
        dst_px[1] = src_px[1];
        dst_px[2] = src_px[0];
        dst_px[3] = src_px[3];
    }

    // SAFETY: Creates an empty 1bpp monochrome AND mask bitmap of `size x size` pixels.
    let mask_bmp = unsafe { CreateBitmap(size, size, 1, 1, None) };
    if mask_bmp.is_invalid() {
        return None;
    }
    let _mask_guard = OwnedGdi(HGDIOBJ(mask_bmp.0));

    let info = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    // SAFETY: `info` references valid live `mask_bmp` and `color_bmp` handles; `CreateIconIndirect`
    // copies both bitmaps into the returned `HICON`, and `_mask_guard`/`_color_guard` free ours.
    let hicon = unsafe { CreateIconIndirect(&raw const info) }.ok()?;
    Some(OwnedIcon(hicon))
}

fn overlay_description(visual: TrayVisual) -> PCWSTR {
    match visual {
        TrayVisual::Idle => PCWSTR::null(),
        TrayVisual::Starting => w!("Starting"),
        TrayVisual::LocalProxy => w!("Local proxy"),
        TrayVisual::SystemProxy => w!("System proxy"),
        TrayVisual::Tun => w!("TUN"),
        TrayVisual::Guard => w!("Protected"),
        TrayVisual::Error => w!("Error"),
    }
}

pub(crate) fn sync(window: &AppWindow, visual: TrayVisual) {
    let hwnd_raw = window.window().with_winit_window(|native| {
        let Ok(handle) = native.window_handle() else {
            return 0usize;
        };
        match handle.as_raw() {
            RawWindowHandle::Win32(win32) => win32.hwnd.get() as usize,
            _ => 0usize,
        }
    });
    let Some(hwnd_raw) = hwnd_raw.filter(|&raw| raw != 0) else {
        return;
    };
    TASKBAR.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.last_hwnd == hwnd_raw && state.last_visual == Some(visual) {
            return;
        }
        if state.list.is_none() {
            // SAFETY: Winit's Windows GUI thread initializes COM/OLE; creates the Shell
            // `TaskbarList` object in-process and initializes `ITaskbarList3`.
            let list: Option<ITaskbarList3> = unsafe {
                CoCreateInstance(&TaskbarList, None, CLSCTX_INPROC_SERVER)
                    .ok()
                    .and_then(|item: ITaskbarList3| item.HrInit().ok().map(|()| item))
            };
            state.list = list;
        }
        let Some(list) = state.list.clone() else {
            return;
        };
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let progress_ok = match visual {
            // SAFETY: `hwnd` is a valid live Win32 window handle owned by this GUI thread.
            TrayVisual::Starting => unsafe { list.SetProgressState(hwnd, TBPF_INDETERMINATE) },
            TrayVisual::Error => {
                // SAFETY: `hwnd` is a valid live Win32 window handle owned by this GUI thread.
                unsafe { list.SetProgressValue(hwnd, 1, 1) }
                    // SAFETY: `hwnd` is a valid live Win32 window handle owned by this GUI thread.
                    .and_then(|()| unsafe { list.SetProgressState(hwnd, TBPF_ERROR) })
            }
            // SAFETY: `hwnd` is a valid live Win32 window handle owned by this GUI thread.
            _ => unsafe { list.SetProgressState(hwnd, TBPF_NOPROGRESS) },
        };
        let overlay_ok = if visual == TrayVisual::Idle {
            // SAFETY: Passing null `HICON` and null description clears the taskbar overlay icon.
            unsafe { list.SetOverlayIcon(hwnd, HICON::default(), PCWSTR::null()) }
        } else {
            let slot = visual as usize;
            if state.icons[slot].is_none()
                && let Some(rgba) = overlay_pixels(visual)
            {
                state.icons[slot] = create_overlay_icon(rgba);
            }
            if let Some(icon) = state.icons[slot].as_ref() {
                // SAFETY: `hwnd` is a live GUI-thread window, `icon.0` is an owned valid `HICON`,
                // and `overlay_description` returns a `'static` wide string literal.
                unsafe { list.SetOverlayIcon(hwnd, icon.0, overlay_description(visual)) }
            } else {
                Ok(())
            }
        };
        if progress_ok.is_ok() && overlay_ok.is_ok() {
            state.last_hwnd = hwnd_raw;
            state.last_visual = Some(visual);
        }
    });
}

pub(crate) fn clear() {
    TASKBAR.with(|cell| {
        let mut state = cell.borrow_mut();
        state.list = None;
        state.last_hwnd = 0;
        state.last_visual = None;
        state.icons = Default::default();
    });
}
