//! Real Win32 renderer lifecycle; no Engine, TUN, user configuration or screenshots.
#![cfg(windows)]

use peko_desktop_protocol::{self as wire, HostPacket, UiEvent, ViewState, WindowCommand};
use std::{
    io,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, RECT},
    UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, EnumWindows, GetClientRect, GetSystemMetrics, GetWindowRect,
        GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, IsZoomed,
        PostMessageW, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
        SMTO_ABORTIFHUNG, SW_HIDE, SW_SHOWMINNOACTIVE, SendMessageTimeoutW, ShowWindowAsync,
        WM_CLOSE, WM_NULL,
    },
};

struct Renderer {
    child: Child,
    input: ChildStdin,
    events: Receiver<UiEvent>,
}
impl Renderer {
    fn open(view: ViewState) -> Self {
        Self::open_with(view, true)
    }
    fn open_with(view: ViewState, view_ready: bool) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_peko-desktop-ui"))
            .arg("--desktop-renderer")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        unsafe { AllowSetForegroundWindow(child.id()) };
        let input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let (sender, events) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(Some(bytes)) = wire::read_frame(&mut output) {
                let event = wire::decode::<UiEvent>(&bytes).unwrap();
                if sender.send(event).is_err() {
                    break;
                }
            }
        });
        let mut renderer = Self {
            child,
            input,
            events,
        };
        renderer.send(HostPacket::Open {
            protocol: wire::PROTOCOL,
            version: peko_client_core::VERSION.into(),
            language: "en".into(),
            id: 1,
            size: wire::Size {
                width: 950.,
                height: 700.,
            },
            visible: true,
            hardware_acceleration: false,
            view: Some(view),
            frame: wire::Frame::default(),
            view_ready,
        });
        renderer
    }
    fn send(&mut self, packet: HostPacket) {
        wire::write_frame(&mut self.input, &wire::encode(&packet).unwrap()).unwrap();
    }
    fn command(&mut self, command: WindowCommand) {
        self.send(HostPacket::Command(command));
    }
    fn event(&self, matches: impl Fn(&UiEvent) -> bool) -> UiEvent {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("renderer did not acknowledge the window operation");
            if let UiEvent::Error(error) = &event {
                panic!("renderer error: {error}");
            }
            if matches(&event) {
                return event;
            }
        }
    }
    fn window(&mut self) -> HWND {
        let pid = self.child.id();
        let mut hwnd = std::ptr::null_mut();
        wait_until(|| {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "renderer exited prematurely"
            );
            hwnd = find_window(pid);
            !hwnd.is_null()
        });
        hwnd
    }
    fn stopped(&mut self) {
        wait_until(|| {
            self.child.try_wait().unwrap().is_some_and(|status| {
                assert!(status.success(), "renderer shutdown failed: {status}");
                true
            })
        });
    }
}
impl Drop for Renderer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[track_caller]
fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "native window operation timed out"
        );
        thread::sleep(Duration::from_millis(20));
    }
}
fn find_window(pid: u32) -> HWND {
    struct Search {
        pid: u32,
        hwnd: HWND,
    }
    unsafe extern "system" fn visit(hwnd: HWND, data: LPARAM) -> i32 {
        let search = unsafe { &mut *(data as *mut Search) };
        let mut pid = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid == search.pid {
            let mut title = [0u16; 128];
            let length = unsafe { GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32) };
            if String::from_utf16_lossy(&title[..length as usize]) == peko_client_core::WINDOW_TITLE
            {
                search.hwnd = hwnd;
                return 0;
            }
        }
        1
    }
    let mut search = Search {
        pid,
        hwnd: std::ptr::null_mut(),
    };
    unsafe { EnumWindows(Some(visit), (&mut search as *mut Search) as LPARAM) };
    search.hwnd
}
#[track_caller]
fn assert_visible_and_responsive(hwnd: HWND, maximized: bool) {
    wait_until(|| unsafe {
        IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 && (IsZoomed(hwnd) != 0) == maximized
    });
    let mut rectangle = RECT::default();
    assert_ne!(unsafe { GetWindowRect(hwnd, &mut rectangle) }, 0);
    let (left, top, width, height) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    assert!(
        rectangle.right > left
            && rectangle.left < left + width
            && rectangle.bottom > top
            && rectangle.top < top + height,
        "window is outside the desktop: {},{}, {},{}",
        rectangle.left,
        rectangle.top,
        rectangle.right,
        rectangle.bottom
    );
    let mut result = 0;
    assert_ne!(
        unsafe { SendMessageTimeoutW(hwnd, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 2000, &mut result) },
        0,
        "renderer owns a window but is not processing messages: {}",
        io::Error::last_os_error()
    );
}

#[test]
fn renderer_rejects_the_old_protocol_before_initializing_a_window() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_peko-desktop-ui"))
        .arg("--desktop-renderer")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let packet = HostPacket::Open {
        protocol: 28,
        version: peko_client_core::VERSION.into(),
        language: "en".into(),
        id: 1,
        size: wire::Size {
            width: 950.,
            height: 700.,
        },
        visible: false,
        hardware_acceleration: false,
        view: None,
        frame: wire::Frame::default(),
        view_ready: false,
    };
    let mut input = child.stdin.take().unwrap();
    wire::write_frame(&mut input, &wire::encode(&packet).unwrap()).unwrap();
    drop(input);
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("renderer did not reject the old protocol before initialization");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("界面与后台版本不一致"));
}

#[test]
fn recreated_renderer_is_reachable_and_show_restores_native_visibility_without_losing_maximize() {
    for (cycle, (position, maximized)) in
        [((40, 40), false), ((30000, 30000), false), ((40, 40), true)]
            .into_iter()
            .enumerate()
    {
        let started = Instant::now();
        let mut renderer = Renderer::open(ViewState {
            position: Some(position),
            maximized,
            ..Default::default()
        });
        let UiEvent::Opened { metrics, .. } =
            renderer.event(|event| matches!(event, UiEvent::Opened { .. }))
        else {
            unreachable!()
        };
        eprintln!("renderer cycle {cycle}: initialized {metrics:?}");
        assert!(metrics.size.width >= 800. && metrics.size.height >= 450.);
        let hwnd = renderer.window();
        assert_visible_and_responsive(hwnd, maximized);
        // Show must repair the actual native state even when Slint still
        // considers the window visible. This is also the fresh-window path.
        unsafe { ShowWindowAsync(hwnd, SW_SHOWMINNOACTIVE) };
        wait_until(|| unsafe { IsIconic(hwnd) != 0 });
        let mut client = RECT::default();
        assert_ne!(unsafe { GetClientRect(hwnd, &mut client) }, 0);
        assert_eq!(
            (client.right - client.left, client.bottom - client.top),
            (0, 0),
            "minimized frameless window must keep a 0x0 client area"
        );
        eprintln!("renderer cycle {cycle}: restore minimized window");
        renderer.command(WindowCommand::Show);
        assert_visible_and_responsive(hwnd, maximized);
        unsafe { ShowWindowAsync(hwnd, SW_HIDE) };
        wait_until(|| unsafe { IsWindowVisible(hwnd) == 0 });
        eprintln!("renderer cycle {cycle}: restore hidden window");
        renderer.command(WindowCommand::Show);
        assert_visible_and_responsive(hwnd, maximized);
        assert_ne!(unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) }, 0);
        renderer.event(|event| matches!(event, UiEvent::Close(_)));
        renderer.command(WindowCommand::Destroy);
        renderer.stopped();
        eprintln!(
            "renderer close/reopen cycle {cycle}: {:?}",
            started.elapsed()
        );
    }
}

#[test]
fn minimizing_keeps_zero_client_rect_and_reopen_preserves_sidebar_state() {
    for sidebar_collapsed in [false, true] {
        let mut renderer = Renderer::open_with(
            ViewState {
                position: Some((40, 40)),
                sidebar_collapsed,
                ..Default::default()
            },
            false,
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut opened = false;
        let mut saw_geometry = false;
        while !(opened && saw_geometry) {
            let event = renderer
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("renderer did not report initial opened and geometry events");
            match event {
                UiEvent::Error(error) => panic!("renderer error: {error}"),
                UiEvent::Opened { .. } => opened = true,
                UiEvent::Geometry { view, .. } => {
                    assert_eq!(view.sidebar_collapsed, sidebar_collapsed);
                    saw_geometry = true;
                }
                _ => {}
            }
        }
        let hwnd = renderer.window();
        assert_visible_and_responsive(hwnd, false);
        unsafe { ShowWindowAsync(hwnd, SW_SHOWMINNOACTIVE) };
        wait_until(|| unsafe { IsIconic(hwnd) != 0 });
        let mut client = RECT::default();
        assert_ne!(unsafe { GetClientRect(hwnd, &mut client) }, 0);
        assert_eq!(
            (client.right - client.left, client.bottom - client.top),
            (0, 0),
            "minimized frameless window must keep a 0x0 client area"
        );
        renderer.command(WindowCommand::Show);
        assert_visible_and_responsive(hwnd, false);
        assert_ne!(unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) }, 0);
        let UiEvent::Close(closed_view) =
            renderer.event(|event| matches!(event, UiEvent::Close(_)))
        else {
            unreachable!()
        };
        assert_eq!(closed_view.sidebar_collapsed, sidebar_collapsed);
        renderer.command(WindowCommand::Destroy);
        renderer.stopped();
    }
}

#[test]
fn frameless_window_suppresses_native_caption_paint_across_transitions() {
    use windows::Win32::{
        Foundation::HWND as WinHwnd,
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap,
            CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDIBits, GetWindowDC,
            RDW_FRAME, RDW_INVALIDATE, RedrawWindow, ReleaseDC, SRCCOPY, SelectObject,
        },
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_TOP, SW_MINIMIZE, SW_RESTORE, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SendMessageW,
        SetWindowPos, SetWindowTextW, ShowWindow, WM_NCACTIVATE, WM_NCMOUSEMOVE, WM_NCPAINT,
        WM_SETICON, WM_SYSCOMMAND,
    };

    fn assert_no_native_caption_strip(hwnd: HWND, phase: &str) {
        let mut rect = RECT::default();
        assert_ne!(unsafe { GetWindowRect(hwnd, &mut rect) }, 0);
        let width = rect.right - rect.left;
        let sample_w = 200;
        let sample_h = 45;
        let start_x = (width - 210).max(0);
        let win_hwnd = WinHwnd(hwnd);
        let hdc = unsafe { GetWindowDC(Some(win_hwnd)) };
        assert!(!hdc.is_invalid());
        let mem_dc = unsafe { CreateCompatibleDC(Some(hdc)) };
        let bmp = unsafe { CreateCompatibleBitmap(hdc, sample_w, sample_h) };
        let old = unsafe { SelectObject(mem_dc, bmp.into()) };
        let _ = unsafe {
            BitBlt(
                mem_dc,
                0,
                0,
                sample_w,
                sample_h,
                Some(hdc),
                start_x,
                0,
                SRCCOPY,
            )
        };
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: sample_w,
                biHeight: -sample_h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut pixels = vec![0u8; (sample_w * sample_h * 4) as usize];
        unsafe {
            GetDIBits(
                mem_dc,
                bmp,
                0,
                sample_h as u32,
                Some(pixels.as_mut_ptr().cast()),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem_dc);
            ReleaseDC(Some(win_hwnd), hdc);
        }
        let mut bright = Vec::new();
        for y in 0..sample_h {
            for x in 0..sample_w {
                let idx = ((y * sample_w + x) * 4) as usize;
                let b = pixels[idx];
                let g = pixels[idx + 1];
                let r = pixels[idx + 2];
                if r > 80 || g > 80 || b > 80 {
                    bright.push((start_x + x, y, r, g, b));
                }
            }
        }
        assert!(
            bright.is_empty(),
            "native caption strip painted during {phase}: count={}, sample={:?}",
            bright.len(),
            &bright[..bright.len().min(8)]
        );
    }

    let frame = wire::Frame {
        appearance: 0,
        dark: true,
        ..Default::default()
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_peko-desktop-ui"))
        .arg("--desktop-renderer")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    unsafe { AllowSetForegroundWindow(child.id()) };
    let input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let (sender, events) = mpsc::channel();
    thread::spawn(move || {
        while let Ok(Some(bytes)) = wire::read_frame(&mut output) {
            let event = wire::decode::<UiEvent>(&bytes).unwrap();
            if sender.send(event).is_err() {
                break;
            }
        }
    });
    let mut renderer = Renderer {
        child,
        input,
        events,
    };
    renderer.send(HostPacket::Open {
        protocol: wire::PROTOCOL,
        version: peko_client_core::VERSION.into(),
        language: "en".into(),
        id: 1,
        size: wire::Size {
            width: 950.,
            height: 700.,
        },
        visible: true,
        hardware_acceleration: false,
        view: Some(ViewState {
            position: Some((60, 60)),
            ..Default::default()
        }),
        frame,
        view_ready: true,
    });
    renderer.event(|event| matches!(event, UiEvent::Opened { .. }));
    let hwnd = renderer.window();
    assert_visible_and_responsive(hwnd, false);
    thread::sleep(Duration::from_millis(150));
    assert_no_native_caption_strip(hwnd, "initial open");

    unsafe {
        SendMessageW(hwnd, 0x00AE, 0x001D, 0);
        assert_no_native_caption_strip(hwnd, "WM_NCUAHDRAWCAPTION");
        SendMessageW(hwnd, 0x00AF, 0, 0);
        assert_no_native_caption_strip(hwnd, "WM_NCUAHDRAWFRAME");
        SendMessageW(hwnd, WM_NCPAINT, 1, 0);
        assert_no_native_caption_strip(hwnd, "WM_NCPAINT");
        SendMessageW(hwnd, WM_NCACTIVATE, 0, 0);
        assert_no_native_caption_strip(hwnd, "WM_NCACTIVATE");
        for (hit, label) in [(8, "HTMINBUTTON"), (9, "HTMAXBUTTON"), (20, "HTCLOSE")] {
            SendMessageW(hwnd, WM_NCMOUSEMOVE, hit, 0);
            assert_no_native_caption_strip(hwnd, label);
        }
        let title: Vec<u16> = "Peko\0".encode_utf16().collect();
        SetWindowTextW(hwnd, title.as_ptr());
        assert_no_native_caption_strip(hwnd, "SetWindowTextW same");
        let title2: Vec<u16> = "Peko!\0".encode_utf16().collect();
        SetWindowTextW(hwnd, title2.as_ptr());
        assert_no_native_caption_strip(hwnd, "SetWindowTextW diff");
        SendMessageW(hwnd, WM_SETICON, 0, 0);
        assert_no_native_caption_strip(hwnd, "WM_SETICON");
        SetWindowPos(
            hwnd,
            HWND_TOP,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED,
        );
        assert_no_native_caption_strip(hwnd, "SWP_FRAMECHANGED");
        let _ = RedrawWindow(Some(WinHwnd(hwnd)), None, None, RDW_FRAME | RDW_INVALIDATE);
        assert_no_native_caption_strip(hwnd, "RDW_FRAME");
        SendMessageW(hwnd, 0x031A, 0, 0);
        assert_no_native_caption_strip(hwnd, "WM_THEMECHANGED");
        SendMessageW(hwnd, 0x00A2, 2, 0);
        assert_no_native_caption_strip(hwnd, "WM_NCLBUTTONUP");
        SendMessageW(hwnd, 0x0088, 0, 0);
        assert_no_native_caption_strip(hwnd, "WM_SYNCPAINT");

        SendMessageW(hwnd, WM_SYSCOMMAND, 0xF030, 0);
        wait_until(|| IsZoomed(hwnd) != 0);
        thread::sleep(Duration::from_millis(100));
        assert_no_native_caption_strip(hwnd, "SC_MAXIMIZE");

        SendMessageW(hwnd, WM_SYSCOMMAND, 0xF120, 0);
        wait_until(|| IsZoomed(hwnd) == 0);
        thread::sleep(Duration::from_millis(100));
        assert_no_native_caption_strip(hwnd, "SC_RESTORE");

        ShowWindow(hwnd, SW_MINIMIZE);
        wait_until(|| IsIconic(hwnd) != 0);
        ShowWindow(hwnd, SW_RESTORE);
        wait_until(|| IsIconic(hwnd) == 0);
        thread::sleep(Duration::from_millis(100));
        assert_no_native_caption_strip(hwnd, "SW_MINIMIZE -> SW_RESTORE");
    }

    renderer.command(WindowCommand::Maximize(true));
    assert_visible_and_responsive(hwnd, true);
    thread::sleep(Duration::from_millis(100));
    assert_no_native_caption_strip(hwnd, "WindowCommand::Maximize(true)");

    renderer.command(WindowCommand::Maximize(false));
    assert_visible_and_responsive(hwnd, false);
    thread::sleep(Duration::from_millis(100));
    assert_no_native_caption_strip(hwnd, "WindowCommand::Maximize(false)");

    unsafe { ShowWindowAsync(hwnd, SW_SHOWMINNOACTIVE) };
    wait_until(|| unsafe { IsIconic(hwnd) != 0 });
    renderer.command(WindowCommand::Show);
    assert_visible_and_responsive(hwnd, false);
    thread::sleep(Duration::from_millis(100));
    assert_no_native_caption_strip(hwnd, "Show after minimize");

    renderer.command(WindowCommand::Maximize(true));
    assert_visible_and_responsive(hwnd, true);
    thread::sleep(Duration::from_millis(100));
    assert_no_native_caption_strip(hwnd, "Maximize after Show");

    renderer.command(WindowCommand::Destroy);
    renderer.stopped();
}
