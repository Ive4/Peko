use slint::{
    CloseRequestResponse, ComponentHandle, LogicalPosition, Model,
    platform::{
        Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

struct Headless(Rc<MinimalSoftwareWindow>, Rc<Cell<Duration>>);

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.0.clone())
    }

    fn duration_since_start(&self) -> Duration {
        self.1.get()
    }
}

fn frame(adapter: &MinimalSoftwareWindow, width: usize, height: usize) -> Vec<slint::Rgb8Pixel> {
    let mut pixels = vec![slint::Rgb8Pixel::default(); width * height];
    adapter.window().request_redraw();
    let _ = adapter.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, width);
    });
    pixels
}

fn maybe_dump_ppm(name: &str, width: usize, height: usize, pixels: &[slint::Rgb8Pixel]) {
    let Ok(dir) = std::env::var("COR_DUMP_TRAFFIC_PREVIEW") else {
        return;
    };
    let path = std::path::Path::new(&dir).join(format!("{name}.ppm"));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
    out.reserve(pixels.len() * 3);
    for px in pixels {
        out.push(px.r);
        out.push(px.g);
        out.push(px.b);
    }
    std::fs::write(path, out).expect("write ppm preview");
}

fn advance(clock: &Cell<Duration>, duration: Duration) {
    let deadline = clock.get() + duration;
    slint::platform::update_timers_and_animations();
    while clock.get() < deadline {
        clock.set((clock.get() + Duration::from_millis(10)).min(deadline));
        slint::platform::update_timers_and_animations();
    }
}

fn populate_sample_traffic_data(window: &peko_client_ui::AppWindow) {
    use peko_client_ui::{TrafficChipItem, TrafficDetailItem, TrafficTableRow, UiData};

    let data = window.global::<UiData>();
    data.set_page(12);
    data.set_ready(true);
    data.set_running(true);
    data.set_proxy_tun(true);
    data.set_traffic_enabled(true);
    data.set_traffic_record_apps(true);
    data.set_traffic_record_hosts(true);
    data.set_traffic_core_v2(true);
    data.set_traffic_db_size("1.4 MiB".into());
    data.set_traffic_retention_label("自动保留 62 天".into());
    data.set_traffic_dim_app(true);
    data.set_traffic_dim_group(true);
    data.set_traffic_dim_policy(true);
    data.set_traffic_dim_source(false);
    data.set_traffic_dim_host(false);
    data.set_traffic_preset(0);
    data.set_traffic_range(1);
    data.set_traffic_scope(0);
    data.set_traffic_sort(0);
    data.set_traffic_total_text("428 MiB".into());
    data.set_traffic_download_text("392 MiB".into());
    data.set_traffic_upload_text("36 MiB".into());
    data.set_traffic_proxy_text("356 MiB".into());
    data.set_traffic_direct_text("72 MiB".into());
    data.set_traffic_proxy_fraction(0.832);
    data.set_traffic_connections_text("642".into());
    data.set_traffic_live_down_text("1.24 MiB/s".into());
    data.set_traffic_live_up_text("28.6 KiB/s".into());
    data.set_traffic_others_text("其余 8 项合计 14.2 MiB · 38 次连接".into());
    data.set_traffic_page_label("第 1 / 2 页".into());
    data.set_traffic_page_prev(false);
    data.set_traffic_page_next(true);
    data.set_traffic_chips(
        Rc::new(slint::VecModel::from(vec![TrafficChipItem {
            dimension: "group".into(),
            label: "分组".into(),
            value: "AI 分组".into(),
        }]))
        .into(),
    );
    data.set_traffic_rows(
        Rc::new(slint::VecModel::from(vec![
            TrafficTableRow {
                row_id: "r1".into(),
                app: "Claude.exe".into(),
                group: "AI 分组".into(),
                group_tone: 1,
                policy: "🇺🇸 美国专线 01".into(),
                source: "主力订阅".into(),
                host: "anthropic.com".into(),
                total_text: "184 MiB".into(),
                share_text: "43.0%".into(),
                share_fraction: 0.43,
                download_text: "172 MiB".into(),
                upload_text: "12 MiB".into(),
                connections_text: "124".into(),
                selected: true,
            },
            TrafficTableRow {
                row_id: "r2".into(),
                app: "chrome.exe".into(),
                group: "Proxy → 自动选择".into(),
                group_tone: 1,
                policy: "🇭🇰 香港 02".into(),
                source: "主力订阅".into(),
                host: "github.com".into(),
                total_text: "126 MiB".into(),
                share_text: "29.4%".into(),
                share_fraction: 0.294,
                download_text: "118 MiB".into(),
                upload_text: "8.2 MiB".into(),
                connections_text: "184".into(),
                selected: false,
            },
            TrafficTableRow {
                row_id: "r3".into(),
                app: "WeChat.exe".into(),
                group: "DIRECT".into(),
                group_tone: 2,
                policy: "DIRECT".into(),
                source: "直连 / 系统".into(),
                host: "qq.com".into(),
                total_text: "72 MiB".into(),
                share_text: "16.8%".into(),
                share_fraction: 0.168,
                download_text: "64 MiB".into(),
                upload_text: "8.0 MiB".into(),
                connections_text: "218".into(),
                selected: false,
            },
            TrafficTableRow {
                row_id: "r4".into(),
                app: "Code.exe".into(),
                group: "Proxy → 自动选择".into(),
                group_tone: 1,
                policy: "🇯🇵 日本 01".into(),
                source: "备用订阅".into(),
                host: "visualstudio.com".into(),
                total_text: "31.8 MiB".into(),
                share_text: "7.4%".into(),
                share_fraction: 0.074,
                download_text: "28.4 MiB".into(),
                upload_text: "3.4 MiB".into(),
                connections_text: "78".into(),
                selected: false,
            },
        ]))
        .into(),
    );
    data.set_modal_title("流量聚合详情".into());
    data.set_traffic_detail_app("Claude.exe".into());
    data.set_traffic_detail_app_raw("Claude.exe".into());
    data.set_traffic_detail_group("AI 分组".into());
    data.set_traffic_detail_group_raw("AI 分组".into());
    data.set_traffic_detail_policy("🇺🇸 美国专线 01".into());
    data.set_traffic_detail_policy_raw("🇺🇸 美国专线 01".into());
    data.set_traffic_detail_source("主力订阅".into());
    data.set_traffic_detail_source_raw("sub-main".into());
    data.set_traffic_detail_total("184 MiB".into());
    data.set_traffic_detail_download("172 MiB".into());
    data.set_traffic_detail_upload("12 MiB".into());
    data.set_traffic_detail_share("43.0%".into());
    data.set_traffic_detail_down_fraction(0.935);
    data.set_traffic_detail_verdict("代理 / 直连".into());
    data.set_traffic_detail_verdict_tone(2);
    data.set_traffic_detail_proxy("152 MiB".into());
    data.set_traffic_detail_direct("32 MiB".into());
    data.set_traffic_detail_proxy_fraction(0.826);
    data.set_traffic_detail_connections("124 次".into());
    data.set_traffic_detail_rule_visible(true);
    data.set_traffic_detail_rule_writable(true);
    data.set_traffic_detail_rule_can_save(true);
    data.set_traffic_detail_rule_scope("主力订阅".into());
    data.set_traffic_detail_rule_current("当前规则：仅按进程名 → 策略组: AI 分组".into());
    data.set_traffic_detail_rule_context("1".into());
    data.set_traffic_detail_rule_targets(
        Rc::new(slint::VecModel::from(vec![
            "跟随订阅规则".into(),
            "直连 (DIRECT)".into(),
            "拦截 (REJECT)".into(),
            "策略组: AI 分组".into(),
        ]))
        .into(),
    );
    data.set_traffic_detail_rule_selected_index(3);
    data.set_traffic_detail_rule_target_label("策略组: AI 分组".into());
    data.set_traffic_detail_primary_title("关联网站（Top 5）".into());
    data.set_traffic_detail_secondary_title("关联订阅（Top 5）".into());
    data.set_traffic_detail_primary(
        Rc::new(slint::VecModel::from(vec![
            TrafficDetailItem {
                dimension: "host".into(),
                key: "anthropic.com".into(),
                label: "anthropic.com".into(),
                subtitle: "AI 分组 · 🇺🇸 美国专线 01".into(),
                verdict_label: "代理".into(),
                verdict_tone: 0,
                total_text: "152 MiB".into(),
                share_text: "82.6%".into(),
                share_fraction: 0.826,
                connections_text: "96 次".into(),
            },
            TrafficDetailItem {
                dimension: "host".into(),
                key: "claude.ai".into(),
                label: "claude.ai".into(),
                subtitle: "DIRECT".into(),
                verdict_label: "直连".into(),
                verdict_tone: 1,
                total_text: "32 MiB".into(),
                share_text: "17.4%".into(),
                share_fraction: 0.174,
                connections_text: "28 次".into(),
            },
        ]))
        .into(),
    );
    data.set_traffic_detail_secondary(
        Rc::new(slint::VecModel::from(vec![TrafficDetailItem {
            dimension: "source".into(),
            key: "sub-main".into(),
            label: "主力订阅".into(),
            subtitle: "".into(),
            verdict_label: "代理".into(),
            verdict_tone: 0,
            total_text: "184 MiB".into(),
            share_text: "100%".into(),
            share_fraction: 1.0,
            connections_text: "124 次".into(),
        }]))
        .into(),
    );
}

#[test]
fn traffic_page_renders_across_sizes_themes_and_scales_with_valid_geometry() {
    use peko_client_ui::{AppWindow, Intent, Theme, UiActions, UiData, UiGeometry};

    let adapter = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(Headless(adapter.clone(), clock.clone()))).unwrap();
    let _ = peko_client_ui::fonts::register_emoji();
    adapter.set_size(slint::PhysicalSize::new(950, 700));

    let window = AppWindow::new().unwrap();
    let close_attempts = Rc::new(Cell::new(0usize));
    let close_counter = close_attempts.clone();
    window.window().on_close_requested(move || {
        close_counter.set(close_counter.get() + 1);
        CloseRequestResponse::KeepWindowShown
    });
    let dispatched = Rc::new(RefCell::new(Vec::<Intent>::new()));
    let dispatch_log = dispatched.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, _, _| {
            dispatch_log.borrow_mut().push(intent);
        });
    let click_at = |x: f32, y: f32| {
        for event in [
            WindowEvent::PointerMoved {
                position: LogicalPosition::new(x, y),
            },
            WindowEvent::PointerPressed {
                position: LogicalPosition::new(x, y),
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position: LogicalPosition::new(x, y),
                button: PointerEventButton::Left,
            },
        ] {
            window.window().dispatch_event(event);
        }
    };
    window
        .global::<Theme>()
        .set_ui_font(peko_client_ui::fonts::preferred_ui_font());
    populate_sample_traffic_data(&window);

    let targets = Rc::new(RefCell::new(
        std::collections::BTreeMap::<String, Vec<f32>>::new(),
    ));
    let measured = targets.clone();
    let geometry = window.global::<UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });

    window.show().unwrap();
    for (label, width, height, dark, scale) in [
        ("desktop-light", 950u32, 700u32, false, 1.0f32),
        ("desktop-dark", 950, 700, true, 1.0),
        ("narrow-light", 800, 450, false, 1.0),
        ("narrow-dark-150", 800, 450, true, 1.5),
    ] {
        adapter.set_size(slint::PhysicalSize::new(width, height));
        window.global::<UiData>().set_dark(dark);
        window.global::<Theme>().set_text_scale(scale);
        window
            .global::<Theme>()
            .set_appearance(if dark { 0 } else { 1 });
        advance(&clock, Duration::from_millis(250));
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        let px = frame(&adapter, width as usize, height as usize);
        maybe_dump_ppm(label, width as usize, height as usize, &px);

        let recorded = targets.borrow();
        for required in [
            "traffic-range:0",
            "traffic-range:3",
            "traffic-scope:0",
            "traffic-scope:2",
            "traffic-preset",
            "traffic-sort",
            "field:traffic-search",
            "traffic-clear-filters",
        ] {
            let bounds = recorded.get(required).unwrap_or_else(|| {
                panic!(
                    "missing geometry target {required} at {width}x{height} dark={dark} scale={scale}"
                )
            });
            assert!(
                bounds[2] > 20.0 && bounds[3] > 16.0,
                "{required}: {bounds:?}"
            );
            assert!(
                bounds[0] >= 0.0 && bounds[0] + bounds[2] <= width as f32 + 2.0,
                "{required}: {bounds:?}"
            );
        }
    }

    // Detail drawer (modal == 24) and off-state snapshots for visual inspection.
    assert!(window.get_window_close_visible());
    adapter.set_size(slint::PhysicalSize::new(950, 700));
    window.global::<UiData>().set_dark(false);
    window.global::<Theme>().set_text_scale(1.0);
    window.global::<Theme>().set_appearance(1);
    window.global::<UiData>().set_modal(24);
    advance(&clock, Duration::from_millis(300));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    let drawer_px = frame(&adapter, 950, 700);
    maybe_dump_ppm("drawer-light", 950, 700, &drawer_px);
    assert!(
        !window.get_window_close_visible(),
        "window close button must hide while detail drawer is mounted"
    );
    let drawer_left_x = {
        let recorded = targets.borrow();
        let drawer = recorded
            .get("traffic-detail-drawer")
            .expect("missing traffic-detail-drawer geometry at 950x700");
        assert!(
            drawer[2] >= 700.0,
            "traffic detail drawer must be widened (>= 700px): {drawer:?}"
        );
        let selector = recorded
            .get("traffic-detail-rule-target")
            .expect("missing traffic-detail-rule-target geometry at 950x700");
        assert!(
            selector[2] >= 450.0,
            "traffic detail rule selector must be widened (>= 450px): {selector:?}"
        );
        for required in [
            "traffic-detail-route-app",
            "traffic-detail-rule-target",
            "traffic-detail-rule-save",
        ] {
            let bounds = recorded
                .get(required)
                .unwrap_or_else(|| panic!("missing drawer geometry target {required} at 950x700"));
            assert!(
                bounds[2] > 20.0 && bounds[3] > 16.0,
                "{required}: {bounds:?}"
            );
            assert!(
                bounds[0] >= 0.0 && bounds[0] + bounds[2] <= 952.0,
                "{required}: {bounds:?}"
            );
        }
        drawer[0]
    };

    dispatched.borrow_mut().clear();
    // Clicking the top-right corner where window-close usually sits must neither close window nor dismiss drawer.
    click_at(950.0 - 24.0 - 16.0, 27.0);
    assert_eq!(close_attempts.get(), 0);
    assert!(dispatched.borrow().is_empty());

    // Clicking blank space inside the drawer must not dismiss it.
    click_at(drawer_left_x + 24.0, 24.0);
    assert!(dispatched.borrow().is_empty());

    // Clicking outside the drawer on the left backdrop must dismiss it.
    assert!(drawer_left_x > 80.0);
    click_at(40.0, 200.0);
    assert_eq!(dispatched.borrow().as_slice(), &[Intent::CancelConfirm]);
    dispatched.borrow_mut().clear();

    adapter.set_size(slint::PhysicalSize::new(800, 450));
    window.global::<UiData>().set_dark(true);
    window.global::<Theme>().set_text_scale(1.5);
    window.global::<Theme>().set_appearance(0);
    advance(&clock, Duration::from_millis(250));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    let drawer_narrow_px = frame(&adapter, 800, 450);
    maybe_dump_ppm("drawer-narrow-dark-150", 800, 450, &drawer_narrow_px);
    {
        let recorded = targets.borrow();
        for required in [
            "traffic-detail-route-app",
            "traffic-detail-rule-target",
            "traffic-detail-rule-save",
        ] {
            let bounds = recorded.get(required).unwrap_or_else(|| {
                panic!("missing drawer geometry target {required} at 800x450 scale=1.5")
            });
            assert!(
                bounds[2] > 20.0 && bounds[3] > 16.0,
                "{required}: {bounds:?}"
            );
            assert!(
                bounds[0] >= 0.0 && bounds[0] + bounds[2] <= 802.0,
                "{required}: {bounds:?}"
            );
        }
    }

    window.global::<UiData>().set_modal(0);
    window.global::<UiData>().set_traffic_enabled(false);
    advance(&clock, Duration::from_millis(300));
    let off_px = frame(&adapter, 950, 700);
    maybe_dump_ppm("off-light", 950, 700, &off_px);
    assert!(
        window.get_window_close_visible(),
        "window close button must reappear after drawer exits"
    );

    window.hide().unwrap();
}
