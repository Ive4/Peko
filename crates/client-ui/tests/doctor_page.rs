use slint::{
    ComponentHandle, Model,
    platform::{
        Platform, PlatformError, WindowAdapter,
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

fn frame(adapter: &MinimalSoftwareWindow, width: usize, height: usize) {
    let mut pixels = vec![slint::Rgb8Pixel::default(); width * height];
    adapter.window().request_redraw();
    let _ = adapter.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, width);
    });
}

fn advance(clock: &Cell<Duration>, duration: Duration) {
    let deadline = clock.get() + duration;
    slint::platform::update_timers_and_animations();
    while clock.get() < deadline {
        clock.set((clock.get() + Duration::from_millis(10)).min(deadline));
        slint::platform::update_timers_and_animations();
    }
}

fn populate_sample_doctor_data(window: &peko_client_ui::AppWindow) {
    use peko_client_ui::{DoctorCategoryItem, DoctorCheckItem, DoctorFixItem, UiData};

    let data = window.global::<UiData>();
    data.set_page(11);
    data.set_ready(true);
    data.set_doctor_has_report(true);
    data.set_doctor_overall_label("警告".into());
    data.set_doctor_overall_tone(2);
    data.set_doctor_summary("3 通过 · 1 警告 · 1 异常".into());
    data.set_doctor_meta("本地体检 · 42 ms".into());
    data.set_doctor_issue_count("2".into());
    data.set_doctor_safe_fix_count(1);
    data.set_doctor_categories(
        Rc::new(slint::VecModel::from(vec![
            DoctorCategoryItem {
                id: "".into(),
                title: "全部".into(),
                count: "2".into(),
                issues: 2,
                tone: 3,
                selected: true,
            },
            DoctorCategoryItem {
                id: "install".into(),
                title: "安装与资源".into(),
                count: "".into(),
                issues: 0,
                tone: 1,
                selected: false,
            },
            DoctorCategoryItem {
                id: "storage".into(),
                title: "配置与存储".into(),
                count: "".into(),
                issues: 0,
                tone: 1,
                selected: false,
            },
            DoctorCategoryItem {
                id: "runtime".into(),
                title: "内核与后台".into(),
                count: "1".into(),
                issues: 1,
                tone: 3,
                selected: false,
            },
            DoctorCategoryItem {
                id: "network".into(),
                title: "网络与代理".into(),
                count: "1".into(),
                issues: 1,
                tone: 2,
                selected: false,
            },
            DoctorCategoryItem {
                id: "privilege".into(),
                title: "权限与自启".into(),
                count: "".into(),
                issues: 0,
                tone: 1,
                selected: false,
            },
            DoctorCategoryItem {
                id: "online".into(),
                title: "在线回环".into(),
                count: "".into(),
                issues: 0,
                tone: 1,
                selected: false,
            },
        ]))
        .into(),
    );
    data.set_doctor_checks(
        Rc::new(slint::VecModel::from(vec![
            DoctorCheckItem {
                id: "install.resources".into(),
                category_title: "安装与资源".into(),
                title: "内置资源目录".into(),
                status_label: "正常".into(),
                status_tone: 1,
                summary: "资源目录与默认配置完整可用".into(),
                elapsed: "3 ms".into(),
                evidence: String::new().into(),
                remediation_summary: String::new().into(),
                remediation_steps: String::new().into(),
                blocked_reason: String::new().into(),
                action_kind: 0,
                action_label: String::new().into(),
                action_target: String::new().into(),
                fix_id: String::new().into(),
                command: String::new().into(),
                can_act: false,
                expanded: false,
                is_issue: false,
            },
            DoctorCheckItem {
                id: "network.proxy_drift".into(),
                category_title: "网络与代理".into(),
                title: "系统代理一致性".into(),
                status_label: "警告".into(),
                status_tone: 2,
                summary: "系统代理端口与 mixed-port 不一致".into(),
                elapsed: "11 ms".into(),
                evidence: "expected_port: 7890\nobserved_proxy: 127.0.0.1:17890".into(),
                remediation_summary: "重新同步系统代理以对齐当前混合端口。".into(),
                remediation_steps: "1. 点击一键修复\n2. 复测在线回环确认出口正常".into(),
                blocked_reason: String::new().into(),
                action_kind: 1,
                action_label: "一键修复".into(),
                action_target: String::new().into(),
                fix_id: "network.repair_system_proxy".into(),
                command: "cor doctor --fix-id network.repair_system_proxy".into(),
                can_act: true,
                expanded: true,
                is_issue: true,
            },
            DoctorCheckItem {
                id: "runtime.core".into(),
                category_title: "内核与后台".into(),
                title: "内核运行状态".into(),
                status_label: "异常".into(),
                status_tone: 3,
                summary: "内核未运行".into(),
                elapsed: "8 ms".into(),
                evidence: "running: false".into(),
                remediation_summary: "请尝试重启内核或查看日志定位启动错误。".into(),
                remediation_steps:
                    "1. 查看最近启动错误\n2. 运行 cor doctor --fix-id runtime.restart_core".into(),
                blocked_reason: String::new().into(),
                action_kind: 2,
                action_label: "管理员授权修复".into(),
                action_target: String::new().into(),
                fix_id: "privilege.tun_env".into(),
                command: "cor doctor --fix-id privilege.tun_env --allow-privileged".into(),
                can_act: true,
                expanded: true,
                is_issue: true,
            },
        ]))
        .into(),
    );
    data.set_doctor_fix_visible(true);
    data.set_doctor_fix_dry_run(true);
    data.set_doctor_fix_summary("预计执行 1 · 跳过 0 · 需授权/锁定 1".into());
    data.set_doctor_fix_items(
        Rc::new(slint::VecModel::from(vec![DoctorFixItem {
            fix_id: "network.repair_system_proxy".into(),
            status_label: "待执行".into(),
            status_tone: 0,
            summary: "重新同步系统代理以对齐当前混合端口。".into(),
            detail: String::new().into(),
            command: "cor doctor --fix-id network.repair_system_proxy".into(),
        }]))
        .into(),
    );
}

#[test]
fn doctor_page_renders_across_sizes_themes_and_scales_with_valid_geometry() {
    use peko_client_ui::{AppWindow, Theme, UiData, UiGeometry};

    let adapter = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(Headless(adapter.clone(), clock.clone()))).unwrap();
    adapter.set_size(slint::PhysicalSize::new(950, 700));

    let window = AppWindow::new().unwrap();
    populate_sample_doctor_data(&window);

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
    for (width, height, dark, scale) in [
        (950u32, 700u32, false, 1.0f32),
        (950, 700, true, 1.0),
        (800, 450, false, 1.0),
        (800, 450, true, 1.5),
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
        frame(&adapter, width as usize, height as usize);

        let recorded = targets.borrow();
        for required in [
            "doctor-fix-all",
            "doctor-fix-preview",
            "doctor-cat:all",
            "doctor-cat:network",
            "doctor-action:network.proxy_drift",
            "doctor-action:runtime.core",
        ] {
            let bounds = recorded
                .get(required)
                .unwrap_or_else(|| panic!("missing geometry target {required} at {width}x{height} dark={dark} scale={scale}"));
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

    window.hide().unwrap();
}
