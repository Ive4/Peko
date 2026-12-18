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

fn click(adapter: &MinimalSoftwareWindow, bounds: &[f32]) {
    let x = bounds[0] + bounds[2] / 2.0;
    let y = bounds[1] + bounds[3] / 2.0;
    let pos = slint::LogicalPosition::new(x, y);
    let button = slint::platform::PointerEventButton::Left;
    adapter
        .window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved { position: pos });
    adapter
        .window()
        .dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: pos,
            button,
        });
    adapter
        .window()
        .dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: pos,
            button,
        });
}

fn populate_sample_plugins_data(window: &peko_client_ui::AppWindow) {
    use peko_client_ui::{ManagedPluginItem, UiData};

    let data = window.global::<UiData>();
    data.set_page(13);
    data.set_ready(true);
    data.set_plugins_tab("store".into());
    data.set_plugins_filter("all".into());
    data.set_plugins_total_count(2);
    data.set_plugins_store_count(2);
    data.set_plugins_installed_count(2);
    data.set_plugins_update_count("1".into());
    data.set_plugins_source_input("Ive4/Peko-Chrome-Plugin".into());
    data.set_plugins_store_sources(
        std::rc::Rc::new(slint::VecModel::from(vec![slint::SharedString::from(
            "Ive4/Clash-Plugins",
        )]))
        .into(),
    );
    data.set_plugins_store_updated_at("内置官方目录".into());
    data.set_plugins_managed_items(window);
    let _ = ManagedPluginItem::default();
}

trait UiDataExt {
    fn set_plugins_managed_items(&self, window: &peko_client_ui::AppWindow);
}

impl UiDataExt for peko_client_ui::UiData<'_> {
    fn set_plugins_managed_items(&self, window: &peko_client_ui::AppWindow) {
        use peko_client_ui::{ManagedPluginItem, UiData};

        let data = window.global::<UiData>();
        data.set_managed_plugins(
            Rc::new(slint::VecModel::from(vec![
                ManagedPluginItem {
                    id: "peko.chrome-extension".into(),
                    kind: "browser_extension".into(),
                    kind_label: "浏览器扩展".into(),
                    name: "Peko 浏览器伴侣扩展".into(),
                    version: "1.0.0".into(),
                    description:
                        "Chrome / Edge 伴侣扩展，支持按 Git 版本拉取更新并在本地仅保留当前版本。"
                            .into(),
                    installed: true,
                    builtin: true,
                    active: true,
                    before_activate: false,
                    status_label: "有更新".into(),
                    status_tone: 0,
                    source_label: "Ive4/Peko-Chrome-Plugin".into(),
                    repo_url: "https://github.com/Ive4/Peko-Chrome-Plugin".into(),
                    install_path: "/tmp/peko/plugins/browser-extensions/peko.chrome-extension"
                        .into(),
                    storage_summary: "13 个文件 · 42.0 KiB · 仅保留当前版本（无 .git）".into(),
                    git_managed: true,
                    track_label: "自动最新".into(),
                    current_ref: "v1.0.0 (1111111)".into(),
                    latest_ref: "v1.1.0 (2222222)".into(),
                    update_available: true,
                    busy: false,
                    bridge_ready: true,
                    detail: "peko.chrome-extension · Ive4/Peko-Chrome-Plugin".into(),
                    ref_values: Rc::new(slint::VecModel::from(vec![
                        "latest".into(),
                        "tag:v1.1.0".into(),
                        "tag:v1.0.0".into(),
                        "branch:main".into(),
                    ]))
                    .into(),
                    ref_options: Rc::new(slint::VecModel::from(vec![
                        "自动最新（优先稳定标签）".into(),
                        "标签 v1.1.0".into(),
                        "标签 v1.0.0".into(),
                        "分支 main".into(),
                    ]))
                    .into(),
                    selected_ref_label: "自动最新（优先稳定标签）".into(),
                    in_store: true,
                    author: "Ive4".into(),
                    tags: "browser · chrome".into(),
                    store_source: "Ive4/Clash-Plugins".into(),
                    official: true,
                    homepage: "https://github.com/Ive4/Peko-Chrome-Plugin".into(),
                    catalog_version: "1.1.0".into(),
                },
                ManagedPluginItem {
                    id: "ive4.nextin".into(),
                    kind: "import_plugin".into(),
                    kind_label: "导入插件".into(),
                    name: "Nextin".into(),
                    version: "0.2.0".into(),
                    description: "导入插件示例".into(),
                    installed: true,
                    builtin: false,
                    active: true,
                    before_activate: true,
                    status_label: "已启用".into(),
                    status_tone: 1,
                    source_label: "ive4/Clash-Plugins/nextin".into(),
                    repo_url: "https://github.com/ive4/Clash-Plugins".into(),
                    install_path: "/tmp/peko/import-plugins/installed/ive4.nextin".into(),
                    storage_summary: "2 个文件 · 4.2 KiB · 仅保留当前版本（无 .git）".into(),
                    git_managed: true,
                    track_label: "分支 main".into(),
                    current_ref: "main (aaaaaaa)".into(),
                    latest_ref: "main (aaaaaaa)".into(),
                    update_available: false,
                    busy: false,
                    bridge_ready: false,
                    detail: "ive4.nextin · ive4/Clash-Plugins/nextin · nextin://".into(),
                    ref_values: Rc::new(slint::VecModel::from(vec![
                        "latest".into(),
                        "branch:main".into(),
                    ]))
                    .into(),
                    ref_options: Rc::new(slint::VecModel::from(vec![
                        "自动最新（优先稳定标签）".into(),
                        "分支 main".into(),
                    ]))
                    .into(),
                    selected_ref_label: "分支 main".into(),
                    in_store: true,
                    author: "Ive4".into(),
                    tags: "import · subscription".into(),
                    store_source: "Ive4/Clash-Plugins".into(),
                    official: true,
                    homepage: "https://github.com/Ive4/Clash-Plugins/tree/main/nextin".into(),
                    catalog_version: "0.2.0".into(),
                },
            ]))
            .into(),
        );
    }
}

#[test]
fn plugins_page_renders_across_sizes_scales_and_dispatches_intents() {
    use peko_client_ui::{AppWindow, Intent, Theme, UiActions, UiData, UiGeometry};

    let adapter = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(Headless(adapter.clone(), clock.clone()))).unwrap();
    adapter.set_size(slint::PhysicalSize::new(950, 700));

    let window = AppWindow::new().unwrap();
    populate_sample_plugins_data(&window);

    let dispatched = Rc::new(RefCell::new(Vec::<(Intent, String, String)>::new()));
    let dispatched_sink = dispatched.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| {
            dispatched_sink
                .borrow_mut()
                .push((intent, a.to_string(), b.to_string()));
        });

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
            "plugins-header-store-refresh",
            "plugins-header-check-all",
            "plugins-header-update-all",
            "plugins-tab:store",
            "plugins-tab:installed",
            "plugins-drawer-toggle",
            "plugins-install-submit",
            "plugins-store-source-add",
            "plugins-filter:all",
            "plugins-filter:browser_extension",
            "plugin-update:peko.chrome-extension",
            "plugin-manage:peko.chrome-extension",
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

    adapter.set_size(slint::PhysicalSize::new(950, 700));
    window.global::<Theme>().set_text_scale(1.0);
    advance(&clock, Duration::from_millis(100));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 950, 700);

    let recorded = targets.borrow().clone();
    click(&adapter, &recorded["plugins-filter:browser_extension"]);
    click(&adapter, &recorded["plugins-install-submit"]);
    click(&adapter, &recorded["plugins-header-store-refresh"]);
    click(&adapter, &recorded["plugins-tab:installed"]);

    let events = dispatched.borrow();
    assert_eq!(
        events[0],
        (
            Intent::PluginFilter,
            "browser_extension".to_owned(),
            String::new()
        )
    );
    assert_eq!(
        events[1],
        (Intent::PluginAction, "install".to_owned(), String::new())
    );
    assert_eq!(
        events[2],
        (Intent::PluginStoreRefresh, String::new(), String::new())
    );
    assert_eq!(
        events[3],
        (Intent::PluginTab, "installed".to_owned(), String::new())
    );
    drop(events);

    // Switch to installed tab: git version controls and remove action render cleanly and respond to updates.
    window
        .global::<UiData>()
        .set_plugins_tab("installed".into());
    window
        .global::<UiData>()
        .set_plugins_source_input("".into());
    adapter.set_size(slint::PhysicalSize::new(950, 900));
    advance(&clock, Duration::from_millis(100));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 950, 900);

    let installed_recorded = targets.borrow().clone();
    for required in [
        "plugin-update:peko.chrome-extension",
        "plugin-ref-select:peko.chrome-extension",
        "plugin-remove:peko.chrome-extension",
    ] {
        let bounds = installed_recorded.get(required).unwrap_or_else(|| {
            panic!("missing installed geometry target {required}");
        });
        assert!(bounds[1] + bounds[3] <= 900.0, "{required}: {bounds:?}");
    }
    dispatched.borrow_mut().clear();
    click(
        &adapter,
        &installed_recorded["plugin-update:peko.chrome-extension"],
    );
    assert_eq!(
        dispatched.borrow().as_slice(),
        &[(
            Intent::PluginAction,
            "update".to_owned(),
            "peko.chrome-extension".to_owned()
        )]
    );

    // Enabling Claude protection locks mutations while keeping category filtering and store tab navigation responsive.
    window.global::<UiData>().set_protected(true);
    advance(&clock, Duration::from_millis(100));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 950, 900);

    let locked_recorded = targets.borrow().clone();
    let count_before_locked = dispatched.borrow().len();
    click(
        &adapter,
        &locked_recorded["plugin-update:peko.chrome-extension"],
    );
    click(
        &adapter,
        &locked_recorded["plugin-remove:peko.chrome-extension"],
    );
    assert_eq!(dispatched.borrow().len(), count_before_locked);

    click(&adapter, &locked_recorded["plugins-filter:all"]);
    click(&adapter, &locked_recorded["plugins-tab:store"]);
    let events = dispatched.borrow();
    assert_eq!(events.len(), count_before_locked + 2);
    assert_eq!(
        events[count_before_locked],
        (Intent::PluginFilter, "all".to_owned(), String::new())
    );
    assert_eq!(
        events[count_before_locked + 1],
        (Intent::PluginTab, "store".to_owned(), String::new())
    );
    drop(events);

    window.hide().unwrap();
}
