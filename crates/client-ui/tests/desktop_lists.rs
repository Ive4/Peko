use slint::{
    ComponentHandle, LogicalPosition, Model,
    platform::{
        Platform, PlatformError, PointerEventButton, Renderer, WindowAdapter, WindowEvent,
        WindowProperties,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType, SoftwareRenderer},
    },
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

slint::slint! {
    #[edition = "1.19"]
    import { ActionButton, Field, PageScroll, Panel } from "../ui/components/controls.slint";
    import { ListView } from "../ui/components/page-list.slint";
    import { RuleDragHandle } from "../ui/components/rule-drag.slint";
    import { ConnectionsPage } from "../ui/pages/connections.slint";
    import { LogsPage } from "../ui/pages/logs.slint";
    import { SubscriptionsPage } from "../ui/pages/subscriptions.slint";
    import { SettingsPage } from "../ui/pages/settings.slint";
    import { NetworkPage } from "../ui/pages/network.slint";
    import { IpCheckPage } from "../ui/pages/ip-check.slint";
    import { PreviewReports } from "../ui/preview-reports.slint";
    import "../../../resources/fonts/SourceHanSansCN-Regular.otf";
    import { UiData } from "../ui/state.slint";
    import { ConnectionItem, LogItem, ProfileItem } from "../ui/models.slint";
    export { ConnectionItem, LogItem, ProfileItem } from "../ui/models.slint";
    export { Intent, UiActions } from "../ui/state.slint";
    export { PageViews } from "../ui/components/view-toggle.slint";
    import { Theme } from "../ui/theme/palette.slint";
    export { UiGeometry } from "../ui/components/geometry.slint";
    import { YamlDocumentPanel } from "../ui/components/yaml-document.slint";
    export { YamlDocument } from "../ui/components/yaml-document.slint";

    export component DesktopYamlProbe inherits Window {
        YamlDocumentPanel { width: parent.width; height: parent.height; }
    }

    export component DesktopIpReportProbe inherits Window {
        default-font-family: "Source Han Sans CN";
        in-out property <float> text-scale <=> Theme.text-scale;
        init => { UiData.sites-report = true; UiData.categories = PreviewReports.ip-categories; }
        IpCheckPage { width: parent.width; height: parent.height; }
    }

    export component DesktopConnectionsProbe inherits Window {
        preferred-width: 1050px; preferred-height: 540px;
        in-out property <[ConnectionItem]> connections <=> UiData.connections;
        in-out property <int> page-offset <=> UiData.page-offset;
        in-out property <bool> protected <=> UiData.protected;
        ConnectionsPage { width: parent.width; height: parent.height; }
    }

    export component DesktopLogsProbe inherits Window {
        preferred-width: 950px; preferred-height: 540px;
        in-out property <[LogItem]> logs <=> UiData.logs;
        LogsPage { width: parent.width; height: parent.height; }
    }

    export component DesktopSubscriptionsProbe inherits Window {
        preferred-width: 950px; preferred-height: 640px;
        default-font-family: "Source Han Sans CN";
        in-out property <[ProfileItem]> profiles <=> UiData.profiles;
        in-out property <bool> ready <=> UiData.ready;
        SubscriptionsPage { width: parent.width; height: parent.height; }
    }

    export component DesktopNetworkToolboxProbe inherits Window {
        preferred-width: 950px; preferred-height: 700px;
        in-out property <float> text-scale <=> Theme.text-scale;
        in-out property <int> tool <=> UiData.network-tool;
        in-out property <[string]> results <=> UiData.network-results;
        NetworkPage { width: parent.width; height: parent.height; }
    }

    export component SettingsScrollProbe inherits Window {
        title: "SettingsScrollProbe";
        preferred-width: 740px; preferred-height: 460px;
        in-out property <float> text-scale <=> Theme.text-scale;
        in-out property <length> offset <=> UiData.scroll-settings;
        in-out property <string> draft <=> UiData.mixed-port;
        out property <int> active-section: settings.active-section;
        out property <color> selected-color: Theme.accent-wash;
        in-out property <int> navigation-request <=> settings.navigation-request;
        settings := SettingsPage {
            width: parent.width; height: parent.height;
        }
    }

    // The production panel next to the built-in shadow it replaces.
    export component PanelShadowProbe inherits Window {
        in property <bool> reference;
        in property <int> palette;
        in property <length> blur;
        in property <length> offset;
        in property <length> radius;
        property <color> shadow: [#0000000b, #00000000, #0219214d, #0219214d][root.palette];
        property <brush> fill: root.palette == 0 ? #fffdf8 : root.palette == 1 ? #2b2a27
            : @linear-gradient(180deg, #1c3d49 0%, #132f3b 100%);
        property <color> edge: [#1a1a1814, #f0efec24, #d6ad7270, #c79b5c][root.palette];
        background: [#f4f1ea, #1f1e1c, rgb(11, 37, 50), rgb(11, 37, 50)][root.palette];
        if !root.reference: Panel {
            x: 48px; y: 40px; width: 220px; height: 120px;
            background: root.fill; border-color: root.edge; border-radius: root.radius;
            shadow-blur: root.blur; shadow-offset-y: root.offset; shadow-color: root.shadow;
            clip-content: true;
            Rectangle { x: -30px; y: 70px; width: 300px; height: 100px; background: #3b82f6; }
        }
        if root.reference: Rectangle {
            x: 48px; y: 40px; width: 220px; height: 120px;
            background: root.fill; border-color: root.edge; border-width: 1px; border-radius: root.radius;
            drop-shadow-blur: root.blur; drop-shadow-offset-y: root.offset; drop-shadow-color: root.shadow;
            clip: true;
            Rectangle { x: -30px; y: 70px; width: 300px; height: 100px; background: #3b82f6; }
        }
    }

    export component DesktopScrollProbe inherits Window {
        preferred-width: 500px; preferred-height: 240px;
        in property <int> rows: 20;
        in-out property <length> offset <=> list.content-y;
        out property <length> rendered-offset: list.rendered-y;
        out property <length> first-row-y: body.absolute-position.y;
        out property <length> extent: list.content-height;
        list := PageScroll {
            width: parent.width; height: parent.height;
            body := VerticalLayout {
                alignment: start; spacing: 0px;
                if root.rows > 0: VerticalLayout {
                    spacing: 0px;
                    for index in root.rows: Rectangle { height: 48px; }
                }
                Rectangle { height: 40px; }
            }
        }
    }

    export component DesktopListScrollProbe inherits Window {
        preferred-width: 500px; preferred-height: 240px;
        in property <int> rows: 20;
        in-out property <length> offset <=> list.content-y;
        out property <length> rendered-offset: list.rendered-y;
        out property <length> snap-offset: list.snap-offset;
        list := ListView {
            width: parent.width; height: parent.height;
            for index in root.rows: Rectangle {
                height: 48px;
                preferred-height: 48px;
                Rectangle { x: 0px; y: list.snap-offset; width: parent.width; height: 48px; }
            }
        }
    }

    export component DesktopInputProbe inherits Window {
        preferred-width: 320px; preferred-height: 160px;
        in-out property <string> text <=> field.text;
        out property <bool> placeholder: field.placeholder-visible;
        public function focus-field() { field.focus(); }
        field := Field {
            x: 0px; y: 80px; width: parent.width;
            placeholder: "Desktop placeholder";
        }
    }

    export component DesktopControlAccessProbe inherits Window {
        preferred-width: 320px; preferred-height: 160px;
        in-out property <int> modal <=> UiData.modal;
        in-out property <string> notice <=> UiData.notice;
        in-out property <bool> notice-critical <=> UiData.notice-critical;
        in-out property <string> focus-target <=> UiData.focus-target;
        in-out property <int> focus-revision <=> UiData.focus-revision;
        in-out property <string> text <=> field.text;
        out property <int> clicks;
        ActionButton {
            x: 10px; y: 10px; width: 100px; text: "Test";
            clicked => { root.clicks += 1; }
        }
        field := Field {
            x: 10px; y: 80px; width: 200px; focus-id: "test-field";
        }
    }

    export component DesktopDragProbe inherits Window {
        preferred-width: 300px; preferred-height: 240px;
        in property <bool> handle-enabled: true;
        in property <string> context;
        out property <bool> started;
        out property <bool> cancelled;
        in-out property <int> delta: 99;
        RuleDragHandle {
            x: 0px; y: 0px; row-height: 80px; enabled: root.handle-enabled;
            context: root.context;
            started => { root.started = true; }
            dropped(delta) => { root.delta = delta; }
            cancelled => { root.cancelled = true; }
        }
    }
}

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
    assert!(adapter.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, width);
    }));
    pixels
}

fn advance(clock: &Cell<Duration>, duration: Duration) {
    let deadline = clock.get() + duration;
    slint::platform::update_timers_and_animations();
    while clock.get() < deadline {
        clock.set((clock.get() + Duration::from_millis(10)).min(deadline));
        slint::platform::update_timers_and_animations();
    }
}

fn headless(width: u32, height: u32) -> (Rc<MinimalSoftwareWindow>, Rc<Cell<Duration>>) {
    let adapter = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(Headless(adapter.clone(), clock.clone()))).unwrap();
    adapter.set_size(slint::PhysicalSize::new(width, height));
    (adapter, clock)
}

#[test]
fn theme_cards_keep_equal_width_and_select_their_own_theme_after_reflow() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(1440, 800);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(9);
    data.set_ready(true);
    window.set_theme_manager_open(true);
    let theme = window.global::<desktop::Theme>();
    theme.set_seasonal_unlocked(true);
    theme.set_pack_revision(1);
    theme.set_pack_name("A long name that belongs to the imported theme".into());
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    let choice = Rc::new(RefCell::new(None));
    let dispatched = choice.clone();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, value, _| {
            if intent == desktop::Intent::ThemeChoice {
                *dispatched.borrow_mut() = Some(value);
            }
        });
    window.show().unwrap();

    let measure = |width, scale| {
        adapter.set_size(slint::PhysicalSize::new(width, 800));
        theme.set_text_scale(scale);
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, 800);
        advance(&clock, Duration::from_millis(300));
        frame(&adapter, width as usize, 800);
        let targets = targets.borrow();
        let cards: Vec<_> = (0..5)
            .map(|index| targets[&format!("theme-choice:{index}")].clone())
            .collect();
        for bounds in &cards {
            assert!((bounds[2] - cards[0][2]).abs() <= 1.0, "{cards:?}");
            assert!(bounds[0] + bounds[2] <= width as f32, "{cards:?}");
        }
        cards
    };
    let wide = measure(1440, 1.0);
    assert!((wide[0][1] - wide[4][1]).abs() <= 1.0, "{wide:?}");
    assert!(wide[0][2] <= 209.0, "{wide:?}");
    let narrow = measure(800, 1.5);
    assert!(narrow[4][1] > narrow[0][1], "{narrow:?}");
    assert!((narrow[3][0] - narrow[0][0]).abs() <= 1.0, "{narrow:?}");

    let bounds = &narrow[4];
    let position = LogicalPosition::new(bounds[0] + bounds[2] / 2.0, bounds[1] + bounds[3] / 2.0);
    window.window().dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    window
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position,
            button: PointerEventButton::Left,
        });
    assert_eq!(choice.borrow().as_deref(), Some("4"));
    window.hide().unwrap();
}

#[test]
fn proxy_node_columns_keep_the_same_width_across_themes_and_rows() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(1);
    data.set_ready(true);
    let node = |index, kind: &str| desktop::NodeItem {
        group: "Proxy".into(),
        name: format!("node-{index}").into(),
        kind: kind.into(),
        delay: "888 ms".into(),
        valid: true,
        ..Default::default()
    };
    let nodes = slint::VecModel::from(vec![
        desktop::NodePair {
            left: node(1, "AnyTLS"),
            right: node(2, "Shadowsocks"),
        },
        desktop::NodePair {
            left: node(3, "VLESS"),
            right: node(4, "Trojan"),
        },
        desktop::NodePair {
            left: node(5, "Direct"),
            ..Default::default()
        },
    ]);
    data.set_groups(
        Rc::new(slint::VecModel::from(vec![desktop::GroupItem {
            id: "Proxy".into(),
            title: "Proxy".into(),
            expanded: true,
            nodes: Rc::new(nodes).into(),
            ..Default::default()
        }]))
        .into(),
    );
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    window.show().unwrap();
    for (width, columns) in [(900, 3), (950, 4)] {
        adapter.set_size(slint::PhysicalSize::new(width, 700));
        let mut baseline = None;
        for seasonal in [false, true] {
            window.global::<desktop::Theme>().set_seasonal(seasonal);
            advance(&clock, Duration::from_millis(300));
            targets.borrow_mut().clear();
            geometry.set_revision(geometry.get_revision().wrapping_add(1));
            frame(&adapter, width as usize, 700);
            let bounds = targets.borrow();
            let cards = (1..=5)
                .map(|index| &bounds[&format!("node:node-{index}")])
                .collect::<Vec<_>>();
            let positions = cards
                .iter()
                .map(|card| (card[0], card[2]))
                .collect::<Vec<_>>();
            if let Some(ordinary) = &baseline {
                assert_eq!(&positions, ordinary);
            } else {
                baseline = Some(positions);
            }
            for (index, card) in cards.iter().enumerate() {
                assert!((card[2] - cards[0][2]).abs() < 1.);
                assert!((card[0] - cards[index % columns][0]).abs() < 1.);
                assert!(
                    card[3] < 66.,
                    "compact node card height should stay tight: {card:?}"
                );
                let kind = &bounds[&format!("node-kind:node-{}", index + 1)];
                assert!(
                    (kind[0] - (card[0] + 10.)).abs() < 1.,
                    "protocol label must be left-aligned to card inner edge (seasonal={seasonal}): kind={kind:?} card={card:?}"
                );
                let detail = &bounds[&format!("node-detail:node-{}", index + 1)];
                assert!(
                    kind[0] + kind[2] <= detail[0] + 1.,
                    "protocol slot must not overlap detail button: kind={kind:?} detail={detail:?}"
                );
            }
            let last_column = cards[columns - 1];
            assert!((last_column[0] + last_column[2] - (width as f32 - 40.)).abs() < 2.);
        }
    }
    window.global::<desktop::Theme>().set_seasonal(false);
    for (width, text_scale, columns) in [
        (800, 100, 4),
        (880, 100, 3),
        (1280, 100, 6),
        (950, 150, 2),
        (880, 200, 1),
    ] {
        data.set_text_scale(text_scale);
        adapter.set_size(slint::PhysicalSize::new(width, 700));
        advance(&clock, Duration::from_millis(300));
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, 700);
        let bounds = targets.borrow();
        let cards = (1..=5)
            .map(|index| &bounds[&format!("node:node-{index}")])
            .collect::<Vec<_>>();
        for (index, card) in cards.iter().enumerate() {
            assert!(
                (card[0] - cards[index % columns][0]).abs() < 1.,
                "width={width} scale={text_scale} expected {columns} columns: index={index} card={card:?} row0={:?}",
                cards[index % columns]
            );
        }
        if columns < 5 {
            assert!(
                cards[columns][1] > cards[0][1] + cards[0][3],
                "width={width} scale={text_scale} expected wrap after {columns} columns"
            );
        }
    }
    data.set_text_scale(100);
    window.hide().unwrap();
}

#[test]
fn yaml_editor_status_does_not_move_the_viewport_or_actions() {
    let (adapter, clock) = headless(800, 450);
    let window = DesktopYamlProbe::new().unwrap();
    let document = window.global::<YamlDocument>();
    document.set_mode(1);
    document.set_loaded(true);
    document.set_text("dns:\n    enable: true".into());
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    window.show().unwrap();
    let mut baseline = None;
    for (busy, writing, error, protected) in [
        (false, false, "", false),
        (true, false, "", false),
        (false, true, "", false),
        (
            false,
            false,
            "A long validation error with more detail than the footer can fit.\nAnother line.\nA third line.",
            false,
        ),
        (false, false, "", true),
        (false, false, "", false),
    ] {
        document.set_busy(busy);
        document.set_writing(writing);
        document.set_error(error.into());
        document.set_protected(protected);
        advance(&clock, Duration::from_millis(300));
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, 800, 450);
        let bounds = targets.borrow();
        let current = [
            "yaml-editor-viewport",
            "yaml-editor-footer",
            "yaml-find",
            "yaml-apply",
        ]
        .map(|key| bounds[key].clone());
        assert_eq!(&current, baseline.get_or_insert_with(|| current.clone()));
    }
    window.hide().unwrap();
}

#[test]
fn yaml_drag_selection_scrolls_at_a_capped_speed_and_accepts_the_wheel() {
    const LINE: usize = "k000: value\n".len();
    let (adapter, clock) = headless(800, 450);
    let window = DesktopYamlProbe::new().unwrap();
    let document = window.global::<YamlDocument>();
    document.set_mode(1);
    document.set_loaded(true);
    document.set_text(
        (0..400)
            .map(|i| format!("k{i:03}: value\n"))
            .collect::<String>()
            .into(),
    );
    let cursor = Rc::new(Cell::new(0usize));
    let located = cursor.clone();
    document.on_locate(move |offset| located.set(offset as usize));
    // Mirrors the desktop host: replay the last pointer after a scroll.
    let weak = window.as_weak();
    document.on_pointer_nudge(move || {
        let window = weak.upgrade().unwrap();
        let document = window.global::<YamlDocument>();
        window.window().dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(document.get_pointer_x(), document.get_pointer_y()),
        });
    });
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    window.show().unwrap();
    frame(&adapter, 800, 450);
    advance(&clock, Duration::from_millis(300));
    let viewport = targets.borrow()["yaml-editor-viewport"].clone();
    let line = || cursor.get() / LINE;
    let pointer = |x: f32, y: f32| {
        document.set_pointer_x(x);
        document.set_pointer_y(y);
        window.window().dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(x, y),
        });
    };
    let x = viewport[0] + 120.0;
    let start = LogicalPosition::new(x, viewport[1] + 30.0);
    document.set_pointer_held(true);
    document.set_pointer_x(start.x);
    document.set_pointer_y(start.y);
    window.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    // Hold past the flick gesture window so the move is a text selection.
    advance(&clock, Duration::from_millis(600));
    pointer(x, viewport[1] + 60.0);
    assert!(document.get_selecting());

    // A held pointer past the edge must not feed back into instant jumps.
    let below = viewport[1] + viewport[3] + 30.0;
    pointer(x, below);
    let edge = line();
    pointer(x, below);
    pointer(x, below);
    assert_eq!(line(), edge);

    advance(&clock, Duration::from_millis(160));
    let timed = line();
    assert!(timed > edge && timed - edge <= 10, "{edge} -> {timed}");

    document.set_wheel_x(0.0);
    document.set_wheel_y(-600.0);
    document.set_wheel_serial(document.get_wheel_serial() + 1);
    advance(&clock, Duration::from_millis(20));
    let wheeled = line();
    assert!(wheeled >= timed + 20, "{timed} -> {wheeled}");

    document.set_pointer_held(false);
    document.set_selecting(false);
    window
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position: LogicalPosition::new(x, below),
            button: PointerEventButton::Left,
        });
    advance(&clock, Duration::from_millis(200));
    assert_eq!(line(), wheeled);
    window.hide().unwrap();
}

#[test]
fn node_pagination_returns_to_the_first_row_before_showing_a_one_node_page() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(1);
    data.set_ready(true);
    data.set_running(true);
    window.global::<desktop::PageViews>().set_nodes_list(true);
    let nodes = Rc::new(slint::VecModel::default());
    let group = desktop::GroupItem {
        id: "Proxy".into(),
        title: "Proxy".into(),
        expanded: true,
        next: true,
        nodes: nodes.clone().into(),
        ..Default::default()
    };
    let groups = Rc::new(slint::VecModel::from(vec![group.clone()]));
    data.set_groups(groups.clone().into());
    let node = |index| desktop::NodeItem {
        group: "Proxy".into(),
        name: format!("node-{index}").into(),
        kind: "Direct".into(),
        valid: true,
        ..Default::default()
    };
    let first_page = move || {
        (1..=60)
            .step_by(2)
            .map(|index| desktop::NodePair {
                left: node(index),
                right: node(index + 1),
            })
            .collect::<Vec<_>>()
    };
    nodes.set_vec(first_page());
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    let turns = Rc::new(Cell::new(0));
    let dispatched = turns.clone();
    let weak = window.as_weak();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, id, next| {
            if intent == desktop::Intent::GroupPage {
                assert_eq!(id, "Proxy");
                dispatched.set(dispatched.get() + 1);
                let mut group = group.clone();
                group.next = next != "true";
                group.previous = !group.next;
                nodes.set_vec(if group.next {
                    first_page()
                } else {
                    vec![desktop::NodePair {
                        left: node(61),
                        ..Default::default()
                    }]
                });
                groups.set_row_data(0, group);
                assert!(
                    weak.upgrade()
                        .unwrap()
                        .global::<desktop::UiData>()
                        .get_scroll_proxies()
                        > -100.
                );
            }
        });
    window.show().unwrap();
    let render = || {
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision() + 1);
        frame(&adapter, 950, 700);
        advance(&clock, Duration::ZERO);
    };
    let click = |key: &str| {
        let bounds = targets.borrow()[key].clone();
        assert!(
            bounds[1] > 0. && bounds[1] + bounds[3] <= 700.,
            "{bounds:?}"
        );
        let position = LogicalPosition::new(bounds[0] + bounds[2] / 2., bounds[1] + bounds[3] / 2.);
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            window.window().dispatch_event(event);
        }
    };
    advance(&clock, Duration::from_millis(300));
    render();
    data.set_scroll_proxies(-100_000.);
    render();
    let start = data.get_scroll_proxies();
    assert!(start < -400.);
    click("group-node-next:Proxy");
    advance(&clock, Duration::from_millis(80));
    render();
    assert_eq!(turns.get(), 0);
    assert!((start..-100.).contains(&data.get_scroll_proxies()));
    advance(&clock, Duration::from_millis(240));
    render();
    assert_eq!(turns.get(), 1);
    let bounds = targets.borrow()["node:node-61"].clone();
    assert!(
        bounds[1] >= 0. && bounds[1] + bounds[3] < 700.,
        "{bounds:?}"
    );
    window.global::<desktop::Motion>().set_reduced_motion(true);
    click("group-node-previous:Proxy");
    advance(&clock, Duration::ZERO);
    assert_eq!(turns.get(), 2);
    window.hide().unwrap();
}

#[test]
fn desktop_connections_cancel_close_when_a_refresh_replaces_the_pressed_row() {
    use i_slint_core::{input::TouchPhase, lengths::LogicalPoint, platform::InternalEvent};
    use peko_client_ui::models::reconcile;

    let (adapter, clock) = headless(1050, 540);
    let desktop = DesktopConnectionsProbe::new().unwrap();
    let original: Vec<_> = (0..12)
        .map(|index| ConnectionItem {
            id: index.to_string().into(),
            host: format!("host-{index}.example:443").into(),
            ..Default::default()
        })
        .collect();
    let connections = Rc::new(slint::VecModel::from(original.clone()));
    desktop.set_connections(connections.clone().into());
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let observed = targets.clone();
    let geometry = desktop.global::<UiGeometry>();
    geometry.on_measured(move |key, bounds| {
        observed
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    geometry.set_enabled(true);
    let requests = Rc::new(RefCell::new(Vec::new()));
    let observed = requests.clone();
    desktop
        .global::<UiActions>()
        .on_dispatch(move |intent, id, _| observed.borrow_mut().push((intent, id.to_string())));
    desktop.show().unwrap();
    let render = || {
        advance(&clock, Duration::ZERO);
        frame(&adapter, 1050, 540);
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision() + 1);
        frame(&adapter, 1050, 540);
        advance(&clock, Duration::ZERO);
    };
    let close_position = |id: &str| {
        let measured = targets.borrow();
        let bounds = &measured[&format!("connection-close:{id}")];
        LogicalPoint::new(bounds[0] + bounds[2] / 2., bounds[1] + bounds[3] / 2.)
    };
    let pointer = |position: LogicalPoint, down, touch| {
        let mouse = LogicalPosition::new(position.x, position.y);
        let event = match (down, touch) {
            (_, true) => WindowEvent::internal(InternalEvent::Touch {
                id: 1,
                position,
                phase: if down {
                    TouchPhase::Started
                } else {
                    TouchPhase::Ended
                },
                event_time: None,
                history: Default::default(),
            }),
            (true, false) => WindowEvent::PointerPressed {
                position: mouse,
                button: PointerEventButton::Left,
            },
            (false, false) => WindowEvent::PointerReleased {
                position: mouse,
                button: PointerEventButton::Left,
            },
        };
        desktop.window().dispatch_event(event);
    };
    for (change_after_ms, release_after_ms, shrink, touch) in [
        (30, 0, false, false),
        (30, 250, false, true),
        (150, 250, false, false),
        (30, 0, true, true),
        (150, 250, true, false),
    ] {
        reconcile(&connections, original.clone());
        desktop.set_page_offset(60);
        render();
        advance(&clock, Duration::from_millis(300));
        let position = close_position("0");
        pointer(position, true, touch);
        advance(&clock, Duration::from_millis(change_after_ms));
        let mut replacement = original.clone();
        replacement.swap(0, 1);
        if shrink {
            replacement.truncate(1);
            desktop.set_page_offset(0);
        }
        reconcile(&connections, replacement);
        render();
        assert_eq!(close_position("1"), position);
        advance(&clock, Duration::from_millis(release_after_ms));
        pointer(position, false, touch);
        assert!(
            requests.borrow().is_empty(),
            "refresh after {change_after_ms} ms, release {release_after_ms} ms later (shrink={shrink}, touch={touch}): {:?}",
            requests.borrow()
        );

        advance(&clock, Duration::from_millis(300));
        pointer(position, true, touch);
        pointer(position, false, touch);
        assert_eq!(
            requests.borrow_mut().drain(..).collect::<Vec<_>>(),
            [(Intent::CloseConnection, "1".to_owned())],
            "fresh click after refresh at {change_after_ms} ms (shrink={shrink}, touch={touch})"
        );
    }

    let position = close_position("1");
    for click in 0..3 {
        pointer(position, true, true);
        for sample in 0..5 {
            advance(&clock, Duration::from_millis(30));
            let mut same_connection = connections.row_data(0).unwrap();
            same_connection.down = format!("{} B/s", click * 5 + sample).into();
            connections.set_row_data(0, same_connection);
            render();
        }
        pointer(position, false, true);
        assert_eq!(
            requests.borrow_mut().drain(..).collect::<Vec<_>>(),
            [(Intent::CloseConnection, "1".to_owned())],
            "rate refresh must not interrupt the current connection's close action"
        );
    }

    reconcile(&connections, original.clone());
    render();
    advance(&clock, Duration::from_millis(300));
    let position = close_position("2");
    pointer(position, true, true);
    advance(&clock, Duration::from_millis(30));
    reconcile(&connections, Vec::new());
    render();
    advance(&clock, Duration::from_millis(150));
    let mut replacement = original[..4].to_vec();
    replacement.swap(2, 3);
    reconcile(&connections, replacement);
    render();
    advance(&clock, Duration::from_millis(300));
    assert_eq!(close_position("3"), position);
    pointer(position, false, true);
    assert!(requests.borrow().is_empty());
    desktop.hide().unwrap();
}

#[test]
fn desktop_connections_keyboard_and_accessibility_close_the_intended_row() {
    use i_slint_core::{
        accessibility::{
            AccessibilityAction, AccessibleStringProperty, SupportedAccessibilityAction,
            accessible_descendents, nearest_accessible_item,
        },
        items::ItemRc,
        window::WindowInner,
    };
    use peko_client_ui::models::reconcile;

    let (adapter, clock) = headless(1050, 540);
    let desktop = DesktopConnectionsProbe::new().unwrap();
    let mut rows: Vec<_> = ["first", "second"]
        .into_iter()
        .map(|id| ConnectionItem {
            id: id.into(),
            host: format!("{id}.example:443").into(),
            ..Default::default()
        })
        .collect();
    let connections = Rc::new(slint::VecModel::from(rows.clone()));
    desktop.set_connections(connections.clone().into());
    let requests = Rc::new(RefCell::new(Vec::new()));
    let observed = requests.clone();
    desktop
        .global::<UiActions>()
        .on_dispatch(move |intent, id, _| observed.borrow_mut().push((intent, id.to_string())));
    desktop.show().unwrap();
    frame(&adapter, 1050, 540);
    advance(&clock, Duration::from_millis(300));

    fn find_close(item: &ItemRc) -> Option<ItemRc> {
        accessible_descendents(item).find_map(|child| {
            if child
                .accessible_string_property(AccessibleStringProperty::Label)
                .is_some_and(|label| label == "关闭")
            {
                Some(child)
            } else {
                find_close(&child)
            }
        })
    }

    let window = WindowInner::from_pub(desktop.window());
    let tree = ItemRc::new_root(window.component());
    let press = |key: slint::platform::Key| {
        desktop
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
        desktop
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
    };
    let tab_to = |button: &ItemRc| {
        for _ in 0..6 {
            press(slint::platform::Key::Tab);
            if window
                .focus_item
                .borrow()
                .upgrade()
                .is_some_and(|item| &nearest_accessible_item(item) == button)
            {
                return;
            }
        }
        panic!("Tab did not reach the connection close button");
    };
    let expect_close = |id: &str| {
        assert_eq!(
            requests.borrow_mut().drain(..).collect::<Vec<_>>(),
            [(Intent::CloseConnection, id.to_owned())]
        );
    };

    let original = find_close(&tree).expect("first close button");
    tab_to(&original);
    press(slint::platform::Key::Return);
    expect_close("first");
    assert!(
        original
            .supported_accessibility_actions()
            .contains(SupportedAccessibilityAction::Default)
    );
    original.accessible_action(&AccessibilityAction::Default);
    expect_close("first");

    rows.swap(0, 1);
    reconcile(&connections, rows);
    frame(&adapter, 1050, 540);
    advance(&clock, Duration::from_millis(300));
    press(slint::platform::Key::Return);
    assert!(
        requests.borrow().is_empty(),
        "focus from before the reorder"
    );
    original.accessible_action(&AccessibilityAction::Default);
    assert!(requests.borrow().is_empty(), "item from before the reorder");

    let current = find_close(&tree).expect("reordered first close button");
    tab_to(&current);
    press(slint::platform::Key::Return);
    expect_close("second");
    current.accessible_action(&AccessibilityAction::Default);
    expect_close("second");

    desktop.set_protected(true);
    frame(&adapter, 1050, 540);
    press(slint::platform::Key::Return);
    current.accessible_action(&AccessibilityAction::Default);
    assert!(requests.borrow().is_empty(), "protection is active");
    desktop.hide().unwrap();
}

#[test]
fn desktop_logs_keep_focus_for_the_same_record_and_reject_a_replaced_row() {
    use i_slint_core::{
        accessibility::{
            AccessibilityAction, AccessibleStringProperty, accessible_descendents,
            nearest_accessible_item,
        },
        items::ItemRc,
        window::WindowInner,
    };
    use peko_client_ui::models::reconcile;

    let (adapter, clock) = headless(950, 540);
    let desktop = DesktopLogsProbe::new().unwrap();
    let mut rows: Vec<_> = ["first", "second"]
        .into_iter()
        .map(|name| LogItem {
            message: format!("display {name}").into(),
            original: format!("raw {name}").into(),
            ..Default::default()
        })
        .collect();
    let logs = Rc::new(slint::VecModel::from(rows.clone()));
    desktop.set_logs(logs.clone().into());
    let requests = Rc::new(RefCell::new(Vec::new()));
    let observed = requests.clone();
    desktop
        .global::<UiActions>()
        .on_dispatch(move |intent, value, _| {
            observed.borrow_mut().push((intent, value.to_string()))
        });
    desktop.show().unwrap();
    frame(&adapter, 950, 540);
    advance(&clock, Duration::from_millis(300));

    fn find_log(item: &ItemRc, label: &str) -> Option<ItemRc> {
        accessible_descendents(item).find_map(|child| {
            if child
                .accessible_string_property(AccessibleStringProperty::Label)
                .is_some_and(|value| value == label)
            {
                Some(child)
            } else {
                find_log(&child, label)
            }
        })
    }

    let window = WindowInner::from_pub(desktop.window());
    let tree = ItemRc::new_root(window.component());
    let press = |key: slint::platform::Key| {
        desktop
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
        desktop
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
    };
    let tab_to = |row: &ItemRc| {
        for _ in 0..20 {
            press(slint::platform::Key::Tab);
            if window
                .focus_item
                .borrow()
                .upgrade()
                .is_some_and(|item| &nearest_accessible_item(item) == row)
            {
                return;
            }
        }
        panic!("Tab did not reach the log row");
    };
    let expect_detail = |value: &str| {
        assert_eq!(
            requests.borrow_mut().drain(..).collect::<Vec<_>>(),
            [(Intent::LogDetail, value.to_owned())]
        );
    };

    let original = find_log(&tree, "display first").expect("first log row");
    tab_to(&original);
    press(slint::platform::Key::Return);
    expect_detail("raw first");
    original.accessible_action(&AccessibilityAction::Default);
    expect_detail("raw first");

    rows[0].message = "translated first".into();
    reconcile(&logs, rows.clone());
    frame(&adapter, 950, 540);
    press(slint::platform::Key::Return);
    expect_detail("raw first");

    rows.remove(0);
    reconcile(&logs, rows);
    frame(&adapter, 950, 540);
    press(slint::platform::Key::Return);
    assert!(
        requests.borrow().is_empty(),
        "focus from the removed record: {:?}",
        requests.borrow()
    );
    original.accessible_action(&AccessibilityAction::Default);
    assert!(requests.borrow().is_empty(), "removed accessible item");

    let current = find_log(&tree, "display second").expect("remaining log row");
    tab_to(&current);
    press(slint::platform::Key::Return);
    expect_detail("raw second");
    current.accessible_action(&AccessibilityAction::Default);
    expect_detail("raw second");
    desktop.hide().unwrap();
}

#[test]
fn desktop_ip_report_stacks_cards_at_their_own_height() {
    let (adapter, clock) = headless(950, 700);
    let probe = DesktopIpReportProbe::new().unwrap();
    let targets = Rc::new(RefCell::new(
        std::collections::BTreeMap::<String, Vec<f32>>::new(),
    ));
    let observed = targets.clone();
    let geometry = probe.global::<UiGeometry>();
    geometry.on_measured(move |key, bounds| {
        observed
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect());
    });
    geometry.set_enabled(true);
    probe.show().unwrap();
    for (width, scale, columns) in [(950, 1., 2), (950, 1.5, 1), (1280, 1., 3)] {
        adapter.set_size(slint::PhysicalSize::new(width, 700));
        probe.set_text_scale(scale);
        advance(&clock, Duration::from_millis(300));
        frame(&adapter, width as usize, 700);
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, 700);
        let bounds = targets.borrow();
        let cards = ["AI", "全球", "日本", "香港", "欧洲", "台湾", "美国"]
            .map(|id| &bounds[&format!("ip-category:{id}")]);
        for (index, card) in cards.iter().enumerate().skip(columns) {
            let above = cards[index - columns];
            assert!((card[0] - above[0]).abs() < 1.);
            assert!((card[1] - above[1] - above[3] - 12.).abs() < 1.);
        }
        if columns > 1 {
            assert!((cards[0][1] - cards[1][1]).abs() < 1.);
            assert!(cards[columns][1] > cards[columns + 1][1]);
        }
    }
    probe.hide().unwrap();
}

#[test]
fn desktop_network_toolbox_keeps_a_stable_detail_viewport() {
    let (adapter, clock) = headless(950, 700);
    let desktop = DesktopNetworkToolboxProbe::new().unwrap();
    let targets = Rc::new(RefCell::new(
        std::collections::BTreeMap::<String, Vec<f32>>::new(),
    ));
    let observed = targets.clone();
    desktop
        .global::<UiGeometry>()
        .on_measured(move |key, bounds| {
            observed
                .borrow_mut()
                .insert(key.to_string(), bounds.iter().collect());
        });
    desktop.global::<UiGeometry>().set_enabled(true);
    desktop.set_results(Rc::new(slint::VecModel::from(vec!["结果 · 示例".into()])).into());
    desktop.show().unwrap();
    for (width, height, scale) in [(800, 450, 1.3), (950, 700, 1.), (1280, 800, 1.)] {
        adapter.set_size(slint::PhysicalSize::new(width, height));
        desktop.set_text_scale(scale);
        let mut baseline = None;
        for tool in [0, 4, 9, 10, 11] {
            desktop.set_tool(tool);
            advance(&clock, Duration::from_millis(300));
            frame(&adapter, width as usize, height as usize);
            targets.borrow_mut().clear();
            let geometry = desktop.global::<UiGeometry>();
            geometry.set_revision(geometry.get_revision().wrapping_add(1));
            frame(&adapter, width as usize, height as usize);
            let bounds = targets.borrow();
            let viewport = &bounds["network-detail-viewport"];
            let expected_width = *baseline.get_or_insert(viewport[2]);
            assert!((viewport[2] - expected_width).abs() < 2., "{viewport:?}");
            assert!(viewport[2] > width as f32 / 2., "{viewport:?}");
            assert!((viewport[0] + viewport[2] - width as f32).abs() < 2.);
        }
    }
    desktop.hide().unwrap();
}

#[test]
fn desktop_drag_starts_immediately_and_respects_busy_state() {
    let (adapter, _clock) = headless(300, 240);
    let desktop = DesktopDragProbe::new().unwrap();
    desktop.show().unwrap();
    frame(&adapter, 300, 240);
    let press = || {
        desktop
            .window()
            .dispatch_event(WindowEvent::PointerPressed {
                position: LogicalPosition::new(12., 24.),
                button: PointerEventButton::Left,
            })
    };
    let release = || {
        desktop
            .window()
            .dispatch_event(WindowEvent::PointerReleased {
                position: LogicalPosition::new(12., 184.),
                button: PointerEventButton::Left,
            })
    };
    press();
    assert!(
        desktop.get_started(),
        "desktop dragging must not require a long press"
    );
    desktop.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(12., 184.),
    });
    release();
    assert_eq!(desktop.get_delta(), 2);
    desktop.set_delta(99);
    press();
    desktop.window().dispatch_event(WindowEvent::KeyPressed {
        text: slint::platform::Key::Escape.into(),
    });
    release();
    assert!(desktop.get_cancelled());
    assert_eq!(
        desktop.get_delta(),
        99,
        "Escape must cancel rather than drop"
    );
    press();
    desktop.set_context("filtered".into());
    release();
    assert_eq!(
        desktop.get_delta(),
        99,
        "filtering during a desktop drag must not reorder a replacement row"
    );
    desktop.set_handle_enabled(false);
    frame(&adapter, 300, 240);
    press();
    release();
    assert_eq!(desktop.get_delta(), 99, "a busy handle must not reorder");
    desktop.hide().unwrap();
}

#[test]
fn desktop_input_composition_and_horizontal_scroll() {
    use i_slint_core::{
        accessibility::{AccessibleStringProperty, accessible_descendents},
        items::ItemRc,
        window::WindowInner,
    };

    let (adapter, clock) = headless(320, 160);
    let field = DesktopInputProbe::new().unwrap();
    field.show().unwrap();
    field.invoke_focus_field();
    let composition = |preedit: &str, committed: &str, commit: bool| {
        let mut key_event = i_slint_core::input::KeyEvent::default();
        key_event.text = committed.into();
        field.window().dispatch_event(WindowEvent::internal(
            i_slint_core::input::InternalKeyEvent {
                event_type: if commit {
                    i_slint_core::input::KeyEventType::CommitComposition
                } else {
                    i_slint_core::input::KeyEventType::UpdateComposition
                },
                preedit_text: preedit.into(),
                key_event,
                ..Default::default()
            },
        ));
        frame(&adapter, 320, 160);
    };
    assert!(field.get_placeholder());
    composition("pin", "", false);
    assert_eq!(field.get_text(), "");
    assert!(!field.get_placeholder());
    composition("", "", false);
    assert!(field.get_placeholder());
    composition("拼", "", false);
    assert!(!field.get_placeholder());
    composition("", "拼音 🙂", true);
    assert_eq!(field.get_text(), "拼音 🙂");
    assert!(!field.get_placeholder());

    let tree = ItemRc::new_root(WindowInner::from_pub(field.window()).component());
    let input = accessible_descendents(&tree)
        .find(|item| {
            item.accessible_string_property(AccessibleStringProperty::Label)
                .is_some_and(|label| label == "Desktop placeholder")
        })
        .unwrap();
    let origin_x = || input.map_to_window(Default::default()).x;
    let press = |key: slint::platform::Key| {
        field
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    };
    let move_to_edge = |start: bool| {
        use slint::platform::Key;

        if cfg!(target_os = "macos") {
            press(Key::Control);
            press(if start {
                Key::LeftArrow
            } else {
                Key::RightArrow
            });
            field.window().dispatch_event(WindowEvent::KeyReleased {
                text: Key::Control.into(),
            });
        } else {
            press(if start { Key::Home } else { Key::End });
        }
    };
    let left = origin_x();
    let suffix = format!(" https://example.test/{}終🦀", "a".repeat(200));
    composition("", &suffix, true);
    let draft = format!("拼音 🙂{suffix}");
    assert_eq!(field.get_text(), draft);
    assert!(origin_x() < left - 300.);
    move_to_edge(true);
    assert_eq!(origin_x(), left);
    field.window().dispatch_event(WindowEvent::PointerScrolled {
        position: LogicalPosition::new(100., 95.),
        delta_x: -160.,
        delta_y: 0.,
    });
    advance(&clock, Duration::from_millis(300));
    assert!(origin_x() < left - 100.);
    assert_eq!(field.get_text(), draft);
    move_to_edge(false);
    press(slint::platform::Key::Backspace);
    assert_eq!(field.get_text(), draft.strip_suffix('🦀').unwrap());
    field.set_text("".into());
    frame(&adapter, 320, 160);
    assert!(field.get_placeholder());
    assert_eq!(origin_x(), left);
    field.hide().unwrap();
}

#[test]
fn desktop_shared_controls_follow_modal_notice_and_focus() {
    let (adapter, clock) = headless(320, 160);
    let probe = DesktopControlAccessProbe::new().unwrap();
    probe.show().unwrap();
    frame(&adapter, 320, 160);
    let click = || {
        for event in [
            WindowEvent::PointerPressed {
                position: LogicalPosition::new(30., 25.),
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position: LogicalPosition::new(30., 25.),
                button: PointerEventButton::Left,
            },
        ] {
            probe.window().dispatch_event(event);
        }
    };
    click();
    assert_eq!(probe.get_clicks(), 1);
    probe.set_modal(1);
    frame(&adapter, 320, 160);
    click();
    assert_eq!(probe.get_clicks(), 1);
    probe.set_modal(10);
    frame(&adapter, 320, 160);
    click();
    assert_eq!(probe.get_clicks(), 2);
    probe.set_modal(0);
    probe.set_notice("critical".into());
    probe.set_notice_critical(true);
    frame(&adapter, 320, 160);
    click();
    assert_eq!(probe.get_clicks(), 2);
    probe.set_notice_critical(false);
    frame(&adapter, 320, 160);
    click();
    assert_eq!(probe.get_clicks(), 3);
    probe.set_focus_target("test-field".into());
    probe.set_focus_revision(1);
    advance(&clock, Duration::from_millis(20));
    frame(&adapter, 320, 160);
    probe
        .window()
        .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
    assert_eq!(probe.get_text(), "x");
    probe.hide().unwrap();
}

#[test]
fn panel_shadow_ring_matches_the_built_in_shadow_at_every_scale() {
    let (adapter, _clock) = headless(320, 220);
    let probe = PanelShadowProbe::new().unwrap();
    probe.show().unwrap();
    // Every panel shadow Peko uses, including dialog, menu, card, and notice overrides.
    for (blur, offset, radius) in [
        (8., 1., 18.),
        (14., 3., 18.),
        (6., 1., 16.),
        (12., 2., 10.),
        (22., 6., 12.),
        (26., 6., 20.),
        (36., 10., 20.),
        (8., 1., 0.),
    ] {
        for palette in 0..4 {
            for scale in [1., 1.25, 1.5, 1.75, 2.] {
                probe
                    .window()
                    .dispatch_event(WindowEvent::ScaleFactorChanged {
                        scale_factor: scale,
                    });
                let (width, height) = ((320. * scale) as usize, (220. * scale) as usize);
                adapter.set_size(slint::PhysicalSize::new(width as u32, height as u32));
                probe.set_blur(blur);
                probe.set_offset(offset);
                probe.set_radius(radius);
                probe.set_palette(palette);
                probe.set_reference(true);
                let reference = frame(&adapter, width, height);
                probe.set_reference(false);
                let ring = frame(&adapter, width, height);
                let difference = reference
                    .iter()
                    .zip(&ring)
                    .map(|(a, b)| {
                        a.r.abs_diff(b.r)
                            .max(a.g.abs_diff(b.g))
                            .max(a.b.abs_diff(b.b))
                    })
                    .max()
                    .unwrap();
                assert!(
                    difference <= 1,
                    "blur {blur}, palette {palette}, scale {scale}: difference {difference}"
                );
            }
        }
    }
    probe.hide().unwrap();
}

#[test]
fn desktop_scroll_clamps_after_content_and_viewport_changes() {
    let (adapter, clock) = headless(500, 240);
    let desktop = DesktopScrollProbe::new().unwrap();
    desktop.show().unwrap();
    frame(&adapter, 500, 240);
    assert!(desktop.get_extent() >= 1000.);
    let wheel = |delta_y| {
        desktop
            .window()
            .dispatch_event(WindowEvent::PointerScrolled {
                position: LogicalPosition::new(100., 100.),
                delta_x: 0.,
                delta_y,
            });
    };
    wheel(-10000.);
    advance(&clock, Duration::from_secs(1));
    frame(&adapter, 500, 240);
    assert_eq!(desktop.get_offset(), 240. - desktop.get_extent());
    wheel(10000.);
    advance(&clock, Duration::from_secs(1));
    frame(&adapter, 500, 240);
    assert_eq!(desktop.get_offset(), 0.);
    wheel(-200.);
    advance(&clock, Duration::from_secs(1));
    frame(&adapter, 500, 240);
    desktop.set_rows(0);
    frame(&adapter, 500, 240);
    assert_eq!(desktop.get_extent(), 240.);
    assert_eq!(desktop.get_offset(), 0.);
    desktop.set_rows(20);
    frame(&adapter, 500, 240);
    wheel(-200.);
    advance(&clock, Duration::from_secs(1));
    frame(&adapter, 500, 240);
    assert!(desktop.get_offset() < 0.);
    adapter.set_size(slint::PhysicalSize::new(500, 1400));
    frame(&adapter, 500, 1400);
    assert_eq!(desktop.get_offset(), 0.);
    desktop.hide().unwrap();
}

#[test]
fn desktop_mouse_wheel_scrolls_without_a_settle_animation() {
    let (adapter, _clock) = headless(500, 240);
    let desktop = DesktopScrollProbe::new().unwrap();
    desktop.show().unwrap();
    frame(&adapter, 500, 240);

    desktop
        .window()
        .dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(100., 100.),
            delta_x: 0.,
            delta_y: -120.,
        });

    assert_eq!(desktop.get_offset(), -120.);
    desktop.hide().unwrap();
}

#[test]
fn desktop_slow_scroll_stays_on_the_physical_pixel_grid() {
    use i_slint_core::{
        input::{BackendMouseEvent, TouchPhase},
        lengths::LogicalPoint,
    };

    let (adapter, clock) = headless(500, 240);
    let desktop = DesktopScrollProbe::new().unwrap();
    desktop.show().unwrap();

    let wheel_moved = |window: &slint::Window, delta_y: f32| {
        window.dispatch_event(WindowEvent::internal(BackendMouseEvent::Wheel {
            position: LogicalPoint::new(100., 100.),
            delta_x: 0.,
            delta_y,
            phase: TouchPhase::Moved,
        }));
    };

    for scale in [1.25_f32, 1.5, 1.75, 2.0] {
        desktop
            .window()
            .dispatch_event(WindowEvent::ScaleFactorChanged {
                scale_factor: scale,
            });
        let width = (500. * scale).round() as usize;
        let height = (240. * scale).round() as usize;
        adapter.set_size(slint::PhysicalSize::new(width as u32, height as u32));
        desktop
            .global::<UiGeometry>()
            .set_device_scale_factor(scale);
        desktop.set_offset(0.0);
        frame(&adapter, width, height);

        for step in 1..=8 {
            desktop
                .window()
                .dispatch_event(WindowEvent::PointerScrolled {
                    position: LogicalPosition::new(100., 100.),
                    delta_x: 0.,
                    delta_y: -0.1,
                });
            frame(&adapter, width, height);
            let expected_offset = -0.1 * step as f32;
            assert!(
                (desktop.get_offset() - expected_offset).abs() < 0.001,
                "scale {scale} step {step}: offset {} != {expected_offset}",
                desktop.get_offset()
            );
            let physical_rendered = desktop.get_rendered_offset() * scale;
            assert!(
                (physical_rendered - physical_rendered.round()).abs() < 0.002,
                "scale {scale} step {step}: rendered physical offset is {physical_rendered}"
            );
            let physical_row = desktop.get_first_row_y() * scale;
            assert!(
                (physical_row - physical_row.round()).abs() < 0.002,
                "scale {scale} step {step}: first-row physical y is {physical_row}"
            );
        }

        desktop.set_offset(0.0);
        frame(&adapter, width, height);
        wheel_moved(desktop.window(), -30.);
        let mut previous = desktop.get_offset();
        let mut moved_mid_animation = false;
        for tick in 0..20 {
            advance(&clock, Duration::from_millis(16));
            frame(&adapter, width, height);
            let current = desktop.get_offset();
            assert!(
                current <= previous + 0.001,
                "scale {scale} tick {tick}: wheel animation bounced from {previous} to {current}"
            );
            if current < -1.0 && current > -29.0 {
                moved_mid_animation = true;
            }
            let physical_row = desktop.get_first_row_y() * scale;
            assert!(
                (physical_row - physical_row.round()).abs() < 0.002,
                "scale {scale} tick {tick}: animated physical y is {physical_row}"
            );
            previous = current;
        }
        assert!(
            moved_mid_animation,
            "scale {scale}: wheel animation should progress across frames"
        );
        assert!(
            (desktop.get_offset() - (-30.0)).abs() < 0.05,
            "scale {scale}: wheel animation stalled at {} instead of -30.0",
            desktop.get_offset()
        );

        wheel_moved(desktop.window(), -25.);
        advance(&clock, Duration::from_millis(48));
        frame(&adapter, width, height);
        wheel_moved(desktop.window(), -25.);
        for _ in 0..20 {
            advance(&clock, Duration::from_millis(16));
            frame(&adapter, width, height);
            let physical_row = desktop.get_first_row_y() * scale;
            assert!(
                (physical_row - physical_row.round()).abs() < 0.002,
                "scale {scale}: chained animated physical y is {physical_row}"
            );
        }
        assert!(
            (desktop.get_offset() - (-80.0)).abs() < 0.1,
            "scale {scale}: chained wheel animation stalled at {} instead of -80.0",
            desktop.get_offset()
        );
    }

    desktop.hide().unwrap();

    let list_probe = DesktopListScrollProbe::new().unwrap();
    list_probe.show().unwrap();
    let scale = 1.25_f32;
    let width = (500. * scale).round() as usize;
    let height = (240. * scale).round() as usize;
    list_probe
        .window()
        .dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: scale,
        });
    adapter.set_size(slint::PhysicalSize::new(width as u32, height as u32));
    list_probe
        .global::<UiGeometry>()
        .set_device_scale_factor(scale);
    frame(&adapter, width, height);
    wheel_moved(list_probe.window(), -60.);
    for _ in 0..20 {
        advance(&clock, Duration::from_millis(16));
        frame(&adapter, width, height);
        let physical_rendered = list_probe.get_rendered_offset() * scale;
        assert!(
            (physical_rendered - physical_rendered.round()).abs() < 0.002,
            "ListView physical rendered offset is {physical_rendered}"
        );
    }
    assert!(
        (list_probe.get_offset() - (-60.0)).abs() < 0.1,
        "ListView wheel animation stalled at {} instead of -60.0",
        list_probe.get_offset()
    );
    list_probe
        .global::<UiGeometry>()
        .set_device_scale_factor(1.0);
    list_probe.hide().unwrap();
}

#[test]
fn settings_navigation_switches_categories_and_preserves_drafts() {
    let (adapter, clock) = headless(740, 460);
    let settings = SettingsScrollProbe::new().unwrap();
    settings.set_draft("7897".into());
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured_targets = targets.clone();
    settings
        .global::<UiGeometry>()
        .on_measured(move |key, bounds| {
            measured_targets
                .borrow_mut()
                .insert(key.to_string(), bounds.iter().collect::<Vec<f32>>());
        });
    let geometry = settings.global::<UiGeometry>();
    geometry.set_enabled(true);
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    settings.show().unwrap();
    frame(&adapter, 740, 460);
    advance(&clock, Duration::from_secs(1));
    let active_section = |pixels: &[slint::Rgb8Pixel]| {
        let selected = settings.get_selected_color();
        let selected = slint::Rgb8Pixel::new(selected.red(), selected.green(), selected.blue());
        let bounds = targets.borrow();
        let highlighted: Vec<_> = (0..6)
            .filter(|&index| {
                let target = &bounds[&format!("settings-section:{index}")];
                let horizontal = (target[0] + 6.) as usize;
                let vertical = (target[1] + target[3] / 2.) as usize;
                pixels[vertical * 740 + horizontal] == selected
            })
            .collect();
        assert_eq!(highlighted.len(), 1);
        highlighted[0]
    };
    assert_eq!(active_section(&frame(&adapter, 740, 460)), 0);
    assert_eq!(settings.get_active_section(), 0);
    for expected in [1, 2, 3, 4, 5, 0] {
        let bounds = targets.borrow()[&format!("settings-section:{expected}")].clone();
        let position = LogicalPosition::new(bounds[0] + bounds[2] / 2., bounds[1] + bounds[3] / 2.);
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            settings.window().dispatch_event(event);
        }
        advance(&clock, Duration::from_secs(1));
        assert_eq!(active_section(&frame(&adapter, 740, 460)), expected);
        assert_eq!(settings.get_active_section(), expected);
        assert_eq!(settings.get_offset(), 0.);
    }
    assert_eq!(settings.get_draft(), "7897");
    settings.hide().unwrap();
}

#[test]
fn settings_page_adapts_layout_across_widths_and_text_scales() {
    let (adapter, clock) = headless(1280, 800);
    let settings = SettingsScrollProbe::new().unwrap();
    let targets = Rc::new(RefCell::new(
        std::collections::BTreeMap::<String, Vec<f32>>::new(),
    ));
    let measured = targets.clone();
    let geometry = settings.global::<UiGeometry>();
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect());
    });
    geometry.set_enabled(true);
    settings.show().unwrap();

    // Wide viewport: settings cards stretch to the full content width instead of leaving a void on the right.
    for width in [950u32, 1280u32] {
        adapter.set_size(slint::PhysicalSize::new(width, 800));
        settings.set_text_scale(1.0);
        advance(&clock, Duration::from_millis(300));
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, 800);

        let bounds = targets.borrow();
        let guide = &bounds["settings-open-guide"];
        let language = &bounds["language"];
        let right_edge = guide[0] + guide[2];
        assert!(
            (right_edge - (width as f32 - 16.0)).abs() <= 4.0,
            "settings card did not expand to full width at {width}px: guide={guide:?}"
        );
        assert!(
            (language[0] + language[2] - right_edge).abs() <= 4.0,
            "language select right edge mismatch at {width}px: language={language:?}, guide={guide:?}"
        );
        let tab0 = &bounds["settings-section:0"];
        let tab5 = &bounds["settings-section:5"];
        assert!(
            (tab0[1] - tab5[1]).abs() <= 1.0,
            "inline tabs should stay on one row at {width}px: tab0={tab0:?}, tab5={tab5:?}"
        );
    }

    // Narrow / 1.5x text scale: FormRow controls stack below titles without clipping.
    adapter.set_size(slint::PhysicalSize::new(680, 700));
    settings.set_text_scale(1.5);
    advance(&clock, Duration::from_millis(300));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 680, 700);
    {
        let bounds = targets.borrow();
        let tab5 = &bounds["settings-section:5"];
        assert!(
            tab5[0] + tab5[2] <= 680.5,
            "inline tab overflows 680px viewport: tab5={tab5:?}"
        );
        let language = &bounds["language"];
        let guide = &bounds["settings-open-guide"];
        assert!(
            language[0] <= 20.0 && language[0] + language[2] <= 680.0,
            "stacked language select should align left within viewport: {language:?}"
        );
        assert!(
            guide[0] <= 20.0 && guide[0] + guide[2] <= 680.0,
            "stacked guide button should align left within viewport: {guide:?}"
        );
    }

    // Extra narrow width at 1.5x text scale: inline tabs and interval presets wrap cleanly inside viewport.
    settings.set_navigation_request(4);
    adapter.set_size(slint::PhysicalSize::new(540, 700));
    settings.set_text_scale(1.5);
    advance(&clock, Duration::from_millis(300));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 540, 700);
    {
        let bounds = targets.borrow();
        let tab0 = &bounds["settings-section:0"];
        let tab2 = &bounds["settings-section:2"];
        let tab5 = &bounds["settings-section:5"];
        assert!(
            tab2[1] > tab0[1] + tab0[3] - 1.0,
            "inline tabs should wrap into additional rows when narrower than single-row width: tab0={tab0:?}, tab2={tab2:?}"
        );
        assert!(
            tab5[0] + tab5[2] <= 540.5,
            "wrapped tab overflows 540px viewport: tab5={tab5:?}"
        );
        let preset_first = &bounds["subscription-interval-preset:0"];
        let preset_last = &bounds["subscription-interval-preset:1440"];
        assert!(
            preset_last[1] > preset_first[1] + preset_first[3] - 1.0,
            "interval presets should wrap into 2x2 grid when very narrow: first={preset_first:?}, last={preset_last:?}"
        );
        assert!(
            preset_last[0] + preset_last[2] <= 540.5,
            "interval preset overflows narrow viewport: {preset_last:?}"
        );
    }

    settings.hide().unwrap();
}

#[test]
fn subscriptions_keep_uniform_card_heights_without_density_toggle() {
    let (adapter, clock) = headless(950, 640);
    let page = DesktopSubscriptionsProbe::new().unwrap();
    page.set_ready(true);
    page.set_profiles(slint::ModelRc::new(slint::VecModel::from(vec![
        ProfileItem {
            id: "main".into(),
            name: "我的订阅".into(),
            source: "https://example.com/subscription/very/long/path/with/many/query/parameters?token=abcdef0123456789".into(),
            detail: "已用 2.4/100 GiB · 到期 2026-12-31 · 更新 10-15 10:30 · 这是一段非常长的附加状态文本用于测试卡片高度一致性".into(),
            active: true,
            local: false,
            builtin: false,
            plugin: false,
            plugin_label: "".into(),
        },
        ProfileItem {
            id: "backup".into(),
            name: "备用订阅".into(),
            source: "".into(),
            detail: "".into(),
            active: false,
            local: true,
            builtin: false,
            plugin: false,
            plugin_label: "".into(),
        },
    ])));
    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    page.global::<UiGeometry>().on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<f32>>());
    });
    let geometry = page.global::<UiGeometry>();
    geometry.set_enabled(true);
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    let views = page.global::<PageViews>();
    views.set_profiles_list(false);
    page.show().unwrap();
    frame(&adapter, 950, 640);
    advance(&clock, Duration::from_millis(50));
    frame(&adapter, 950, 640);

    assert!(!targets.borrow().contains_key("profiles-density"));
    assert!(!targets.borrow().contains_key("profile-detail:main"));
    assert!(targets.borrow().contains_key("profile-more-menu"));
    assert!(targets.borrow().contains_key("profile-more:main"));
    let main_bounds = targets.borrow()["profile:main"].clone();
    let backup_bounds = targets.borrow()["profile:backup"].clone();
    assert!(
        (main_bounds[3] - backup_bounds[3]).abs() < 1.0,
        "cards must keep identical height regardless of content length: main={main_bounds:?} backup={backup_bounds:?}"
    );

    let click_key = |key: &str| {
        let bounds = targets.borrow()[key].clone();
        assert!(bounds[2] > 0. && bounds[3] > 0., "{key}: {bounds:?}");
        let position = LogicalPosition::new(bounds[0] + bounds[2] / 2., bounds[1] + bounds[3] / 2.);
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            page.window().dispatch_event(event);
        }
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        advance(&clock, Duration::from_millis(250));
        frame(&adapter, 950, 640);
    };

    click_key("profiles-view");
    assert!(views.get_profiles_list());
    let add_bounds = targets.borrow()["profile-add"].clone();
    assert!(
        add_bounds[2] >= 48. && add_bounds[3] >= 32.,
        "{add_bounds:?}"
    );
    let dispatched = Rc::new(RefCell::new(Vec::<(Intent, String, String)>::new()));
    let dispatched_sink = dispatched.clone();
    page.global::<UiActions>().on_dispatch(move |intent, a, b| {
        dispatched_sink
            .borrow_mut()
            .push((intent, a.to_string(), b.to_string()));
    });
    click_key("profile-add");
    assert_eq!(
        dispatched.borrow().last().map(|d| d.0),
        Some(Intent::AddProfile)
    );
    page.hide().unwrap();
}

#[test]
fn auto_managed_proxy_group_cards_block_select_node_while_preserving_delay() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(1);
    data.set_ready(true);
    data.set_running(true);
    data.set_groups(
        Rc::new(slint::VecModel::from(vec![
            desktop::GroupItem {
                id: "Proxy".into(),
                title: "Proxy".into(),
                expanded: true,
                active_route: true,
                auto_managed: false,
                nodes: Rc::new(slint::VecModel::from(vec![desktop::NodePair {
                    left: desktop::NodeItem {
                        group: "Proxy".into(),
                        name: "sel-node".into(),
                        kind: "AnyTLS".into(),
                        selected: true,
                        valid: true,
                        ..Default::default()
                    },
                    ..Default::default()
                }]))
                .into(),
                ..Default::default()
            },
            desktop::GroupItem {
                id: "AI".into(),
                title: "AI".into(),
                expanded: true,
                active_route: false,
                auto_managed: true,
                nodes: Rc::new(slint::VecModel::from(vec![desktop::NodePair {
                    left: desktop::NodeItem {
                        group: "AI".into(),
                        name: "lb-node".into(),
                        kind: "AnyTLS".into(),
                        selected: true,
                        valid: true,
                        ..Default::default()
                    },
                    ..Default::default()
                }]))
                .into(),
                ..Default::default()
            },
        ]))
        .into(),
    );

    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });
    let events = Rc::new(RefCell::new(Vec::<(desktop::Intent, String, String)>::new()));
    let sink = events.clone();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, a, b| sink.borrow_mut().push((intent, a.into(), b.into())));

    window.show().unwrap();
    frame(&adapter, 950, 700);
    advance(&clock, Duration::from_millis(300));
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 950, 700);

    let click_at = |key: &str, rx: f32, ry: f32| {
        let bounds = targets.borrow()[key].clone();
        assert!(bounds[2] > 0. && bounds[3] > 0., "{key}: {bounds:?}");
        let position = LogicalPosition::new(bounds[0] + bounds[2] * rx, bounds[1] + bounds[3] * ry);
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            window.window().dispatch_event(event);
        }
    };

    click_at("node:sel-node", 0.15, 0.2);
    assert_eq!(
        events.borrow().as_slice(),
        &[(
            desktop::Intent::SelectNode,
            "Proxy".into(),
            "sel-node".into()
        )]
    );
    events.borrow_mut().clear();

    click_at("node:lb-node", 0.15, 0.2);
    assert!(
        events.borrow().is_empty(),
        "auto-managed group card must not dispatch select-node"
    );

    click_at("node-delay:lb-node", 0.5, 0.5);
    assert_eq!(
        events.borrow().as_slice(),
        &[(desktop::Intent::NodeDelay, "lb-node".into(), "".into())]
    );
    window.hide().unwrap();
}

#[test]
fn group_switch_policy_selector_renders_only_for_auto_groups_and_dispatches_selection() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(1);
    data.set_ready(true);
    data.set_running(true);
    data.set_group_auto_switch_policy_options(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("跟随全局（均衡）"),
            slint::SharedString::from("均衡（推荐）"),
            slint::SharedString::from("稳健（少切换）"),
            slint::SharedString::from("灵敏（并发抢跑）"),
            slint::SharedString::from("传统（仅测速）"),
        ]))
        .into(),
    );
    data.set_group_auto_switch_policy_ids(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from(""),
            slint::SharedString::from("balanced"),
            slint::SharedString::from("conservative"),
            slint::SharedString::from("sensitive"),
            slint::SharedString::from("classic"),
        ]))
        .into(),
    );
    data.set_groups(
        Rc::new(slint::VecModel::from(vec![
            desktop::GroupItem {
                id: "Auto".into(),
                title: "Auto".into(),
                detail: "Auto · 2 个节点".into(),
                switch_policy_available: true,
                switch_policy: "".into(),
                switch_policy_label: "跟随全局".into(),
                ..Default::default()
            },
            desktop::GroupItem {
                id: "Proxy".into(),
                title: "Proxy".into(),
                detail: "Selector · 2 个节点".into(),
                switch_policy_available: false,
                ..Default::default()
            },
        ]))
        .into(),
    );

    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        let bounds: Vec<f32> = bounds.iter().collect();
        if let [x, y, width, height] = bounds.as_slice()
            && *width > 0.0
            && *height > 0.0
        {
            measured
                .borrow_mut()
                .insert(key.to_string(), [*x, *y, *width, *height]);
        }
    });
    let events = Rc::new(RefCell::new(Vec::<(desktop::Intent, String, String)>::new()));
    let sink = events.clone();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, a, b| sink.borrow_mut().push((intent, a.into(), b.into())));

    let render_and_measure = || {
        advance(&clock, Duration::from_millis(300));
        frame(&adapter, 950, 700);
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, 950, 700);
    };

    window.show().unwrap();
    render_and_measure();

    {
        let targets = targets.borrow();
        let selector = targets["group-switch-policy:Auto"];
        assert!(selector[2] > 0.0 && selector[3] > 0.0);
        assert!(!targets.contains_key("group-switch-policy:Proxy"));
        let popup = targets["popup:group-switch-policy:Auto"];
        assert!(
            popup[0] >= 0.0 && popup[0] + popup[2] <= 950.0,
            "popup clipped out of viewport: {popup:?}"
        );
    }

    let click_pos = |position: LogicalPosition| {
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            window.window().dispatch_event(event);
        }
    };

    let trigger = targets.borrow()["group-switch-policy:Auto"];
    click_pos(LogicalPosition::new(
        trigger[0] + trigger[2] / 2.0,
        trigger[1] + trigger[3] / 2.0,
    ));
    render_and_measure();

    let (popup, option) = {
        let targets = targets.borrow();
        (
            targets["popup:group-switch-policy:Auto"],
            targets["option:group-switch-policy:Auto/2"],
        )
    };
    let popup_x = popup[0].clamp(0.0, (950.0 - popup[2]).max(0.0));
    let popup_y = popup[1].clamp(0.0, (700.0 - popup[3]).max(0.0));
    click_pos(LogicalPosition::new(
        popup_x + option[0] + option[2] / 2.0,
        popup_y + option[1] + option[3] / 2.0,
    ));

    assert_eq!(
        events.borrow().as_slice(),
        &[(
            desktop::Intent::GroupAutoSwitchPolicy,
            "Auto".into(),
            "conservative".into()
        )]
    );
    window.hide().unwrap();
}

#[test]
fn desktop_window_renders_subtle_outer_border_and_hides_it_when_maximized() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_dark(true);
    window.show().unwrap();
    frame(&adapter, 950, 700);
    advance(&clock, Duration::from_millis(250));

    let pixel_at = |pixels: &[slint::Rgb8Pixel], x: usize, y: usize| pixels[y * 950 + x];

    let dark_border = slint::Rgb8Pixel::new(0x26, 0x26, 0x2a);
    let light_border = slint::Rgb8Pixel::new(0xd2, 0xd2, 0xd7);
    let dark_bg = slint::Rgb8Pixel::new(0x00, 0x00, 0x00);
    let light_sidebar = slint::Rgb8Pixel::new(0xef, 0xef, 0xf2);
    let light_canvas = slint::Rgb8Pixel::new(0xf5, 0xf5, 0xf7);

    let pixels = frame(&adapter, 950, 700);
    assert_eq!(pixel_at(&pixels, 475, 0), dark_border);
    assert_eq!(pixel_at(&pixels, 475, 699), dark_border);
    assert_eq!(pixel_at(&pixels, 0, 350), dark_border);
    assert_eq!(pixel_at(&pixels, 949, 350), dark_border);
    assert_eq!(pixel_at(&pixels, 940, 690), dark_bg);

    window.set_window_corner_radius(22.0);
    let pixels = frame(&adapter, 950, 700);
    assert_eq!(pixel_at(&pixels, 0, 0), dark_bg);
    assert_eq!(pixel_at(&pixels, 475, 0), dark_border);
    assert_eq!(pixel_at(&pixels, 475, 1), dark_bg);

    window.window().set_maximized(true);
    let pixels = frame(&adapter, 950, 700);
    assert_eq!(pixel_at(&pixels, 475, 0), dark_bg);

    window.window().set_maximized(false);
    window.set_window_corner_radius(0.0);
    data.set_dark(false);
    frame(&adapter, 950, 700);
    advance(&clock, Duration::from_millis(250));

    let pixels = frame(&adapter, 950, 700);
    assert_eq!(pixel_at(&pixels, 475, 0), light_border);
    assert_eq!(pixel_at(&pixels, 475, 699), light_border);
    assert_eq!(pixel_at(&pixels, 0, 350), light_border);
    assert_eq!(pixel_at(&pixels, 949, 350), light_border);
    assert_eq!(pixel_at(&pixels, 940, 690), light_canvas);

    window.set_window_corner_radius(22.0);
    let pixels = frame(&adapter, 950, 700);
    assert_eq!(pixel_at(&pixels, 0, 0), light_sidebar);
    assert_eq!(pixel_at(&pixels, 475, 0), light_border);
    assert_eq!(pixel_at(&pixels, 475, 1), light_canvas);

    window.window().set_maximized(true);
    let pixels = frame(&adapter, 950, 700);
    assert_eq!(pixel_at(&pixels, 475, 0), light_canvas);

    window.hide().unwrap();
}

#[test]
fn desktop_window_rounded_corners_keep_continuous_border_across_dpi_scales() {
    use peko_client_ui as desktop;

    fn has_border_coverage(
        pixel: slint::Rgb8Pixel,
        bg: slint::Rgb8Pixel,
        border: slint::Rgb8Pixel,
        min_percent: i32,
    ) -> bool {
        let dr = i32::from(border.r) - i32::from(bg.r);
        let dg = i32::from(border.g) - i32::from(bg.g);
        let db = i32::from(border.b) - i32::from(bg.b);
        let len_sq = dr * dr + dg * dg + db * db;
        if len_sq == 0 {
            return true;
        }
        let pr = i32::from(pixel.r) - i32::from(bg.r);
        let pg = i32::from(pixel.g) - i32::from(bg.g);
        let pb = i32::from(pixel.b) - i32::from(bg.b);
        let dot = pr * dr + pg * dg + pb * db;
        dot * 100 >= len_sq * min_percent
    }

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_dark(true);
    window.show().unwrap();
    frame(&adapter, 950, 700);
    advance(&clock, Duration::from_millis(250));

    let dark_border = slint::Rgb8Pixel::new(0x26, 0x26, 0x2a);
    let light_border = slint::Rgb8Pixel::new(0xd2, 0xd2, 0xd7);
    let dark_bg = slint::Rgb8Pixel::new(0x00, 0x00, 0x00);
    let light_sidebar = slint::Rgb8Pixel::new(0xef, 0xef, 0xf2);
    let light_canvas = slint::Rgb8Pixel::new(0xf5, 0xf5, 0xf7);

    for dark in [true, false] {
        data.set_dark(dark);
        let border = if dark { dark_border } else { light_border };
        let left_bg = if dark { dark_bg } else { light_sidebar };
        let right_bg = if dark { dark_bg } else { light_canvas };
        advance(&clock, Duration::from_millis(250));

        for scale in [1.0_f64, 1.25, 1.5, 1.75, 2.0] {
            let w = (950.0 * scale).round() as usize;
            let h = (700.0 * scale).round() as usize;
            let radius_phys = (22.0 * scale).round().max(8.0) as i32;
            let radius_logical = ((f64::from(radius_phys) + 0.25) / scale) as f32;
            let straight_bw = ((1.0_f32 * (scale as f32)) as usize).max(1);
            let (corner_bw, corner_clip) = if straight_bw < 2 {
                (
                    ((2.0 + 0.25) / scale) as f32,
                    (f64::from(radius_phys.saturating_sub(1)) / scale) as f32,
                )
            } else {
                (0.0, 0.0)
            };

            adapter
                .window()
                .dispatch_event(WindowEvent::ScaleFactorChanged {
                    scale_factor: scale as f32,
                });
            adapter.set_size(slint::PhysicalSize::new(w as u32, h as u32));
            window.set_window_corner_radius(radius_logical);
            window.set_window_corner_border_width(corner_bw);
            window.set_window_corner_clip_extent(corner_clip);

            let pixels = frame(&adapter, w, h);
            let pixel_at = |x: usize, y: usize| pixels[y * w + x];

            assert_eq!(pixel_at(w / 2, 0), border, "top edge at {scale}x");
            assert_eq!(
                pixel_at(w / 2, straight_bw),
                right_bg,
                "top straight thickness at {scale}x"
            );
            assert_eq!(pixel_at(w / 2, h - 1), border, "bottom edge at {scale}x");
            assert_eq!(
                pixel_at(w / 2, h - 1 - straight_bw),
                right_bg,
                "bottom straight thickness at {scale}x"
            );
            assert_eq!(pixel_at(0, h / 2), border, "left edge at {scale}x");
            assert_eq!(
                pixel_at(straight_bw, h / 2),
                left_bg,
                "left straight thickness at {scale}x"
            );
            assert_eq!(pixel_at(w - 1, h / 2), border, "right edge at {scale}x");
            assert_eq!(
                pixel_at(w - 1 - straight_bw, h / 2),
                right_bg,
                "right straight thickness at {scale}x"
            );

            #[cfg(windows)]
            {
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
                    fn PtInRegion(hrgn: *mut core::ffi::c_void, x: i32, y: i32) -> i32;
                    fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
                }
                struct RegionGuard(*mut core::ffi::c_void);
                impl Drop for RegionGuard {
                    fn drop(&mut self) {
                        if !self.0.is_null() {
                            // SAFETY: `self.0` was created by `CreateRoundRectRgn` and is uniquely owned.
                            unsafe {
                                DeleteObject(self.0);
                            }
                        }
                    }
                }
                let diameter = radius_phys * 2;
                // SAFETY: creates a temporary GDI region purely for pixel hit-testing.
                let rgn = RegionGuard(unsafe {
                    CreateRoundRectRgn(0, 0, w as i32 + 1, h as i32 + 1, diameter, diameter)
                });
                assert!(!rgn.0.is_null());
                let corners = [
                    ("TL", 0_i32, 0_i32, 1_i32, 1_i32, left_bg),
                    ("TR", w as i32 - 1, 0_i32, -1_i32, 1_i32, right_bg),
                    ("BL", 0_i32, h as i32 - 1, 1_i32, -1_i32, left_bg),
                    ("BR", w as i32 - 1, h as i32 - 1, -1_i32, -1_i32, right_bg),
                ];
                for (name, ox, oy, sx, sy, bg) in corners {
                    for dy in 1..=(radius_phys + 1) {
                        for dx in 1..=(radius_phys + 1) {
                            let x = ox + sx * dx;
                            let y = oy + sy * dy;
                            // SAFETY: `rgn.0` is a valid GDI region handle.
                            let inside = unsafe { PtInRegion(rgn.0, x, y) != 0 };
                            if !inside {
                                continue;
                            }
                            // SAFETY: `rgn.0` is a valid GDI region handle.
                            let is_boundary = unsafe {
                                PtInRegion(rgn.0, x - 1, y) == 0
                                    || PtInRegion(rgn.0, x + 1, y) == 0
                                    || PtInRegion(rgn.0, x, y - 1) == 0
                                    || PtInRegion(rgn.0, x, y + 1) == 0
                            };
                            if is_boundary {
                                let px = pixel_at(x as usize, y as usize);
                                assert!(
                                    has_border_coverage(px, bg, border, 65),
                                    "{name} corner perimeter pixel ({x}, {y}) missing border at dark={dark} scale={scale}: got {px:?}, expected near {border:?} over {bg:?}"
                                );
                            }
                        }
                    }
                }
            }

            #[cfg(not(windows))]
            {
                let arc_offset = ((radius_phys as f64) * (1.0 - core::f64::consts::FRAC_1_SQRT_2))
                    .round() as usize;
                let arc_points = [
                    ("TL", arc_offset, arc_offset, left_bg),
                    ("TR", w - 1 - arc_offset, arc_offset, right_bg),
                    ("BL", arc_offset, h - 1 - arc_offset, left_bg),
                    ("BR", w - 1 - arc_offset, h - 1 - arc_offset, right_bg),
                ];
                for (name, x, y, bg) in arc_points {
                    let px = pixel_at(x, y);
                    assert!(
                        has_border_coverage(px, bg, border, 50),
                        "{name} corner diagonal pixel ({x}, {y}) missing border at dark={dark} scale={scale}: got {px:?}"
                    );
                }
            }
        }
    }

    // Maximizing removes both the straight border and all corner reinforcements even if corner metrics remain non-zero.
    adapter
        .window()
        .dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: 1.25 });
    let w = (950.0 * 1.25_f64).round() as usize;
    let h = (700.0 * 1.25_f64).round() as usize;
    adapter.set_size(slint::PhysicalSize::new(w as u32, h as u32));
    window.window().set_maximized(true);
    let pixels = frame(&adapter, w, h);
    assert_eq!(pixels[w / 2], light_canvas);
    assert_eq!(pixels[8 * w + 8], light_sidebar);

    window.hide().unwrap();
}

#[test]
fn opening_desktop_dialogs_and_notices_does_not_retrigger_window_property_sync() {
    use peko_client_ui as desktop;

    struct TrackingWindowAdapter {
        window: slint::Window,
        renderer: SoftwareRenderer,
        needs_redraw: Cell<bool>,
        size: Cell<slint::PhysicalSize>,
        property_updates: Cell<usize>,
    }

    impl TrackingWindowAdapter {
        fn new() -> Rc<Self> {
            Rc::new_cyclic(|weak: &std::rc::Weak<Self>| Self {
                window: slint::Window::new(weak.clone()),
                renderer: SoftwareRenderer::new_with_repaint_buffer_type(
                    RepaintBufferType::NewBuffer,
                ),
                needs_redraw: Default::default(),
                size: Default::default(),
                property_updates: Default::default(),
            })
        }

        fn draw_frame(&self, width: usize, height: usize) {
            let mut pixels = vec![slint::Rgb8Pixel::default(); width * height];
            self.window.request_redraw();
            if self.needs_redraw.replace(false) {
                self.renderer.render(&mut pixels, width);
            }
        }
    }

    impl WindowAdapter for TrackingWindowAdapter {
        fn window(&self) -> &slint::Window {
            &self.window
        }

        fn renderer(&self) -> &dyn Renderer {
            &self.renderer
        }

        fn size(&self) -> slint::PhysicalSize {
            self.size.get()
        }

        fn set_size(&self, size: slint::WindowSize) {
            let sf = self.window.scale_factor();
            self.size.set(size.to_physical(sf));
            self.window.dispatch_event(WindowEvent::Resized {
                size: size.to_logical(sf),
            });
        }

        fn request_redraw(&self) {
            self.needs_redraw.set(true);
        }

        fn update_window_properties(&self, properties: WindowProperties<'_>) {
            self.property_updates.set(self.property_updates.get() + 1);
            let _ = properties.title();
            let _ = properties.is_fullscreen();
            let _ = properties.is_maximized();
            let _ = properties.is_minimized();
            let _ = properties.layout_constraints();
        }
    }

    struct TrackingPlatform(Rc<TrackingWindowAdapter>, Rc<Cell<Duration>>);

    impl Platform for TrackingPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(self.0.clone())
        }

        fn duration_since_start(&self) -> Duration {
            self.1.get()
        }
    }

    let adapter = TrackingWindowAdapter::new();
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(TrackingPlatform(adapter.clone(), clock.clone())))
        .unwrap();
    adapter.window.set_size(slint::PhysicalSize::new(950, 700));

    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_ready(true);
    data.set_page(4);
    data.set_rule_profile_id("profile-1".into());
    data.set_rule_types(
        Rc::new(slint::VecModel::from(vec![slint::SharedString::from(
            "DOMAIN",
        )]))
        .into(),
    );
    data.set_shortcuts(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("广告拦截"),
            slint::SharedString::from("局域网直连"),
        ]))
        .into(),
    );
    data.set_shortcut_values(Rc::new(slint::VecModel::from(vec![true, false])).into());
    data.set_shortcut_available(Rc::new(slint::VecModel::from(vec![true, true])).into());

    window.show().unwrap();
    adapter.draw_frame(950, 700);
    advance(&clock, Duration::from_millis(250));
    adapter.draw_frame(950, 700);

    // Clear initial startup updates; dialog/notice presentation must not retrigger
    // `update_window_properties` (which on Windows invokes `SetWindowTextW` -> `WM_SETTEXT`).
    adapter.property_updates.set(0);

    for kind in [1, 3, 10] {
        data.set_modal_title("确认操作".into());
        data.set_modal_description("打开对话框不应触发原生窗口属性同步。".into());
        data.set_modal_accept(if kind == 10 {
            "".into()
        } else {
            "确定".into()
        });
        data.set_modal(kind);
        adapter.draw_frame(950, 700);
        advance(&clock, Duration::from_millis(50));
        adapter.draw_frame(950, 700);
        advance(&clock, Duration::from_millis(200));
        adapter.draw_frame(950, 700);

        data.set_modal(0);
        advance(&clock, Duration::from_millis(250));
        adapter.draw_frame(950, 700);
    }

    for (critical, error) in [(false, false), (true, true)] {
        data.set_notice("提示信息".into());
        data.set_notice_critical(critical);
        data.set_notice_error(error);
        data.set_notice_revision(data.get_notice_revision() + 1);
        adapter.draw_frame(950, 700);
        advance(&clock, Duration::from_millis(250));
        adapter.draw_frame(950, 700);

        data.set_notice("".into());
        data.set_notice_critical(false);
        data.set_notice_error(false);
        advance(&clock, Duration::from_millis(250));
        adapter.draw_frame(950, 700);
    }

    window.set_rule_shortcuts_open(true);
    adapter.draw_frame(950, 700);
    advance(&clock, Duration::from_millis(250));
    adapter.draw_frame(950, 700);
    window.set_rule_shortcuts_open(false);
    advance(&clock, Duration::from_millis(250));
    adapter.draw_frame(950, 700);

    assert_eq!(
        adapter.property_updates.get(),
        0,
        "opening or closing dialogs and notices must not dirty AppWindow::layout_info"
    );
    window.hide().unwrap();
}

#[test]
fn home_connections_align_four_left_columns_matching_connections_page() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(0);
    data.set_ready(true);
    data.set_running(true);
    data.set_connection_count("2".into());
    data.set_connections(
        Rc::new(slint::VecModel::from(vec![
            desktop::ConnectionItem {
                id: "long-1".into(),
                host: "very-long-service-subdomain.api.enterprise.example.com:8443".into(),
                detail: "tcp · 2026-12-12 13:45:00".into(),
                route: "Proxy → AutoSelect → 🇩🇪 Frankfurt Ultra Long Node Name 01".into(),
                rule: "DOMAIN-SUFFIX enterprise-super-long-domain.example.com".into(),
                down: "123.45 MiB/s".into(),
                download: "987.65 GiB".into(),
                up: "45.67 MiB/s".into(),
                upload: "123.45 GiB".into(),
                process: "browser.exe".into(),
                app_name: "browser.exe".into(),
            },
            desktop::ConnectionItem {
                id: "short-2".into(),
                host: "a.io:443".into(),
                detail: "tcp · 10:31:20".into(),
                route: "DIRECT".into(),
                rule: "MATCH".into(),
                down: "0 B/s".into(),
                download: "12 B".into(),
                up: "0 B/s".into(),
                upload: "8 B".into(),
                process: "".into(),
                app_name: "".into(),
            },
        ]))
        .into(),
    );

    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        measured
            .borrow_mut()
            .insert(key.to_string(), bounds.iter().collect::<Vec<_>>());
    });

    let dispatched = Rc::new(RefCell::new(Vec::new()));
    let actions = dispatched.clone();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, value, _| {
            actions.borrow_mut().push((intent, value.to_string()));
        });

    window.show().unwrap();

    let columns = ["host", "chain", "down", "up"];
    let expected_ratios = [0.35f32, 0.31, 0.17, 0.17];
    for (width, height) in [(950u32, 700u32), (800, 450)] {
        adapter.set_size(slint::PhysicalSize::new(width, height));
        advance(&clock, Duration::from_millis(300));
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, height as usize);

        let bounds = targets.borrow();
        let header: Vec<_> = columns
            .iter()
            .map(|col| bounds[&format!("home-connections-header:{col}")].clone())
            .collect();
        for index in 0..3 {
            assert!(
                header[index][0] < header[index + 1][0],
                "header column order broken at {width}x{height}: {header:?}"
            );
            assert!(
                header[index][0] + header[index][2] <= header[index + 1][0] + 0.5,
                "header columns overlap at {width}x{height}: {header:?}"
            );
        }
        assert!(header[0][0] >= 0.0, "{header:?}");
        assert!(header[3][0] + header[3][2] <= width as f32, "{header:?}");

        let total_width: f32 = header.iter().map(|col| col[2]).sum();
        assert!(total_width > 100.0, "unexpected total width: {total_width}");
        for (col, expected_ratio) in header.iter().zip(expected_ratios) {
            assert!(col[2] > 0.0 && col[3] > 0.0, "empty header col: {col:?}");
            let ratio = col[2] / total_width;
            assert!(
                (ratio - expected_ratio).abs() <= 0.01,
                "header col ratio {ratio} != {expected_ratio} at {width}x{height}: {col:?}"
            );
        }

        for row_index in 0..2 {
            let row: Vec<_> = columns
                .iter()
                .map(|col| bounds[&format!("home-connections-row:{row_index}:{col}")].clone())
                .collect();
            for index in 0..4 {
                assert!(
                    (row[index][0] - header[index][0]).abs() <= 1.0,
                    "row {row_index} col {index} x mismatch at {width}x{height}: row={:?} header={:?}",
                    row[index],
                    header[index]
                );
                assert!(
                    (row[index][2] - header[index][2]).abs() <= 1.0,
                    "row {row_index} col {index} width mismatch at {width}x{height}: row={:?} header={:?}",
                    row[index],
                    header[index]
                );
                assert!(row[index][3] > 0.0, "empty row col: {:?}", row[index]);
            }
            assert!(row[0][1] > header[0][1], "row {row_index} above header");
        }
    }

    adapter.set_size(slint::PhysicalSize::new(950, 950));
    advance(&clock, Duration::from_millis(300));
    targets.borrow_mut().clear();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    frame(&adapter, 950, 950);

    let row0_host = targets.borrow()["home-connections-row:0:host"].clone();
    assert!(
        row0_host[1] >= 0.0 && row0_host[1] + row0_host[3] <= 950.0,
        "row 0 outside viewport: {row0_host:?}"
    );
    let position = LogicalPosition::new(
        row0_host[0] + row0_host[2] / 2.0,
        row0_host[1] + row0_host[3] / 2.0,
    );
    window
        .window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    window.window().dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    window
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position,
            button: PointerEventButton::Left,
        });
    assert!(
        dispatched
            .borrow()
            .contains(&(desktop::Intent::Navigate, "3".to_string())),
        "clicking HomeConnections row did not navigate to connections: {:?}",
        dispatched.borrow()
    );
    window.hide().unwrap();
}

#[test]
fn application_proxy_pipeline_card_renders_ordered_blocks_and_dispatches_selection() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 700);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(10);
    data.set_ready(true);
    data.set_running(true);
    data.set_application_rules_profile("global".into());
    data.set_application_rules_profile_label("全局生效".into());
    data.set_application_rules_profile_ids(
        Rc::new(slint::VecModel::from(vec![slint::SharedString::from(
            "global",
        )]))
        .into(),
    );
    data.set_application_rules_profile_options(
        Rc::new(slint::VecModel::from(vec![slint::SharedString::from(
            "全局生效",
        )]))
        .into(),
    );
    data.set_routing_pipeline_order("default".into());
    data.set_routing_pipeline_order_label("默认：网站规则优先于应用默认".into());
    data.set_routing_pipeline_order_options(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("默认：网站规则优先于应用默认"),
            slint::SharedString::from("先应用默认，再全局网站"),
            slint::SharedString::from("全局网站优先于应用网站"),
        ]))
        .into(),
    );
    data.set_routing_pipeline_order_values(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("default"),
            slint::SharedString::from("app_default_before_global_site"),
            slint::SharedString::from("global_site_before_app_site"),
        ]))
        .into(),
    );
    data.set_routing_pipeline_ingress_summary(
        "当前内核仅对 TUN 入站生效（系统代理/PAC 本地回环未纳入应用分流）".into(),
    );
    data.set_routing_pipeline_blocks(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("置顶覆写块 · 1 条启用"),
            slint::SharedString::from("应用内网站块 · 2 条启用"),
            slint::SharedString::from("全局网站与覆写块 · 3 条启用"),
            slint::SharedString::from(
                "应用分流块 · 4 条启用 · 强制出口在此截断后续块；遵循规则仅改写底部订阅代理出口",
            ),
            slint::SharedString::from("订阅规则块 · 兜底匹配"),
        ]))
        .into(),
    );

    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        let bounds: Vec<f32> = bounds.iter().collect();
        if let [x, y, width, height] = bounds.as_slice()
            && *width > 0.0
            && *height > 0.0
        {
            measured
                .borrow_mut()
                .insert(key.to_string(), [*x, *y, *width, *height]);
        }
    });
    let events = Rc::new(RefCell::new(Vec::<(desktop::Intent, String, String)>::new()));
    let sink = events.clone();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, a, b| sink.borrow_mut().push((intent, a.into(), b.into())));

    let render_and_measure = |width: u32, height: u32| {
        adapter.set_size(slint::PhysicalSize::new(width, height));
        advance(&clock, Duration::from_millis(300));
        frame(&adapter, width as usize, height as usize);
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, height as usize);
    };
    let click_pos = |position: LogicalPosition| {
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            window.window().dispatch_event(event);
        }
    };

    window.show().unwrap();
    render_and_measure(950, 760);

    {
        let bounds = targets.borrow();
        let selector = bounds["app-proxy-pipeline-order"];
        assert!(selector[2] > 0.0 && selector[3] > 0.0);
        assert!(selector[0] >= 0.0 && selector[0] + selector[2] <= 950.0);
        assert!(!bounds.contains_key("app-proxy-pipeline-block:0"));
    }

    let toggle = targets.borrow()["app-proxy-pipeline-toggle"];
    click_pos(LogicalPosition::new(
        toggle[0] + toggle[2] / 2.0,
        toggle[1] + toggle[3] / 2.0,
    ));
    render_and_measure(950, 760);

    {
        let bounds = targets.borrow();
        let ingress = bounds["app-proxy-pipeline-ingress"];
        let mut previous_bottom = ingress[1] + ingress[3];
        for idx in 0..5 {
            let block = bounds[&format!("app-proxy-pipeline-block:{idx}")];
            assert!(
                block[2] > 0.0 && block[3] > 0.0,
                "pipeline block {idx} empty: {block:?}"
            );
            assert!(
                block[1] >= previous_bottom - 0.5,
                "pipeline block {idx} out of vertical order: block={block:?}, previous_bottom={previous_bottom}"
            );
            previous_bottom = block[1] + block[3];
        }
    }

    let trigger = targets.borrow()["app-proxy-pipeline-order"];
    click_pos(LogicalPosition::new(
        trigger[0] + trigger[2] / 2.0,
        trigger[1] + trigger[3] / 2.0,
    ));
    render_and_measure(950, 760);

    let (popup, option) = {
        let bounds = targets.borrow();
        (
            bounds["popup:app-proxy-pipeline-order"],
            bounds["option:app-proxy-pipeline-order/1"],
        )
    };
    let popup_x = popup[0].clamp(0.0, (950.0 - popup[2]).max(0.0));
    let popup_y = popup[1].clamp(0.0, (760.0 - popup[3]).max(0.0));
    click_pos(LogicalPosition::new(
        popup_x + option[0] + option[2] / 2.0,
        popup_y + option[1] + option[3] / 2.0,
    ));

    assert_eq!(
        events.borrow().as_slice(),
        &[(
            desktop::Intent::RoutingPipelineOrder,
            "app_default_before_global_site".into(),
            String::new()
        )]
    );

    let toggle = targets.borrow()["app-proxy-pipeline-toggle"];
    click_pos(LogicalPosition::new(
        toggle[0] + toggle[2] / 2.0,
        toggle[1] + toggle[3] / 2.0,
    ));
    render_and_measure(950, 760);
    assert!(!targets.borrow().contains_key("app-proxy-pipeline-block:0"));

    render_and_measure(500, 760);
    let compact_selector = targets.borrow()["app-proxy-pipeline-order"];
    assert!(
        compact_selector[0] >= 0.0 && compact_selector[0] + compact_selector[2] <= 500.0,
        "compact pipeline select clipped: {compact_selector:?}"
    );
    window.hide().unwrap();
}

#[test]
fn application_proxy_delay_buttons_and_target_select_keep_popup_open() {
    use peko_client_ui as desktop;

    let (adapter, clock) = headless(950, 760);
    let window = desktop::AppWindow::new().unwrap();
    let data = window.global::<desktop::UiData>();
    data.set_page(10);
    data.set_ready(true);
    data.set_running(true);
    data.set_application_rules_profile("global".into());
    data.set_application_rules_profile_label("全局生效".into());
    data.set_application_rules_profile_ids(
        Rc::new(slint::VecModel::from(vec![slint::SharedString::from(
            "global",
        )]))
        .into(),
    );
    data.set_application_rules_profile_options(
        Rc::new(slint::VecModel::from(vec![slint::SharedString::from(
            "全局生效",
        )]))
        .into(),
    );
    data.set_application_rules_writable(true);
    data.set_application_rules_can_test(true);
    data.set_application_rules_testing(false);
    data.set_application_rules_target_context("7".into());
    data.set_application_rules_targets(
        Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("跟随规则"),
            slint::SharedString::from("DIRECT"),
            slint::SharedString::from("REJECT"),
            slint::SharedString::from("策略组：Proxy"),
            slint::SharedString::from("节点：HK-01"),
        ]))
        .into(),
    );
    data.set_application_rules_target_groups(
        Rc::new(slint::VecModel::from(vec![
            desktop::TargetCategoryItem {
                key: "builtin".into(),
                label: "常用策略".into(),
                count: "3".into(),
                testable: false,
                testing: false,
                items: Rc::new(slint::VecModel::from(vec![
                    desktop::TargetOptionItem {
                        index: 0,
                        label: "跟随规则".into(),
                        badge: "".into(),
                        full_label: "跟随规则".into(),
                        proxy_name: "".into(),
                        delay: "".into(),
                        delay_tone: 4,
                        testing: false,
                        testable: false,
                    },
                    desktop::TargetOptionItem {
                        index: 1,
                        label: "DIRECT".into(),
                        badge: "".into(),
                        full_label: "DIRECT".into(),
                        proxy_name: "".into(),
                        delay: "".into(),
                        delay_tone: 4,
                        testing: false,
                        testable: false,
                    },
                    desktop::TargetOptionItem {
                        index: 2,
                        label: "REJECT".into(),
                        badge: "".into(),
                        full_label: "REJECT".into(),
                        proxy_name: "".into(),
                        delay: "".into(),
                        delay_tone: 4,
                        testing: false,
                        testable: false,
                    },
                ]))
                .into(),
            },
            desktop::TargetCategoryItem {
                key: "current".into(),
                label: "当前订阅".into(),
                count: "2".into(),
                testable: true,
                testing: false,
                items: Rc::new(slint::VecModel::from(vec![
                    desktop::TargetOptionItem {
                        index: 3,
                        label: "Proxy".into(),
                        badge: "策略组".into(),
                        full_label: "策略组：Proxy".into(),
                        proxy_name: "Proxy".into(),
                        delay: "42 ms".into(),
                        delay_tone: 1,
                        testing: false,
                        testable: true,
                    },
                    desktop::TargetOptionItem {
                        index: 4,
                        label: "HK-01".into(),
                        badge: "节点".into(),
                        full_label: "节点：HK-01".into(),
                        proxy_name: "HK-01".into(),
                        delay: "18 ms".into(),
                        delay_tone: 1,
                        testing: false,
                        testable: true,
                    },
                ]))
                .into(),
            },
        ]))
        .into(),
    );
    data.set_application_rules_default_target_index(3);
    data.set_application_rules_default_target_category(1);
    data.set_application_rules_default_target_label("策略组：Proxy".into());
    data.set_application_rules_default_target_proxy_name("Proxy".into());
    data.set_application_rules_default_target_delay("42 ms".into());
    data.set_application_rules_default_target_delay_tone(1);
    data.set_application_rules_default_target_testing(false);
    data.set_application_rules_default_target_testable(true);
    data.set_application_rules_rows(
        Rc::new(slint::VecModel::from(vec![desktop::ApplicationRuleItem {
            path: r"C:\Fixture\browser.exe".into(),
            name: "browser.exe".into(),
            match_scope: r"C:\Fixture\browser.exe".into(),
            match_mode: 0,
            match_mode_label: "精确路径".into(),
            match_directory: "".into(),
            can_parent_dir: false,
            can_reset_dir: false,
            target_label: "策略组：Proxy".into(),
            reject_missing: true,
            group_id: "".into(),
            group_name: "".into(),
            target_missing: false,
            passthrough: false,
            show_missing: true,
            target_index: 3,
            target_category: 1,
            route_mode: 0,
            route_mode_label: "遵循规则".into(),
            show_route_mode: true,
            custom_rule_count: 0,
            custom_rules: Rc::new(slint::VecModel::<desktop::AppCustomRuleItem>::default()).into(),
            target_proxy_name: "Proxy".into(),
            target_delay: "42 ms".into(),
            target_delay_tone: 1,
            target_testing: false,
            target_testable: true,
        }]))
        .into(),
    );

    let targets = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    let measured = targets.clone();
    let geometry = window.global::<desktop::UiGeometry>();
    geometry.set_enabled(true);
    geometry.on_measured(move |key, bounds| {
        let bounds: Vec<f32> = bounds.iter().collect();
        if let [x, y, width, height] = bounds.as_slice()
            && *width > 0.0
            && *height > 0.0
        {
            measured
                .borrow_mut()
                .insert(key.to_string(), [*x, *y, *width, *height]);
        }
    });
    let events = Rc::new(RefCell::new(Vec::<(desktop::Intent, String, String)>::new()));
    let sink = events.clone();
    window
        .global::<desktop::UiActions>()
        .on_dispatch(move |intent, a, b| sink.borrow_mut().push((intent, a.into(), b.into())));

    let render_and_measure = |width: u32, height: u32| {
        adapter.set_size(slint::PhysicalSize::new(width, height));
        advance(&clock, Duration::from_millis(300));
        frame(&adapter, width as usize, height as usize);
        targets.borrow_mut().clear();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        frame(&adapter, width as usize, height as usize);
    };
    let click_pos = |position: LogicalPosition| {
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        ] {
            window.window().dispatch_event(event);
        }
    };

    window.show().unwrap();
    render_and_measure(950, 760);

    // Expand "默认与接管" so the default outbound target and delay button are visible.
    let options_toggle = targets.borrow()["app-proxy-options-toggle"];
    click_pos(LogicalPosition::new(
        options_toggle[0] + options_toggle[2] / 2.0,
        options_toggle[1] + options_toggle[3] / 2.0,
    ));
    render_and_measure(950, 760);

    // Header, default outbound, and row delay buttons are visible and non-overlapping.
    for key in [
        "app-proxy-header-test-nodes",
        "app-proxy-default-delay",
        "desktop-application-rules-delay:0",
    ] {
        let rect = targets.borrow()[key];
        assert!(
            rect[0] >= 0.0 && rect[0] + rect[2] <= 950.0,
            "{key}: {rect:?}"
        );
        click_pos(LogicalPosition::new(
            rect[0] + rect[2] / 2.0,
            rect[1] + rect[3] / 2.0,
        ));
    }
    assert_eq!(
        events.borrow().as_slice(),
        &[
            (
                desktop::Intent::ApplicationRulesTestNodes,
                "all".into(),
                String::new()
            ),
            (desktop::Intent::NodeDelay, "Proxy".into(), String::new()),
            (desktop::Intent::NodeDelay, "Proxy".into(), String::new()),
        ]
    );
    events.borrow_mut().clear();

    // Open rule row TargetSelect popup and test item delay, category delay, and selection.
    let trigger = targets.borrow()["desktop-application-rules-target:0"];
    click_pos(LogicalPosition::new(
        trigger[0] + trigger[2] / 2.0,
        trigger[1] + trigger[3] / 2.0,
    ));
    render_and_measure(950, 760);

    let (popup, cat_btn, opt_row, opt_delay) = {
        let bounds = targets.borrow();
        (
            bounds["popup:desktop-application-rules-target:0"],
            bounds["category-test:desktop-application-rules-target:0/current"],
            bounds["option:desktop-application-rules-target:0/4"],
            bounds["option-delay:desktop-application-rules-target:0/4"],
        )
    };
    let popup_x = popup[0].clamp(0.0, (950.0 - popup[2]).max(0.0));
    let popup_y = popup[1].clamp(0.0, (760.0 - popup[3]).max(0.0));
    assert!(opt_delay[0] > opt_row[0] + 20.0);

    // Clicking option delay must dispatch NodeDelay WITHOUT selecting or closing popup.
    click_pos(LogicalPosition::new(
        popup_x + opt_delay[0] + opt_delay[2] / 2.0,
        popup_y + opt_delay[1] + opt_delay[3] / 2.0,
    ));
    // Clicking category test immediately after proves popup stayed open.
    click_pos(LogicalPosition::new(
        popup_x + cat_btn[0] + cat_btn[2] / 2.0,
        popup_y + cat_btn[1] + cat_btn[3] / 2.0,
    ));
    // Clicking left label side of option selects target and closes popup.
    click_pos(LogicalPosition::new(
        popup_x + opt_row[0] + 12.0,
        popup_y + opt_row[1] + opt_row[3] / 2.0,
    ));
    assert_eq!(
        events.borrow().as_slice(),
        &[
            (desktop::Intent::NodeDelay, "HK-01".into(), String::new()),
            (
                desktop::Intent::ApplicationRulesTestNodes,
                "current".into(),
                String::new()
            ),
            (
                desktop::Intent::ApplicationRulesTarget,
                r"C:\Fixture\browser.exe".into(),
                "7:4".into()
            ),
        ]
    );

    // Compact layout (500px wide) keeps delay buttons within bounds and non-overlapping.
    render_and_measure(500, 760);
    {
        let bounds = targets.borrow();
        let def_select = bounds["app-proxy-default-target"];
        let def_delay = bounds["app-proxy-default-delay"];
        assert!(def_delay[0] >= def_select[0] + def_select[2] - 0.5);
        assert!(def_delay[0] + def_delay[2] <= 500.0);
        let row_select = bounds["desktop-application-rules-target:0"];
        let row_delay = bounds["desktop-application-rules-delay:0"];
        assert!(row_delay[0] >= row_select[0] + row_select[2] - 0.5);
        assert!(row_delay[0] + row_delay[2] <= 500.0);
    }
    window.hide().unwrap();
}
