use crate::test_ui::{
    AndroidActions, AndroidData, AndroidIntent, AndroidWindow, ConnectionDetailSnapshot,
    ConnectionDetailStatus, DetailItem, MobileActions, MobileData, MobileImportPluginItem,
    MobileIntent, MobileView, PluginFieldItem, ProfileItem, RequestDiagnosticsRow,
    RequestDiagnosticsSnapshotStatus, RequestDiagnosticsStatus, SameIpMergePreviewItem,
    SameIpProtocolItem, SelectOption, Theme, UiGeometry, YamlDocument,
};
use slint::{
    ComponentHandle, LogicalPosition, Model, PhysicalSize, Rgb8Pixel,
    platform::{
        Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    time::Duration,
};

const WIDTH: u32 = 393;
const HEIGHT: u32 = 852;

#[test]
fn live_detail_and_disconnect_work_before_diagnostics_for_the_live_view_arrive() {
    use crate::{connection_detail, request_diagnostics};
    use clash_mobile_runtime::core::{api, config::Language};
    use tokio::sync::watch;

    let controls = AndroidControls::new(connection_detail::CONNECTIONS_PAGE);
    let ui = &controls.window;
    let data = ui.global::<MobileData>();
    let view = ui.global::<MobileView>();
    data.set_core_running(true);
    data.set_connection_detail_snapshots(true);
    data.set_request_diagnostics_controls(true);
    data.set_request_diagnostics_status(RequestDiagnosticsStatus::Enabled);
    view.invoke_select_request_diagnostics_view(1);
    let previous_view = view.get_request_diagnostics_revision();
    view.invoke_select_request_diagnostics_view(0);
    view.invoke_open_connection("active".into());
    let selection = connection_detail::Selection {
        id: "active".into(),
        request: view.get_connection_detail_request(),
    };
    connection_detail::ui::begin_loading(ui, "active".into(), selection.request);
    let mut detail = connection_detail::Detail::new(selection.clone());
    let active: api::Connection = serde_json::from_value(serde_json::json!({
        "id": "active", "metadata": {"host": "live.fixture.test"}
    }))
    .unwrap();
    assert!(detail.confirm(&selection, std::slice::from_ref(&active)));
    detail.set_diagnostic(
        &selection,
        Some(api::ConnectionDiagnostic {
            outcome: api::ConnectionOutcome::Connected,
            outbound: Some("obsolete-outbound".into()),
            policy: None,
            dns: None,
        }),
    );
    let mut sample = request_diagnostics::Sample::default();
    sample.status = request_diagnostics::Status::Enabled(None);
    let context = request_diagnostics::CoreContext::default();
    let (_send, receive) = watch::channel(context);
    let present = |detail: &connection_detail::Detail| {
        request_diagnostics::ui::Projection::new(
            &sample,
            previous_view,
            context,
            Language::English,
        )
        .apply(
            ui,
            true,
            &receive,
            Some(connection_detail::ui::Projection::new(
                detail,
                Language::English,
            )),
        );
    };

    present(&detail);
    let live_snapshot = data.get_connection_detail();
    assert_eq!(live_snapshot.status, ConnectionDetailStatus::Available);
    assert!(
        live_snapshot
            .rows
            .iter()
            .any(|row| row.value == "live.fixture.test")
    );
    assert!(
        !live_snapshot
            .rows
            .iter()
            .any(|row| row.value == "obsolete-outbound")
    );
    controls.render();
    controls.click("connection-detail-disconnect", None);
    assert!(controls.requests.borrow().contains(&(
        MobileIntent::CloseConnection,
        "active".into(),
        String::new()
    )));

    detail.wait_for_close_confirmation(&selection.id);
    present(&detail);
    assert_eq!(
        data.get_connection_detail().status,
        ConnectionDetailStatus::Loading
    );
    assert!(detail.confirm(&selection, &[]));
    present(&detail);
    assert_eq!(
        data.get_connection_detail().status,
        ConnectionDetailStatus::Ended
    );
}

#[test]
fn a_queued_diagnostic_frame_cannot_restore_rows_or_record_details_after_reload() {
    use crate::{connection_detail, request_diagnostics};
    use clash_mobile_runtime::core::{api::RecordedConnection, config::Language};
    use tokio::sync::watch;

    let controls = AndroidControls::new(connection_detail::CONNECTIONS_PAGE);
    let ui = &controls.window;
    let data = ui.global::<MobileData>();
    let view = ui.global::<MobileView>();
    data.set_core_running(true);
    data.set_connection_detail_snapshots(true);
    data.set_request_diagnostics_controls(true);
    data.set_request_diagnostics_status(RequestDiagnosticsStatus::Enabled);
    view.invoke_select_request_diagnostics_view(1);
    view.invoke_open_recorded_connection("finished".into());
    let selection = connection_detail::Selection {
        id: "finished".into(),
        request: view.get_connection_detail_request(),
    };
    let record: RecordedConnection = serde_json::from_value(serde_json::json!({
        "seq": 1, "connection": { "id": "finished", "metadata": {"host": "old.fixture.test"}},
        "diagnostic": {"outcome": "connected", "outbound": "old-outbound"}
    }))
    .unwrap();
    let recorded = connection_detail::Detail::from_record(selection, Some(&record));
    let mut sample = request_diagnostics::Sample::default();
    sample.status = request_diagnostics::Status::Enabled(Some("same-history-epoch".into()));
    sample.snapshot = request_diagnostics::SnapshotStatus::Ready;
    sample.records = vec![record];
    let original = request_diagnostics::CoreContext::default();
    let (send, receive) = watch::channel(original);
    let revision = view.get_request_diagnostics_revision();
    let queued =
        || request_diagnostics::ui::Projection::new(&sample, revision, original, Language::English);
    let queued_detail = || {
        Some(connection_detail::ui::Projection::new(
            &recorded,
            Language::English,
        ))
    };
    let change = request_diagnostics::CoreContext::begin_change(&send);
    queued().apply(ui, true, &receive, queued_detail());
    assert_eq!(data.get_request_diagnostics_rows().row_count(), 0);
    assert_eq!(
        data.get_connection_detail().status,
        ConnectionDetailStatus::Ended
    );
    drop(change);
    queued().apply(ui, true, &receive, queued_detail());
    assert_eq!(data.get_request_diagnostics_rows().row_count(), 0);
    assert_eq!(data.get_connection_detail().rows.row_count(), 0);

    let new_context = *receive.borrow();
    request_diagnostics::ui::Projection::new(&sample, revision, new_context, Language::English)
        .apply(ui, true, &receive, None);
    assert_eq!(
        data.get_request_diagnostics_rows().row_data(0).unwrap().id,
        "finished"
    );
}

#[test]
fn request_diagnostics_toggle_carries_the_core_context_from_the_visible_frame() {
    use crate::request_diagnostics::{CoreContext, SnapshotStatus, Status};
    use clash_mobile_runtime::core::config::Language;
    use tokio::sync::watch;

    let controls = AndroidControls::new(3);
    let ui = &controls.window;
    let data = ui.global::<MobileData>();
    let view = ui.global::<MobileView>();
    data.set_core_running(true);
    data.set_request_diagnostics_controls(true);
    let original = CoreContext::default();
    let (native, updates) = watch::channel(original);
    let project = |status, context| {
        let mut sample = crate::request_diagnostics::Sample::default();
        sample.status = status;
        sample.snapshot = SnapshotStatus::Ready;
        crate::request_diagnostics::ui::Projection::new(
            &sample,
            view.get_request_diagnostics_revision(),
            context,
            Language::English,
        )
        .apply(ui, true, &updates, None);
        controls.render();
    };

    project(Status::Disabled, original);
    let replacement = CoreContext::begin_change(&native);
    controls.click("request-diagnostics-enable", None);
    assert!(controls.requests.borrow().contains(&(
        MobileIntent::RequestDiagnostics,
        "true".into(),
        "0".into(),
    )));
    drop(replacement);

    let current = *updates.borrow();
    project(Status::Enabled(None), current);
    controls.click("request-diagnostics-disable", None);
    assert!(controls.requests.borrow().contains(&(
        MobileIntent::RequestDiagnostics,
        "false".into(),
        "1".into(),
    )));
}

#[test]
fn request_diagnostics_dns_view_is_available_with_recording_off() {
    use crate::request_diagnostics::{CoreContext, Sample, ui::Projection};
    use clash_mobile_runtime::core::config::Language;
    use tokio::sync::watch;

    let controls = AndroidControls::new(3);
    let ui = &controls.window;
    let data = ui.global::<MobileData>();
    let view = ui.global::<MobileView>();
    data.set_core_running(true);
    data.set_request_diagnostics_controls(true);
    data.set_request_diagnostics_status(RequestDiagnosticsStatus::Disabled);
    controls.render();
    controls.click("request-diagnostics-view", None);
    controls.click(
        "option:request-diagnostics-view/1",
        Some("popup:request-diagnostics-view"),
    );
    assert_eq!(view.get_request_diagnostics_view(), 3);
    assert!(!controls.targets.borrow().contains_key("connections-search"));

    let context = CoreContext::default();
    let (_native, contexts) = watch::channel(context);
    let previous = Projection::new(
        &Sample::dns_fixture("old-cache.fixture.test"),
        view.get_request_diagnostics_revision(),
        context,
        Language::English,
    );
    view.set_request_diagnostics_query("new-cache".into());
    view.invoke_refresh_request_diagnostics_view();
    previous.apply(ui, true, &contexts, None);
    assert_eq!(data.get_request_diagnostics_rows().row_count(), 0);

    Projection::new(
        &Sample::dns_fixture("new-cache.fixture.test"),
        view.get_request_diagnostics_revision(),
        context,
        Language::English,
    )
    .apply(ui, true, &contexts, None);
    assert_eq!(
        data.get_request_diagnostics_rows()
            .row_data(0)
            .unwrap()
            .title,
        "new-cache.fixture.test"
    );
    assert_eq!(
        data.get_request_diagnostics_status(),
        RequestDiagnosticsStatus::Disabled
    );
}

#[test]
fn a_failed_dns_snapshot_keeps_the_recording_off_control() {
    use crate::request_diagnostics;
    use clash_mobile_runtime::core::config::Language;
    use tokio::sync::watch;

    let controls = AndroidControls::new(3);
    let ui = &controls.window;
    let data = ui.global::<MobileData>();
    let view = ui.global::<MobileView>();
    data.set_core_running(true);
    data.set_request_diagnostics_controls(true);
    data.set_request_diagnostics_status(RequestDiagnosticsStatus::Enabled);
    view.invoke_select_request_diagnostics_view(3);
    let mut sample = request_diagnostics::Sample::default();
    sample.status = request_diagnostics::Status::Enabled(None);
    sample.snapshot = request_diagnostics::SnapshotStatus::Unavailable;
    let context = request_diagnostics::CoreContext::default();
    let (_send, receive) = watch::channel(context);
    request_diagnostics::ui::Projection::new(
        &sample,
        view.get_request_diagnostics_revision(),
        context,
        Language::English,
    )
    .apply(ui, true, &receive, None);
    assert_eq!(
        data.get_request_diagnostics_snapshot_status(),
        RequestDiagnosticsSnapshotStatus::Unavailable
    );
    assert_eq!(data.get_request_diagnostics_rows().row_count(), 0);
    controls.render();
    controls.click("request-diagnostics-disable", None);
    assert!(controls.requests.borrow().contains(&(
        MobileIntent::RequestDiagnostics,
        "false".into(),
        "0".into()
    )));
}

#[test]
fn connection_diagnostics_only_apply_to_the_current_view_and_recorded_details_cannot_close() {
    use crate::request_diagnostics::ui::should_publish;

    let controls = AndroidControls::new(3);
    let ui = &controls.window;
    let data = ui.global::<MobileData>();
    let view = ui.global::<MobileView>();
    assert!(!data.get_request_diagnostics_controls());
    data.set_core_running(true);
    data.set_request_diagnostics_controls(true);
    data.set_connection_detail_snapshots(true);
    data.set_request_diagnostics_status(RequestDiagnosticsStatus::Enabled);
    data.set_request_diagnostics_core_generation("0".into());
    view.invoke_select_request_diagnostics_view(1);
    let recent = view.get_request_diagnostics_revision();
    assert!(should_publish(ui, recent));
    view.invoke_select_request_diagnostics_view(2);
    assert!(!should_publish(ui, recent));
    assert_eq!(data.get_request_diagnostics_rows().row_count(), 0);
    let failed = view.get_request_diagnostics_revision();
    assert!(should_publish(ui, failed));
    view.invoke_navigate(0);
    assert!(!should_publish(ui, failed));
    view.invoke_navigate(3);
    controls.render();
    assert!(!should_publish(ui, failed));

    let rows = slint::ModelRc::new(slint::VecModel::from(vec![DetailItem {
        label: "Actual outbound".into(),
        value: "fixture-node".into(),
    }]));
    view.invoke_select_request_diagnostics_view(1);
    data.set_request_diagnostics_rows(slint::ModelRc::new(slint::VecModel::from(vec![
        RequestDiagnosticsRow {
            id: "finished".into(),
            title: "fixture.test".into(),
            detail: "Dial failed".into(),
            meta: "fixture-node".into(),
        },
    ])));
    controls.render();
    controls.click("request-diagnostics-row:finished", None);
    assert_eq!(ui.get_current_detail(), 5);
    assert!(view.get_connection_detail_recorded());
    data.set_connection_detail(ConnectionDetailSnapshot {
        id: "finished".into(),
        request: view.get_connection_detail_request(),
        status: ConnectionDetailStatus::Recorded,
        rows: rows.clone(),
    });
    controls.render();
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("connection-detail-copy")
    );
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("connection-detail-disconnect")
    );
    view.invoke_back();
    controls.render();
    controls.click("request-diagnostics-disable", None);
    assert_eq!(view.get_request_diagnostics_view(), 0);
    assert_eq!(data.get_request_diagnostics_rows().row_count(), 0);
    assert!(controls.requests.borrow().contains(&(
        MobileIntent::RequestDiagnostics,
        "false".into(),
        "0".into()
    )));

    data.set_request_diagnostics_status(RequestDiagnosticsStatus::Unsupported);
    view.invoke_open_connection("live".into());
    data.set_connection_detail(ConnectionDetailSnapshot {
        id: "live".into(),
        request: view.get_connection_detail_request(),
        status: ConnectionDetailStatus::Available,
        rows,
    });
    controls.render();
    controls.click("connection-detail-disconnect", None);
    assert!(controls.requests.borrow().contains(&(
        MobileIntent::CloseConnection,
        "live".into(),
        String::new()
    )));
}

struct Headless {
    adapter: Rc<MinimalSoftwareWindow>,
    clock: Rc<Cell<Duration>>,
}

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.adapter.clone())
    }

    fn duration_since_start(&self) -> Duration {
        self.clock.get()
    }
}

type Requests = Vec<(MobileIntent, String, String)>;

struct AndroidControls {
    window: AndroidWindow,
    adapter: Rc<MinimalSoftwareWindow>,
    clock: Rc<Cell<Duration>>,
    targets: Rc<RefCell<BTreeMap<String, Vec<f32>>>>,
    requests: Rc<RefCell<Requests>>,
}

impl AndroidControls {
    fn new(page: i32) -> Self {
        let adapter = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let clock = Rc::new(Cell::new(Duration::ZERO));
        slint::platform::set_platform(Box::new(Headless {
            adapter: adapter.clone(),
            clock: clock.clone(),
        }))
        .unwrap();
        adapter.set_size(PhysicalSize::new(WIDTH, HEIGHT));
        let window = AndroidWindow::new().unwrap();
        window.set_current_page(page);
        let targets = Rc::new(RefCell::new(BTreeMap::new()));
        let observed = targets.clone();
        let geometry = window.global::<UiGeometry>();
        geometry.on_measured(move |key, bounds| {
            observed
                .borrow_mut()
                .insert(key.to_string(), bounds.iter().collect());
        });
        geometry.set_enabled(true);
        let requests = Rc::new(RefCell::new(Vec::new()));
        let recorded = requests.clone();
        window
            .global::<MobileActions>()
            .on_request(move |intent, first, second| {
                recorded
                    .borrow_mut()
                    .push((intent, first.to_string(), second.to_string()));
            });
        window.show().unwrap();
        Self {
            window,
            adapter,
            clock,
            targets,
            requests,
        }
    }

    fn advance(&self, milliseconds: u64) {
        let deadline = self.clock.get() + Duration::from_millis(milliseconds);
        slint::platform::update_timers_and_animations();
        while self.clock.get() < deadline {
            self.clock
                .set((self.clock.get() + Duration::from_millis(10)).min(deadline));
            slint::platform::update_timers_and_animations();
        }
    }

    fn render(&self) {
        let size = self.adapter.size();
        self.advance(300);
        self.targets.borrow_mut().clear();
        let geometry = self.window.global::<UiGeometry>();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        self.advance(0);
        self.window.window().request_redraw();
        let mut pixels = vec![Rgb8Pixel::default(); (size.width * size.height) as usize];
        assert!(self.adapter.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, size.width as usize);
        }));
    }

    fn click(&self, key: &str, popup: Option<&str>) {
        let size = self.adapter.size();
        let targets = self.targets.borrow();
        let bounds = &targets[key];
        let (offset_x, offset_y) = popup.map_or((0., 0.), |key| {
            let bounds = &targets[key];
            (
                bounds[0].clamp(0., (size.width as f32 - bounds[2]).max(0.)),
                bounds[1].clamp(0., (size.height as f32 - bounds[3]).max(0.)),
            )
        });
        let position = LogicalPosition::new(
            offset_x + bounds[0] + bounds[2] / 2.,
            offset_y + bounds[1] + bounds[3] / 2.,
        );
        assert!(
            (0. ..size.width as f32).contains(&position.x)
                && (0. ..size.height as f32).contains(&position.y),
            "{key} is outside the window: {position:?}"
        );
        drop(targets);
        self.window
            .window()
            .dispatch_event(WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            });
        self.advance(50);
        self.window
            .window()
            .dispatch_event(WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            });
        self.render();
    }
}

#[test]
fn seasonal_greeting_respects_opt_out_and_opens_the_website_once() {
    let controls = AndroidControls::new(0);
    let theme = controls.window.global::<Theme>();
    theme.set_hide_seasonal_greeting(true);
    theme.set_seasonal(true);
    controls.render();
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("seasonal-greeting-website")
    );

    theme.set_hide_seasonal_greeting(false);
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("seasonal-greeting-opt-out", None);
    assert!(controls.requests.borrow().is_empty());
    controls.click("seasonal-greeting-website", None);
    let intents: Vec<_> = controls
        .requests
        .borrow()
        .iter()
        .map(|request| request.0)
        .collect();
    assert_eq!(
        intents,
        [
            MobileIntent::HideSeasonalGreeting,
            MobileIntent::OpenWebsite
        ]
    );
    theme.set_seasonal(false);
    theme.set_seasonal(true);
    controls.render();
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("seasonal-greeting-website")
    );
}

#[test]
fn android_back_closes_the_seasonal_greeting_before_navigating() {
    let controls = AndroidControls::new(1);
    controls.window.global::<Theme>().set_seasonal(true);
    controls.render();
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("seasonal-greeting-close")
    );
    controls.window.invoke_native_back();
    controls.render();
    assert_eq!(controls.window.get_current_page(), 1);
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("seasonal-greeting-close")
    );
    controls.window.invoke_native_back();
    assert_eq!(controls.window.get_current_page(), 0);
}

#[test]
fn android_yaml_override_uses_a_compact_button_and_confirms_discard() {
    let controls = AndroidControls::new(2);
    let document = controls.window.global::<YamlDocument>();
    document.set_available(true);
    for width in [WIDTH, 1_024] {
        controls.adapter.set_size(PhysicalSize::new(width, HEIGHT));
        controls.render();
        {
            let targets = controls.targets.borrow();
            let search = &targets["profiles-search"];
            let button = &targets["global-override"];
            assert!(search[0] + search[2] <= button[0]);
            assert!(button[2] < search[2]);
            assert!(button[0] + button[2] <= width as f32);
        }
        controls.click("global-override", None);
        assert_eq!(document.get_mode(), 1);
        document.set_loaded(true);
        document.set_text("# 草稿 🐱".into());
        document.set_dirty(true);
        controls.window.invoke_native_back();
        controls.render();
        assert!(document.get_confirm_close());
        controls.click("mobile-modal-cancel", None);
        assert!(!document.get_confirm_close());
        assert_eq!(document.get_text(), "# 草稿 🐱");
        controls.window.invoke_native_back();
        controls.render();
        controls.click("yaml-discard-confirm", None);
        assert_eq!(document.get_mode(), 0);
        assert!(document.get_text().is_empty());
        assert_eq!(controls.window.get_current_page(), 2);
    }
}

#[test]
fn android_rules_header_groups_yaml_override_with_shortcuts() {
    let controls = AndroidControls::new(4);
    let document = controls.window.global::<YamlDocument>();
    document.set_available(true);
    let data = controls.window.global::<MobileData>();
    controls.render();
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("rules-global-override")
    );
    data.set_global_override_enabled(true);
    for width in [320, WIDTH, 1_024] {
        controls.adapter.set_size(PhysicalSize::new(width, HEIGHT));
        controls.render();
        {
            let targets = controls.targets.borrow();
            let override_button = &targets["rules-global-override"];
            let shortcuts = &targets["rule-shortcuts-open"];
            assert!(override_button[0] + override_button[2] <= shortcuts[0]);
            assert_eq!(override_button[1], shortcuts[1]);
            assert!(shortcuts[0] + shortcuts[2] <= width as f32);
        }
        controls.click("rules-global-override", None);
        assert_eq!(document.get_mode(), 1);
        document.invoke_close();
        assert_eq!(document.get_mode(), 0);
    }
}

#[test]
fn android_claude_browser_retry_dispatches_only_the_browser_intent() {
    let controls = AndroidControls::new(8);
    let data = controls.window.global::<MobileData>();
    data.set_claude_status("Network check complete".into());
    data.set_claude_browser_status("Waiting for browser sample…".into());
    data.set_claude_busy(true);
    controls.render();
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("claude-browser-retry")
    );

    data.set_claude_busy(false);
    data.set_claude_browser_status("Could not open the browser".into());
    data.set_claude_browser_retry(true);
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("claude-browser-retry", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::ClaudeBrowserRetry, "".into(), "".into())]
    );
}

#[test]
fn android_rules_select_subscription_id_when_display_names_match() {
    let controls = AndroidControls::new(4);
    let data = controls.window.global::<MobileData>();
    data.set_rule_profiles(
        Rc::new(slint::VecModel::from(vec![
            SelectOption {
                id: "first-profile".into(),
                label: "Shared name".into(),
            },
            SelectOption {
                id: "second-profile".into(),
                label: "Shared name".into(),
            },
        ]))
        .into(),
    );
    data.set_rule_profile("first-profile".into());
    data.set_rule_profile_label("Shared name".into());
    controls.render();
    controls.click("rule-profile", None);
    controls.requests.borrow_mut().clear();
    controls.click("option:rule-profile/1", Some("popup:rule-profile"));
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(
            MobileIntent::RuleSelect,
            "second-profile".into(),
            "profile".into()
        )]
    );
}

#[test]
fn android_profile_editor_locks_url_and_save_during_file_selection() {
    let controls = AndroidControls::new(2);
    controls.window.set_current_detail(3);
    let data = controls.window.global::<MobileData>();
    let view = controls.window.global::<MobileView>();
    view.set_profile_name("Local test".into());
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("profile-save", None);
    assert!(controls.requests.borrow().is_empty());
    controls.click("profile-pick-file", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::PickFile, "".into(), "".into())]
    );

    data.set_profile_file_pending(true);
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("profile-source", None);
    assert!(!view.get_profile_source_focused());
    controls.click("profile-save", None);
    controls.click("profile-pick-file", None);
    assert!(controls.requests.borrow().is_empty());

    data.set_profile_file_pending(false);
    data.set_profile_file_selected(true);
    controls.render();
    controls.click("profile-source", None);
    assert!(!view.get_profile_source_focused());
    controls.click("profile-save", None);
    controls.click("profile-clear-file", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[
            (MobileIntent::SaveProfile, "Local test".into(), "".into()),
            (MobileIntent::ProfileClearFile, "".into(), "".into()),
        ]
    );

    data.set_profile_file_selected(false);
    controls.render();
    controls.click("profile-source", None);
    assert!(view.get_profile_source_focused());
}

#[test]
fn android_landscape_import_can_scroll_to_file_picker() {
    let controls = AndroidControls::new(2);
    controls.adapter.set_size(PhysicalSize::new(800, 360));
    let view = controls.window.global::<MobileView>();
    view.set_safe_left(24.);
    view.set_safe_top(24.);
    view.set_safe_bottom(20.);
    controls.window.set_current_detail(3);
    controls.render();
    let viewport: Vec<_> = view.get_profile_editor_viewport().iter().collect();
    let bottom = viewport[1] + viewport[3];
    assert!(controls.targets.borrow()["profile-pick-file"][1] >= bottom);

    controls
        .window
        .window()
        .dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(
                viewport[0] + viewport[2] / 2.,
                viewport[1] + viewport[3] / 2.,
            ),
            delta_x: 0.,
            delta_y: -1000.,
        });
    controls.render();
    {
        let targets = controls.targets.borrow();
        let picker = &targets["profile-pick-file"];
        assert!(picker[1] >= viewport[1] && picker[1] + picker[3] <= bottom + 1.);
    }
    controls.requests.borrow_mut().clear();
    controls.click("profile-pick-file", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::PickFile, "".into(), "".into())]
    );
}

#[test]
fn android_ipv6_toggle_emits_no_request_while_platform_locks_it() {
    let controls = AndroidControls::new(9);
    let android = controls.window.global::<AndroidData>();
    controls.window.global::<MobileData>().set_ipv6(true);
    android.set_ipv6_locked(true);
    controls.render();
    let view = controls.window.global::<MobileView>();
    let bounds = controls.targets.borrow()["ipv6-toggle"].clone();
    let center = bounds[1] + bounds[3] / 2.;
    let min_scroll =
        (view.get_settings_viewport_height() - view.get_settings_content_height()).min(0.);
    view.set_settings_scroll_y(
        (view.get_settings_scroll_y() + HEIGHT as f32 / 2. - center).clamp(min_scroll, 0.),
    );
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("ipv6-toggle", None);
    assert!(controls.requests.borrow().is_empty());

    android.set_ipv6_locked(false);
    controls.render();
    controls.click("ipv6-toggle", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::Ipv6, "false".into(), "".into())]
    );
}

#[test]
fn android_backup_scopes_require_the_rendered_preview_before_confirmation() {
    let controls = AndroidControls::new(9);
    let view = controls.window.global::<MobileView>();
    let data = controls.window.global::<MobileData>();
    let android = controls.window.global::<AndroidData>();
    let requests = Rc::new(RefCell::new(Vec::new()));
    let events = requests.clone();
    controls
        .window
        .global::<AndroidActions>()
        .on_request(move |intent, token| {
            events.borrow_mut().push((intent, token.to_string()));
        });
    let click = |key: &str| {
        controls.render();
        let bounds = controls.targets.borrow()[key].clone();
        let center = bounds[1] + bounds[3] / 2.;
        let min_scroll =
            (view.get_settings_viewport_height() - view.get_settings_content_height()).min(0.);
        view.set_settings_scroll_y(
            (view.get_settings_scroll_y() + HEIGHT as f32 / 2. - center).clamp(min_scroll, 0.),
        );
        controls.render();
        controls.click(key, None);
    };

    controls.render();
    assert!(!controls.targets.borrow().contains_key("backup-confirm"));
    click("backup-profiles");
    click("backup-portable");
    assert_eq!(
        *requests.borrow(),
        [
            (AndroidIntent::BackupProfiles, String::new()),
            (AndroidIntent::BackupPortable, String::new())
        ]
    );

    android.set_backup_ticket("rendered-preview".into());
    android.set_backup_portable(true);
    android.set_backup_summary("Add 1 · Update 2 · Rename due to conflicts 1".into());
    data.set_protection_pending(true);
    click("backup-confirm");
    assert_eq!(requests.borrow().len(), 2);
    data.set_protection_pending(false);
    click("backup-confirm");
    click("backup-cancel");
    assert_eq!(
        &requests.borrow()[2..],
        &[
            (AndroidIntent::BackupConfirm, "rendered-preview".into()),
            (AndroidIntent::BackupCancel, "rendered-preview".into())
        ],
    );
}

#[test]
fn android_import_plugin_views_render_forms_catalog_and_reauth_actions() {
    let controls = AndroidControls::new(2);
    controls.adapter.set_size(PhysicalSize::new(740, 1400));
    let data = controls.window.global::<MobileData>();
    let view = controls.window.global::<MobileView>();

    // 1) Subscriptions page plugin badge & plugin manager button.
    controls.window.set_current_page(2);
    data.set_profiles(
        Rc::new(slint::VecModel::from(vec![ProfileItem {
            id: "p-nextin".into(),
            name: "Nextin Subscription".into(),
            source: "plugin://ive4.nextin".into(),
            detail: "10 GiB".into(),
            active: true,
            local: false,
            builtin: false,
            plugin: true,
            plugin_label: "插件".into(),
        }]))
        .into(),
    );
    controls.render();
    assert!(controls.targets.borrow().contains_key("profile:p-nextin"));
    assert!(controls.targets.borrow().contains_key("profile-plugins"));
    controls.click("profile-plugins", None);
    assert_eq!(controls.window.get_current_detail(), 23);
    assert!(
        controls
            .requests
            .borrow()
            .iter()
            .any(|(intent, _, _)| *intent == MobileIntent::ImportPluginOpen)
    );

    // 2) Import plugin manager page renders installed catalog cards & dispatches actions.
    data.set_import_plugins(
        Rc::new(slint::VecModel::from(vec![MobileImportPluginItem {
            id: "ive4.nextin".into(),
            name: "Nextin".into(),
            version: "0.2.0".into(),
            description: "Nextin panel importer".into(),
            enabled: true,
            before_activate: true,
            source: "nextin://install-config?".into(),
            error: "".into(),
            invalid: false,
        }]))
        .into(),
    );
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("import-plugin-toggle:ive4.nextin", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(
            MobileIntent::ImportPluginAction,
            "toggle".to_owned(),
            "ive4.nextin".to_owned()
        )]
    );
    controls.requests.borrow_mut().clear();
    controls.click("import-plugin-remove:ive4.nextin", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(
            MobileIntent::ImportPluginAction,
            "remove".to_owned(),
            "ive4.nextin".to_owned()
        )]
    );
    controls.requests.borrow_mut().clear();
    controls.click("import-plugin-use:ive4.nextin", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(
            MobileIntent::ImportPluginAction,
            "use".to_owned(),
            "ive4.nextin".to_owned()
        )]
    );

    // 3) Details editor (detail = 3) plugin mode + dynamic Protocol v2 form.
    view.set_selected_id("".into());
    view.set_profile_name("".into());
    controls.window.set_current_detail(3);
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("import-mode-plugin", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::ImportMode, "plugin".to_owned(), "".to_owned())]
    );
    data.set_import_mode("plugin".into());
    data.set_import_plugin_options(Rc::new(slint::VecModel::from(vec!["Nextin".into()])).into());
    data.set_import_plugin_ids(Rc::new(slint::VecModel::from(vec!["ive4.nextin".into()])).into());
    data.set_import_plugin_selected_id("ive4.nextin".into());
    data.set_import_plugin_selected_label("Nextin".into());
    data.set_import_plugin_selected_summary("Nextin panel importer".into());
    data.set_import_plugin_selected_before_activate(true);
    data.set_import_plugin_show_input(true);
    data.set_import_plugin_input_label("导入链接".into());
    data.set_import_plugin_input_placeholder("nextin://install-config?url=...".into());
    data.set_import_plugin_has_advanced(true);
    data.set_import_plugin_expand_advanced(false);
    data.set_import_plugin_can_submit(true);
    data.set_import_plugin_fields(
        Rc::new(slint::VecModel::from(vec![
            PluginFieldItem {
                key: "import_mode".into(),
                label: "导入方式".into(),
                kind: "select".into(),
                required: true,
                placeholder: "".into(),
                description: "选择导入来源".into(),
                advanced: false,
                visible: true,
                initial_value: "panel_login".into(),
                checked: false,
                selected_value: "panel_login".into(),
                selected_label: "面板账号密码登录".into(),
                option_values: Rc::new(slint::VecModel::from(vec![
                    "panel_login".into(),
                    "link".into(),
                ]))
                .into(),
                option_labels: Rc::new(slint::VecModel::from(vec![
                    "面板账号密码登录".into(),
                    "Nextin 导入链接".into(),
                ]))
                .into(),
                has_saved_secret: false,
                clear_secret: false,
                reset_revision: 1,
            },
            PluginFieldItem {
                key: "panel_url".into(),
                label: "面板地址".into(),
                kind: "text".into(),
                required: true,
                placeholder: "https://panel.example.invalid".into(),
                description: "".into(),
                advanced: false,
                visible: true,
                initial_value: "".into(),
                checked: false,
                selected_value: "".into(),
                selected_label: "".into(),
                option_values: Default::default(),
                option_labels: Default::default(),
                has_saved_secret: false,
                clear_secret: false,
                reset_revision: 1,
            },
            PluginFieldItem {
                key: "remember".into(),
                label: "记住选项".into(),
                kind: "checkbox".into(),
                required: false,
                placeholder: "".into(),
                description: "".into(),
                advanced: false,
                visible: true,
                initial_value: "".into(),
                checked: false,
                selected_value: "".into(),
                selected_label: "".into(),
                option_values: Default::default(),
                option_labels: Default::default(),
                has_saved_secret: false,
                clear_secret: false,
                reset_revision: 1,
            },
            PluginFieldItem {
                key: "get_config_url".into(),
                label: "GetConfig".into(),
                kind: "text".into(),
                required: false,
                placeholder: "".into(),
                description: "".into(),
                advanced: true,
                visible: true,
                initial_value: "".into(),
                checked: false,
                selected_value: "".into(),
                selected_label: "".into(),
                option_values: Default::default(),
                option_labels: Default::default(),
                has_saved_secret: false,
                clear_secret: false,
                reset_revision: 1,
            },
        ]))
        .into(),
    );
    controls.render();
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("import-plugin-select")
    );
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("import-plugin-raw-input")
    );
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("plugin-field:import_mode")
    );
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("plugin-field:panel_url")
    );
    assert!(
        !controls
            .targets
            .borrow()
            .contains_key("plugin-field:get_config_url")
    );
    controls.click("plugin-toggle-advanced", None);
    assert!(
        controls
            .targets
            .borrow()
            .contains_key("plugin-field:get_config_url")
    );
    controls.requests.borrow_mut().clear();
    controls.click("plugin-field:remember", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(
            MobileIntent::ImportPluginField,
            "remember".to_owned(),
            "true".to_owned()
        )]
    );

    // 4) Notice re-auth button triggers ImportPluginReauth("open").
    controls.window.set_current_detail(0);
    view.set_notice_error(true);
    view.set_notice_critical(false);
    view.set_notice_reauth_profile("p-nextin".into());
    controls.window.invoke_notify("会话已失效".into());
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("notice-reauth", None);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(
            MobileIntent::ImportPluginReauth,
            "p-nextin".to_owned(),
            "open".to_owned()
        )]
    );
}

#[test]
fn android_same_ip_merge_settings_open_reorder_preview_and_back() {
    let controls = AndroidControls::new(9);
    let data = controls.window.global::<MobileData>();
    let view = controls.window.global::<MobileView>();
    data.set_same_ip_merge(true);
    data.set_same_ip_merge_domains(true);
    data.set_same_ip_priority_summary("推荐顺序：VLESS > AnyTLS > Hysteria2 > TUIC".into());
    controls.render();

    let bounds = controls.targets.borrow()["same-ip-merge-open"].clone();
    let center = bounds[1] + bounds[3] / 2.;
    let min_scroll =
        (view.get_settings_viewport_height() - view.get_settings_content_height()).min(0.);
    view.set_settings_scroll_y(
        (view.get_settings_scroll_y() + HEIGHT as f32 / 2. - center).clamp(min_scroll, 0.),
    );
    controls.render();
    controls.requests.borrow_mut().clear();
    controls.click("same-ip-merge-open", None);
    assert_eq!(controls.window.get_current_detail(), 24);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::SameIpEditor, "true".into(), "".into())]
    );

    controls.adapter.set_size(PhysicalSize::new(740, 2200));
    data.set_same_ip_priority_recommended(false);
    data.set_same_ip_priority_dirty(true);
    data.set_same_ip_preview_status("发现 1 组同地址，合并后 2 → 1 个节点".into());
    data.set_same_ip_protocol_priority(
        Rc::new(slint::VecModel::from(vec![
            SameIpProtocolItem {
                key: "vless".into(),
                label: "VLESS".into(),
                rank: 1,
            },
            SameIpProtocolItem {
                key: "trojan".into(),
                label: "Trojan".into(),
                rank: 2,
            },
        ]))
        .into(),
    );
    data.set_same_ip_preview_rows(
        Rc::new(slint::VecModel::from(vec![SameIpMergePreviewItem {
            address: "203.0.113.10".into(),
            kept: "保留：Node-VLESS（VLESS · TLS · 443）".into(),
            removed: "合并：Node-Trojan（Trojan · TLS · 443）".into(),
        }]))
        .into(),
    );
    controls.render();

    for (target_key, expected_intent, expected_a, expected_b) in [
        (
            "same-ip-top:trojan",
            MobileIntent::SameIpPriorityMove,
            "trojan",
            "top",
        ),
        (
            "same-ip-up:trojan",
            MobileIntent::SameIpPriorityMove,
            "trojan",
            "up",
        ),
        (
            "same-ip-down:vless",
            MobileIntent::SameIpPriorityMove,
            "vless",
            "down",
        ),
        (
            "same-ip-priority-reset",
            MobileIntent::SameIpPriorityReset,
            "",
            "",
        ),
        (
            "same-ip-priority-apply",
            MobileIntent::SameIpPriorityApply,
            "",
            "",
        ),
        (
            "same-ip-preview-refresh",
            MobileIntent::SameIpPreviewRefresh,
            "",
            "",
        ),
    ] {
        controls.requests.borrow_mut().clear();
        controls.click(target_key, None);
        assert_eq!(
            controls.requests.borrow().as_slice(),
            &[(
                expected_intent,
                expected_a.to_owned(),
                expected_b.to_owned()
            )],
            "clicking {target_key}"
        );
    }

    controls.requests.borrow_mut().clear();
    controls.window.invoke_native_back();
    assert_eq!(controls.window.get_current_detail(), 0);
    assert_eq!(
        controls.requests.borrow().as_slice(),
        &[(MobileIntent::SameIpEditor, "false".into(), "".into())]
    );
}
