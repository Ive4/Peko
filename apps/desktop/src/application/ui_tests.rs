//! Exercise production component callbacks, model projection and application state.
use super::*;
use peko_client_ui::{
    AppWindow, Intent, IpStatusText, NetworkTools, UiActions, UiData, UiGeometry,
    models::ViewModels,
};
use slint::{ComponentHandle, Model};

#[test]
fn profile_extension_editor_opens_from_subscription_more_menu() {
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Profiles);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    click_target(&window, "profile-more:fixture");
    motion_frame(&window, 0);
    click_target(&window, "profile-extension:fixture");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::ProfileExtension, "open".into(), "fixture".into())]
    );
    window.hide().unwrap();
}

#[test]
fn desktop_application_rules_editor_opens_from_network_settings() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    data.set_page(9);
    data.set_ready(true);
    let opened = std::rc::Rc::new(std::cell::Cell::new(false));
    let clicked = opened.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, _, _| {
            if intent == Intent::ApplicationRulesOpen {
                clicked.set(true);
            }
        });
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);
    click_target(&window, "settings-section:1");
    motion_frame(&window, 300);
    click_target(&window, "desktop-application-rules-open");
    assert!(opened.get());
    window.hide().unwrap();
}

fn desktop_application_document(
    status: peko::control::DesktopApplicationRulesStatus,
) -> peko::control::DesktopApplicationRulesDocument {
    peko::control::DesktopApplicationRulesDocument {
        profile: "fixture".into(),
        source_digest: "source-1".into(),
        rules_revision: "r1".into(),
        applied_rules_revision: None,
        rules: Vec::new(),
        default_target: Default::default(),
        default_reject_missing: true,
        default_route_mode: Default::default(),
        targets: peko_client_core::desktop_application_rules::targets(
            "proxies: []\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap(),
        status,
        loopback_ingress_supported: false,
        routing_pipeline_order: Default::default(),
        pinned_site_rules_count: 0,
        global_site_rules_count: 0,
        app_site_rules_count: 0,
        proxy_mode: Default::default(),
    }
}

fn desktop_applied_rules_document(
    revision: &str,
) -> peko::control::DesktopApplicationRulesDocument {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::desktop_application_rules::Rule;
    let mut doc = desktop_application_document(Status::Applied);
    doc.rules_revision = revision.into();
    doc.applied_rules_revision = Some(revision.into());
    doc.rules.push(Rule::exact(
        r"C:\Fixture\browser.exe",
        doc.targets[0].clone(),
        true,
    ));
    doc
}

#[test]
fn desktop_application_rules_editor_requires_a_trusted_poll_after_configs_failure() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    let doc = desktop_applied_rules_document("r1");
    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_applied(), "r1");

    let mut failed = synchronized_reply(&app);
    failed.view_revision = app.view_revision;
    failed.snapshot = None;
    failed.notice = Err("fixture GET /configs failed".into());
    let _ = app.update(Message::Finished(Box::new(failed)));
    app.present_slint(&data, &mut models);
    assert!(app.snapshot.running && app.snapshot.tun);
    assert!(
        data.get_application_rules_applied().is_empty(),
        "cached Rule/TUN flags cannot confirm a receipt after polling fails"
    );
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    let mut recovered = synchronized_reply(&app);
    recovered.view_revision = app.view_revision;
    let _ = app.update(Message::Finished(Box::new(recovered)));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_application_rules_applied().is_empty(),
        "a recovered poll can request current evidence but cannot republish the old receipt"
    );
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(doc))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_applied(), "r1");
}

#[test]
fn desktop_application_rules_editor_refreshes_a_save_observed_before_a_newer_poll() {
    use peko::control::DesktopApplicationRulesReceipt as Receipt;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    let baseline = desktop_applied_rules_document("r1");
    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(
        1,
        Ok(Some(baseline.clone())),
    ));
    let _ = app.ui_intent(
        Intent::ApplicationRulesMissing,
        &baseline.rules[0].image_path,
        "false",
    );
    let _ = app.ui_intent(Intent::ApplicationRulesSave, "", "");
    let generation = app.application_rules.generation;
    let mut second = desktop_applied_rules_document("r2");
    second.rules[0].reject_missing = false;
    let receipt = Receipt {
        profile: second.profile.clone(),
        source_digest: second.source_digest.clone(),
        rules_revision: second.rules_revision.clone(),
        rules: second.rules.clone(),
        default_target: second.default_target.clone(),
        default_reject_missing: second.default_reject_missing,
        default_route_mode: second.default_route_mode,
    };
    let mut third = desktop_applied_rules_document("r3");
    third.rules[0].target = third.targets[2].clone();
    let mut later_poll = synchronized_reply(&app);
    later_poll.view_revision = 3;
    let _ = app.update(Message::Finished(Box::new(later_poll)));
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Ok((Some(receipt), Some(second))),
    ));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_application_rules_applied().is_empty(),
        "r2 must not appear applied after observing the later view revision"
    );
    assert!(
        !data.get_application_rules_dirty(),
        "r2 still saved this client's draft"
    );

    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(third))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_applied(), "r3");
}

#[test]
fn desktop_application_rules_editor_rejects_a_delayed_target_choice_from_an_old_catalogue() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let old = desktop_applied_rules_document("r1");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(old.clone()))));
    app.present_slint(&data, &mut models);

    let actions = std::rc::Rc::new(RefCell::new(Vec::new()));
    let captured = actions.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, path, target| {
            captured.borrow_mut().push((intent, path, target));
        });
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);
    let select = "desktop-application-rules-target:0";
    click_target(&window, select);
    motion_frame(&window, 300);
    click_popup_target(
        &window,
        select,
        "option:desktop-application-rules-target:0/1",
    );
    let (intent, path, target) = actions.borrow_mut().pop().unwrap();
    assert_eq!(intent, Intent::ApplicationRulesTarget);
    assert_eq!(path, old.rules[0].image_path.as_str());

    let mut replacement = old;
    replacement.source_digest = "source-2".into();
    replacement.targets.swap(1, 2);
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(replacement))));
    let _ = app.ui_intent(intent, &path, &target);
    let _ = app.ui_intent(intent, &path, "1");
    app.present_slint(&data, &mut models);
    assert!(
        !data.get_application_rules_dirty(),
        "an option selected before the refresh must not change the new draft"
    );
    assert!(!data.get_modal_can_accept());
    motion_frame(&window, 300);
    click_target(&window, select);
    motion_frame(&window, 300);
    click_popup_target(
        &window,
        select,
        "option:desktop-application-rules-target:0/1",
    );
    let (intent, path, target) = actions.borrow_mut().pop().unwrap();
    let _ = app.ui_intent(intent, &path, &target);
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_can_accept());
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .target_label,
        data.get_application_rules_targets().row_data(1).unwrap()
    );
    window.hide().unwrap();
}

#[test]
fn desktop_application_rules_editor_rejects_a_click_on_an_open_stale_target_popup() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let old = desktop_applied_rules_document("r1");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(old.clone()))));
    app.present_slint(&data, &mut models);

    let actions = std::rc::Rc::new(RefCell::new(Vec::new()));
    let captured = actions.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, path, target| {
            captured.borrow_mut().push((intent, path, target));
        });
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);
    let select = "desktop-application-rules-target:0";
    let option = "option:desktop-application-rules-target:0/1";
    click_target(&window, select);
    motion_frame(&window, 300);
    let (old_x, old_y) = popup_target_center(&window, select, option);
    let old_label = data.get_application_rules_targets().row_data(1).unwrap();
    assert!(data.get_application_rules_writable());

    let mut replacement = old;
    replacement.source_digest = "source-2".into();
    replacement.targets.swap(1, 2);
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(replacement))));
    // The pipe's watch channel can skip the intervening busy frame. Deliver only
    // the final writable frame, then hit the previously painted coordinates.
    let projection = peko_desktop_protocol::UiData::default();
    let mut projected = peko_desktop_protocol::models::ViewModels::default();
    projected.attach(&projection);
    app.present(&projection, &mut projected);
    assert!(
        peko_desktop_ui::apply_if_current(&projection.snapshot(), &data, &mut models, 1, 1)
            .unwrap()
    );
    assert!(data.get_application_rules_writable());
    assert_ne!(
        data.get_application_rules_targets().row_data(1).unwrap(),
        old_label
    );
    ui_testing::click(window.window(), old_x, old_y);
    for (intent, path, target) in actions.borrow_mut().drain(..) {
        let _ = app.ui_intent(intent, &path, &target);
    }
    app.present_slint(&data, &mut models);
    assert!(
        !data.get_application_rules_dirty(),
        "a click on the old popup position must not select the newly reordered target"
    );
    assert!(!data.get_modal_can_accept());

    motion_frame(&window, 300);
    click_target(&window, select);
    motion_frame(&window, 300);
    click_popup_target(&window, select, option);
    let (intent, path, target) = actions.borrow_mut().pop().unwrap();
    assert_eq!(intent, Intent::ApplicationRulesTarget);
    let _ = app.ui_intent(intent, &path, &target);
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_can_accept());
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .target_label,
        data.get_application_rules_targets().row_data(1).unwrap()
    );
    window.hide().unwrap();
}

#[test]
fn desktop_application_rules_editor_preserves_draft() {
    use desktop_view::Picker;
    use peko::control::DesktopApplicationRulesStatus as Status;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let models = RefCell::new(ViewModels::default());
    models.borrow().attach(&data);
    let mut fixture = fixture(Page::Settings);
    fixture.presentation_language = Language::SimplifiedChinese;
    let app = std::rc::Rc::new(RefCell::new(fixture));
    let handler = app.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| {
            let _ = handler.borrow_mut().ui_intent(intent, &a, &b);
        });
    let present = || app.borrow().present_slint(&data, &mut models.borrow_mut());
    let act = |intent, a: &str, b: &str| {
        window
            .global::<UiActions>()
            .invoke_dispatch(intent, a.into(), b.into());
        present();
    };
    act(Intent::ApplicationRulesOpen, "", "");
    let original = desktop_application_document(Status::TunRequired);
    let reply = |message| {
        let _ = app.borrow_mut().update(message);
    };
    reply(Message::ApplicationRulesLoaded(
        1,
        Ok(Some(original.clone())),
    ));
    present();
    assert!(!data.get_modal_can_accept());

    let generation = app.borrow().application_rules.generation;
    let a = r"C:\Portable A\browser.exe";
    let b = r"C:\Portable B\browser.exe";
    for path in [Some(a), Some(b), Some(a), None] {
        act(Intent::ApplicationRulesPick, "", "");
        reply(Message::FilePicked(
            Picker::Application(generation),
            Ok(path.map(Into::into)),
        ));
    }
    present();
    let rows = data.get_application_rules_rows();
    assert_eq!(rows.row_count(), 2);
    assert_eq!(rows.row_data(0).unwrap().path, a);
    assert_eq!(rows.row_data(1).unwrap().path, b);
    assert_eq!(
        rows.row_data(0).unwrap().name,
        rows.row_data(1).unwrap().name
    );
    assert!(data.get_modal_can_accept());
    act(Intent::ApplicationRulesSearch, "Portable B", "");
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    act(
        Intent::ApplicationRulesTarget,
        b,
        &format!("{}:1", data.get_application_rules_target_context()),
    );
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .target_label,
        "直连"
    );
    act(Intent::ApplicationRulesSearch, "", "");
    act(Intent::ApplicationRulesSave, "", "");
    reply(Message::ApplicationRulesSaved(
        generation,
        Err(
            "fixture reload failed: C:\\Users\\alice\\app.exe via https://sub.example/list?key=abc"
                .into(),
        ),
    ));
    present();
    let save_err = data.get_modal_error().to_string();
    assert!(save_err.contains("草稿已保留"), "{save_err}");
    assert!(
        save_err.contains("fixture reload failed: <app-path> via https://sub.example/"),
        "{save_err}"
    );
    assert!(!save_err.contains("alice"), "{save_err}");
    assert!(!save_err.contains("key=abc"), "{save_err}");
    assert_eq!(data.get_application_rules_rows().row_count(), 2);
    assert!(!data.get_modal_can_accept());
    reply(Message::ApplicationRulesLoaded(
        2,
        Ok(Some(original.clone())),
    ));
    present();
    assert!(data.get_modal_error().contains("fixture reload failed"));
    assert!(data.get_modal_can_accept());
    act(Intent::ApplicationRulesSave, "", "");
    reply(Message::ApplicationRulesSaved(
        generation,
        Err("应用规则已被另一客户端修改，请刷新后重试".into()),
    ));
    present();
    assert!(data.get_modal_error().contains("别处更新"));
    assert_eq!(data.get_application_rules_rows().row_count(), 2);
    assert!(!data.get_modal_can_accept());
    let mut refreshed = original;
    refreshed.source_digest = "source-2".into();
    reply(Message::ApplicationRulesLoaded(
        3,
        Ok(Some(refreshed.clone())),
    ));
    present();
    act(Intent::Navigate, "9", "");
    assert_eq!(data.get_modal(), 1);
    act(Intent::CancelConfirm, "", "");
    assert_eq!(data.get_application_rules_rows().row_count(), 2);
    act(Intent::ApplicationRulesRevert, "", "");
    reply(Message::ApplicationRulesLoaded(4, Ok(Some(refreshed))));
    present();
    assert_eq!(data.get_application_rules_rows().row_count(), 0);
    assert!(!data.get_modal_can_accept());
    act(Intent::Navigate, "9", "");
    assert_eq!(data.get_modal(), 0);
    act(Intent::ApplicationRulesOpen, "", "");
    reply(Message::ApplicationRulesLoaded(
        5,
        Ok(Some(desktop_application_document(Status::Stopped))),
    ));
    reply(Message::FilePicked(
        Picker::Application(generation),
        Ok(Some(a.into())),
    ));
    present();
    assert_eq!(data.get_application_rules_rows().row_count(), 0);
    assert!(!data.get_modal_can_accept());
}

#[test]
fn desktop_application_rules_editor_keeps_a_null_save_ack_unconfirmed() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::{application_rules::Target, desktop_application_rules::Rule};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let mut doc = desktop_application_document(Status::NoRules);
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc.clone()))));
    let generation = app.application_rules.generation;
    let path = r"C:\Portable A\browser.exe";
    let _ = app.ui_intent(Intent::ApplicationRulesPick, "", "");
    let _ = app.update(Message::FilePicked(
        desktop_view::Picker::Application(generation),
        Ok(Some(path.into())),
    ));
    let _ = app.ui_intent(Intent::ApplicationRulesSave, "", "");
    doc.rules.push(Rule::exact(path, Target::default(), true));
    doc.status = Status::Applied;
    doc.rules_revision = "r2".into();
    doc.applied_rules_revision = Some("r2".into());
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Ok((None, Some(doc))),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_applied().is_empty());
    assert!(data.get_application_rules_dirty());
    assert!(!data.get_modal_can_accept());
}

#[test]
fn desktop_application_rules_editor_explains_availability() {
    use peko::control::{
        DesktopApplicationRulesReceipt as Receipt, DesktopApplicationRulesStatus as Status,
    };
    use peko_client_core::{application_rules::Target, desktop_application_rules::Rule};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;
    app.snapshot.mode = "rule".into();
    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(None)));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_modal_error()
            .contains("Update the desktop background service")
    );
    assert!(!data.get_application_rules_writable());

    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    let mut doc = desktop_application_document(Status::Unqualified);
    let path = r"C:\Portable A\browser.exe";
    doc.rules.push(Rule::exact(path, Target::default(), true));
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_description().contains("qualified"));
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    assert!(!data.get_application_rules_writable());

    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    doc.status = Status::Protected;
    let _ = app.update(Message::ApplicationRulesLoaded(3, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_description().contains("Claude protection"));
    assert!(!data.get_application_rules_writable());

    app.snapshot.system_proxy = true;
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    doc.status = Status::TunRequired;
    let _ = app.update(Message::ApplicationRulesLoaded(4, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_description().contains("System proxy"));
    assert!(data.get_application_rules_applied().is_empty());
    assert!(data.get_application_rules_writable());
    let _ = app.ui_intent(
        Intent::ApplicationRulesTarget,
        path,
        &format!("{}:1", data.get_application_rules_target_context()),
    );
    let _ = app.ui_intent(Intent::ApplicationRulesSave, "", "");
    let generation = app.application_rules.generation;
    doc.rules[0].target = doc.targets[1].clone();
    doc.status = Status::Applied;
    doc.rules_revision = "r2".into();
    doc.applied_rules_revision = Some("r2".into());
    let receipt = Receipt {
        profile: doc.profile.clone(),
        source_digest: doc.source_digest.clone(),
        rules_revision: doc.rules_revision.clone(),
        rules: doc.rules.clone(),
        default_target: doc.default_target.clone(),
        default_reject_missing: doc.default_reject_missing,
        default_route_mode: doc.default_route_mode,
    };
    app.snapshot.system_proxy = false;
    app.snapshot.tun = true;
    let _ = app.update(Message::ApplicationRulesSaved(
        generation.wrapping_sub(1),
        Ok((Some(receipt.clone()), Some(doc.clone()))),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_applied().is_empty());
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Ok((Some(receipt.clone()), Some(doc.clone()))),
    ));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_modal_description()
            .contains("saved rules are active")
    );
    assert_eq!(data.get_application_rules_applied(), "r2");
    assert!(!data.get_modal_can_accept());

    let _ = app.ui_intent(
        Intent::ApplicationRulesTarget,
        path,
        &format!("{}:2", data.get_application_rules_target_context()),
    );
    let _ = app.ui_intent(Intent::ApplicationRulesSave, "", "");
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Err("fixture change and rollback failed".into()),
    ));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_application_rules_applied().is_empty(),
        "a failed reload can invalidate the last applied receipt"
    );
    assert!(data.get_application_rules_dirty());
    assert!(!data.get_modal_can_accept());
    let mut unconfirmed = doc.clone();
    unconfirmed.status = Status::RuntimeUnconfirmed;
    unconfirmed.applied_rules_revision = None;
    let _ = app.update(Message::ApplicationRulesLoaded(5, Ok(Some(unconfirmed))));
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_description().contains("has not confirmed"));
    assert!(data.get_modal_can_accept());
    let _ = app.ui_intent(Intent::ApplicationRulesSave, "", "");
    let mut other_document = doc;
    other_document.source_digest = "source-2".into();
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Ok((Some(receipt), Some(other_document.clone()))),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_applied().is_empty());
    assert!(
        data.get_modal_error()
            .contains("could not confirm this save")
    );
    assert!(data.get_application_rules_dirty());
    assert!(!data.get_modal_can_accept());
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(6, Ok(Some(other_document))));
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_applied().is_empty());
    assert!(data.get_application_rules_dirty());
}

#[test]
fn desktop_application_rules_unconfirmed_status_offers_reapply_recovery() {
    use peko::control::{
        DesktopApplicationRulesReceipt as Receipt, DesktopApplicationRulesStatus as Status,
    };
    use peko_client_core::protection::{Previous, Protection};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::ApplicationProxy);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let mut unconfirmed = desktop_applied_rules_document("r1");
    unconfirmed.status = Status::RuntimeUnconfirmed;
    unconfirmed.applied_rules_revision = None;
    let _ = app.update(Message::ApplicationRulesLoaded(
        1,
        Ok(Some(unconfirmed.clone())),
    ));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_status_tone(), 2);
    assert_eq!(data.get_application_rules_paused_action(), "reapply");
    assert!(data.get_application_rules_applied().is_empty());
    assert!(!data.get_application_rules_dirty());

    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "reapply", "");
    app.present_slint(&data, &mut models);
    assert!(app.application_rules.saving());
    assert!(data.get_application_rules_busy());

    let applied = desktop_applied_rules_document("r1");
    let receipt = Receipt {
        profile: applied.profile.clone(),
        source_digest: applied.source_digest.clone(),
        rules_revision: applied.rules_revision.clone(),
        rules: applied.rules.clone(),
        default_target: applied.default_target.clone(),
        default_reject_missing: applied.default_reject_missing,
        default_route_mode: applied.default_route_mode,
    };
    let generation = app.application_rules.generation;
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Ok((Some(receipt), Some(applied))),
    ));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_status_tone(), 1);
    assert_eq!(data.get_application_rules_paused_action(), "");
    assert_eq!(data.get_application_rules_applied(), "r1");
    assert!(!data.get_application_rules_busy());

    let mut failed = synchronized_reply(&app);
    failed.view_revision = app.view_revision;
    failed.snapshot = None;
    failed.notice = Err("fixture poll failed".into());
    let _ = app.update(Message::Finished(Box::new(failed)));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_status_tone(), 2);
    assert_eq!(data.get_application_rules_paused_action(), "unconfirmed");

    let mut recovered = synchronized_reply(&app);
    recovered.view_revision = app.view_revision;
    let _ = app.update(Message::Finished(Box::new(recovered)));
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(unconfirmed))));
    app.settings.claude_protection = Some(Arc::new(Protection::new(
        "fixture".into(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_busy());
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "reapply", "");
    app.present_slint(&data, &mut models);
    assert!(!app.application_rules.saving());
    assert!(!data.get_application_rules_busy());
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_busy());
}

#[test]
fn desktop_application_rules_editor_supports_three_matching_strategies() {
    use desktop_view::Picker;
    use peko::control::DesktopApplicationRulesStatus as Status;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::SimplifiedChinese;
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let doc = desktop_application_document(Status::NoRules);
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_match_modes().row_count(), 3);
    assert_eq!(
        data.get_application_rules_match_modes()
            .row_data(0)
            .unwrap(),
        "精确路径"
    );
    assert_eq!(
        data.get_application_rules_match_modes()
            .row_data(1)
            .unwrap(),
        "目录内同名"
    );
    assert_eq!(
        data.get_application_rules_match_modes()
            .row_data(2)
            .unwrap(),
        "仅按进程名"
    );

    let generation = app.application_rules.generation;
    let first = r"C:\Tools\codex\app-1.2.3\codex.exe";
    let second = r"D:\Other\codex.exe";
    let root_level = r"C:\single.exe";
    for path in [first, second, root_level] {
        let _ = app.ui_intent(Intent::ApplicationRulesPick, "", "");
        let _ = app.update(Message::FilePicked(
            Picker::Application(generation),
            Ok(Some(path.into())),
        ));
    }
    app.present_slint(&data, &mut models);
    let row0 = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row0.match_mode, 0);
    assert_eq!(row0.match_scope, first);
    assert!(data.get_modal_can_accept());

    // Switch first rule to DirectoryImage -> initialized to app-1.2.3, then step up to C:\Tools\codex.
    let _ = app.ui_intent(Intent::ApplicationRulesMatchMode, first, "1");
    app.present_slint(&data, &mut models);
    let row0 = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row0.match_mode, 1);
    assert_eq!(row0.match_directory, r"C:\Tools\codex\app-1.2.3");
    assert_eq!(row0.match_scope, r"C:\Tools\codex\app-1.2.3\**\codex.exe");
    assert!(row0.can_parent_dir);
    assert!(!row0.can_reset_dir);

    let _ = app.ui_intent(Intent::ApplicationRulesMatchDir, first, "up");
    app.present_slint(&data, &mut models);
    let row0 = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row0.match_directory, r"C:\Tools\codex");
    assert_eq!(row0.match_scope, r"C:\Tools\codex\**\codex.exe");
    assert!(row0.can_parent_dir);
    assert!(row0.can_reset_dir);

    // Search matches by match_directory as well as image_path.
    let _ = app.ui_intent(Intent::ApplicationRulesSearch, r"C:\Tools\codex", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    let _ = app.ui_intent(Intent::ApplicationRulesSearch, "", "");

    // Reset restores the immediate parent directory.
    let _ = app.ui_intent(Intent::ApplicationRulesMatchDir, first, "reset");
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .match_directory,
        r"C:\Tools\codex\app-1.2.3"
    );

    // Root-level executable cannot use DirectoryImage -> displays error and disables Save.
    let _ = app.ui_intent(Intent::ApplicationRulesMatchMode, root_level, "1");
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_error().contains("根目录"));
    assert!(!data.get_modal_can_accept());
    let _ = app.ui_intent(Intent::ApplicationRulesRemove, root_level, "");
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_error().is_empty());
    assert!(data.get_modal_can_accept());

    // Switching both codex.exe entries to ProcessName triggers duplicate-match error.
    let _ = app.ui_intent(Intent::ApplicationRulesMatchMode, first, "2");
    app.present_slint(&data, &mut models);
    let row0 = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row0.match_mode, 2);
    assert_eq!(row0.match_scope, "任意路径 · codex.exe");
    assert!(data.get_modal_can_accept());

    let _ = app.ui_intent(Intent::ApplicationRulesMatchMode, second, "2");
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_error().contains("重复"));
    assert!(!data.get_modal_can_accept());

    // Removing the duplicate resolves the conflict and re-enables Save.
    let _ = app.ui_intent(Intent::ApplicationRulesRemove, second, "");
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_error().is_empty());
    assert!(data.get_modal_can_accept());

    // English presentation updates labels and scope text cleanly.
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_application_rules_match_modes()
            .row_data(1)
            .unwrap(),
        "Same name in directory"
    );
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .match_scope,
        "Any path · codex.exe"
    );
}

#[test]
fn desktop_application_rules_editor_edits_saves_and_reverts_default_target() {
    use peko::control::{
        DesktopApplicationRulesReceipt as Receipt, DesktopApplicationRulesStatus as Status,
    };
    use peko_client_core::application_rules::{Target, TargetKind};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    let mut doc = desktop_application_document(Status::NoRules);
    doc.targets.push(Target {
        kind: TargetKind::Profile,
        name: "备用订阅".into(),
        profile_id: "22345678-1234-4234-8234-123456789abc".into(),
        ..Default::default()
    });
    let profile_idx = doc.targets.len() - 1;

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_dirty());
    assert!(!data.get_application_rules_default_show_missing());
    assert!(data.get_application_rules_default_reject_missing());

    // Selecting the secondary profile as default outbound marks dirty and shows missing toggle.
    let ctx = data.get_application_rules_target_context().to_string();
    let _ = app.ui_intent(
        Intent::ApplicationRulesDefaultTarget,
        &format!("{ctx}:{profile_idx}"),
        "",
    );
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_dirty());
    assert!(data.get_application_rules_default_show_missing());
    assert!(data.get_modal_can_accept());

    // Toggling default reject_missing updates UI state.
    let _ = app.ui_intent(Intent::ApplicationRulesDefaultMissing, "false", "");
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_default_reject_missing());

    // Reverting restores the document's original Follow default target and toggle.
    let _ = app.ui_intent(Intent::ApplicationRulesRevert, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_dirty());
    assert!(!data.get_application_rules_default_show_missing());
    assert!(data.get_application_rules_default_reject_missing());

    // Re-select, save, and confirm receipt clears dirty and updates applied revision.
    let ctx2 = data.get_application_rules_target_context().to_string();
    let _ = app.ui_intent(
        Intent::ApplicationRulesDefaultTarget,
        &format!("{ctx2}:{profile_idx}"),
        "",
    );
    let _ = app.ui_intent(Intent::ApplicationRulesDefaultMissing, "false", "");
    let _ = app.ui_intent(Intent::ApplicationRulesSave, "", "");
    let generation = app.application_rules.generation;
    let mut saved_doc = doc.clone();
    saved_doc.status = Status::Applied;
    saved_doc.rules_revision = "r2".into();
    saved_doc.applied_rules_revision = Some("r2".into());
    saved_doc.default_target = doc.targets[profile_idx].clone();
    saved_doc.default_reject_missing = false;
    let receipt = Receipt {
        profile: saved_doc.profile.clone(),
        source_digest: saved_doc.source_digest.clone(),
        rules_revision: saved_doc.rules_revision.clone(),
        rules: saved_doc.rules.clone(),
        default_target: saved_doc.default_target.clone(),
        default_reject_missing: saved_doc.default_reject_missing,
        default_route_mode: saved_doc.default_route_mode,
    };
    let _ = app.update(Message::ApplicationRulesSaved(
        generation,
        Ok((Some(receipt), Some(saved_doc))),
    ));
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_dirty());
    assert!(data.get_application_rules_default_show_missing());
    assert!(!data.get_application_rules_default_reject_missing());
    assert_eq!(data.get_application_rules_applied(), "r2");
}

fn capture_state(
    status: peko::control::CaptureStatus,
    modes: Vec<peko_client_core::application_scope::ScopeMode>,
    reason: Option<&str>,
    saved: peko_client_core::application_scope::Scope,
    applied: Option<peko_client_core::application_scope::Scope>,
    revision: u64,
    selected: bool,
) -> peko::control::CaptureState {
    use peko::control::{CaptureCapability, CaptureSnapshot, CaptureState, CaptureStatus};
    let applied_revision =
        (status == CaptureStatus::Applied && applied.is_some()).then_some(revision);
    CaptureState {
        snapshot: CaptureSnapshot {
            saved,
            applied,
            revision,
        },
        selected,
        applied_revision,
        status,
        capability: CaptureCapability {
            modes,
            reason: reason.map(str::to_owned),
        },
    }
}

#[test]
fn desktop_application_capture_editor_opens_from_network_settings() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    data.set_page(9);
    data.set_ready(true);
    let opened = std::rc::Rc::new(std::cell::Cell::new(false));
    let clicked = opened.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, _, _| {
            if intent == Intent::ApplicationCaptureOpen {
                clicked.set(true);
            }
        });
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);
    click_target(&window, "settings-section:1");
    motion_frame(&window, 300);
    click_target(&window, "desktop-application-capture-open");
    assert!(opened.get());
    window.hide().unwrap();
}

#[test]
fn desktop_application_capture_editor_explains_unqualified_and_protected_states() {
    use peko::control::CaptureStatus;
    use peko_client_core::application_scope::{Scope, ScopeMode};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;

    let _ = app.ui_intent(Intent::ApplicationCaptureOpen, "", "");
    let _ = app.update(Message::ApplicationCaptureLoaded(1, Ok(None)));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 19);
    assert!(
        data.get_modal_error()
            .contains("Update the desktop background service")
    );
    assert!(!data.get_application_capture_writable());
    assert!(!data.get_modal_can_accept());

    let _ = app.ui_intent(Intent::ApplicationCaptureRefresh, "", "");
    let _ = app.update(Message::ApplicationCaptureLoaded(
        2,
        Ok(Some(capture_state(
            CaptureStatus::Unavailable,
            Vec::new(),
            Some("windows_native_capture_unqualified"),
            Scope::default(),
            None,
            1,
            false,
        ))),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_description().contains("not qualified"));
    assert!(
        data.get_application_capture_status_text()
            .contains("WFP capture")
    );
    assert!(!data.get_application_capture_writable());
    assert!(!data.get_modal_can_accept());

    let _ = app.ui_intent(Intent::ApplicationCaptureRefresh, "", "");
    let _ = app.update(Message::ApplicationCaptureLoaded(
        3,
        Ok(Some(capture_state(
            CaptureStatus::Unavailable,
            Vec::new(),
            Some("custom_gate_reason"),
            Scope::default(),
            None,
            1,
            false,
        ))),
    ));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_application_capture_status_text()
            .contains("custom_gate_reason")
    );
    assert!(!data.get_application_capture_writable());

    let mut saved = Scope {
        mode: ScopeMode::Only,
        app_ids: Default::default(),
    };
    saved.app_ids.insert(r"C:\Apps\browser.exe".into());
    let _ = app.ui_intent(Intent::ApplicationCaptureRefresh, "", "");
    let _ = app.update(Message::ApplicationCaptureLoaded(
        4,
        Ok(Some(capture_state(
            CaptureStatus::Protected,
            vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude],
            None,
            saved,
            None,
            1,
            true,
        ))),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_description().contains("Claude protection"));
    assert!(data.get_application_capture_applied().is_empty());
    assert!(
        data.get_application_capture_status_text()
            .contains("Saved scope")
    );
    assert!(!data.get_application_capture_writable());
    assert!(!data.get_modal_can_accept());
}

#[test]
fn desktop_application_capture_editor_waits_for_effective_state() {
    use peko::control::CaptureStatus;
    use peko_client_core::application_scope::{Scope, ScopeMode};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;

    let modes = vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude];
    let mut initial_scope = Scope {
        mode: ScopeMode::Only,
        app_ids: Default::default(),
    };
    initial_scope.app_ids.insert(r"C:\Apps\first.exe".into());

    let _ = app.ui_intent(Intent::ApplicationCaptureOpen, "", "");
    let _ = app.update(Message::ApplicationCaptureLoaded(
        1,
        Ok(Some(capture_state(
            CaptureStatus::Stopped,
            modes.clone(),
            None,
            initial_scope.clone(),
            None,
            1,
            true,
        ))),
    ));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 19);
    assert!(data.get_application_capture_writable());
    assert!(!data.get_application_capture_dirty());
    assert!(
        !data.get_modal_can_accept(),
        "unchanged selected draft cannot be re-submitted"
    );
    assert!(data.get_application_capture_applied().is_empty());

    // Emptying a Selected-only scope must fail validation before apply.
    let _ = app.ui_intent(Intent::ApplicationCaptureRemove, r"C:\Apps\first.exe", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_application_capture_dirty());
    assert!(!data.get_modal_can_accept());
    assert!(data.get_modal_error().contains("at least one"));

    // Invalid relative path pick must be rejected without mutating the draft.
    let generation = app.application_capture.generation;
    let _ = app.update(Message::FilePicked(
        desktop_view::Picker::ApplicationCapture(generation),
        Ok(Some(std::path::PathBuf::from("relative.exe"))),
    ));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_capture_rows().row_count(), 0);
    assert!(data.get_modal_error().contains("valid full path"));

    let browser = r"C:\Apps\browser.exe";
    let missing = r"C:\Apps\missing.exe";
    for path in [browser, missing] {
        let _ = app.update(Message::FilePicked(
            desktop_view::Picker::ApplicationCapture(generation),
            Ok(Some(std::path::PathBuf::from(path))),
        ));
    }
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_error().is_empty());
    assert_eq!(data.get_application_capture_rows().row_count(), 2);
    assert!(data.get_modal_can_accept());

    // Search filters rows non-destructively.
    let _ = app.ui_intent(Intent::ApplicationCaptureSearch, "missing", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_capture_rows().row_count(), 1);
    let _ = app.ui_intent(Intent::ApplicationCaptureSearch, "", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_capture_rows().row_count(), 2);

    // Apply draft and verify stale-generation save ACK is ignored.
    let mut saved_two = Scope {
        mode: ScopeMode::Only,
        app_ids: Default::default(),
    };
    saved_two.app_ids.insert(browser.into());
    saved_two.app_ids.insert(missing.into());
    let mut applied_one = Scope {
        mode: ScopeMode::Only,
        app_ids: Default::default(),
    };
    applied_one.app_ids.insert(browser.into());

    let _ = app.ui_intent(Intent::Confirm, "", "");
    let waiting_state = capture_state(
        CaptureStatus::Stopped,
        modes.clone(),
        None,
        saved_two.clone(),
        None,
        2,
        true,
    );
    let _ = app.update(Message::ApplicationCaptureSaved(
        generation.wrapping_sub(1),
        Ok((
            Some(waiting_state.snapshot.clone()),
            Some(waiting_state.clone()),
        )),
    ));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_application_capture_applied().is_empty(),
        "stale save ack must be ignored"
    );

    // Backend saves first while native capture is still waiting for readiness.
    let _ = app.update(Message::ApplicationCaptureSaved(
        generation,
        Ok((Some(waiting_state.snapshot.clone()), Some(waiting_state))),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_application_capture_applied().is_empty());
    assert!(
        data.get_modal_description().contains("waiting"),
        "saved scope must not look active before native readiness"
    );
    assert!(!data.get_application_capture_dirty());
    assert!(!data.get_modal_can_accept());

    // Later refresh observes active capture with missing app filtered out.
    let _ = app.ui_intent(Intent::ApplicationCaptureRefresh, "", "");
    let live_filtered = capture_state(
        CaptureStatus::Applied,
        modes,
        None,
        saved_two,
        Some(applied_one),
        2,
        true,
    );
    let _ = app.update(Message::ApplicationCaptureLoaded(
        2,
        Ok(Some(live_filtered)),
    ));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_modal_description()
            .contains("skipped from capture")
    );
    assert!(data.get_application_capture_applied().contains("1 of 2"));
    assert!(data.get_application_capture_summary().contains("1/2"));

    // Dirty edits ask for discard confirmation on cancel/close.
    let _ = app.ui_intent(Intent::ApplicationCaptureRemove, missing, "");
    app.present_slint(&data, &mut models);
    assert!(data.get_application_capture_dirty());
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 1);
    assert!(data.get_modal_title().contains("Discard"));
    let _ = app.ui_intent(Intent::Confirm, "", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 0);
}

#[test]
fn desktop_application_capture_save_error_preserves_sanitized_detail() {
    use peko::control::CaptureStatus;
    use peko_client_core::application_scope::{Scope, ScopeMode};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;

    let _ = app.ui_intent(Intent::ApplicationCaptureOpen, "", "");
    let _ = app.update(Message::ApplicationCaptureLoaded(
        1,
        Ok(Some(capture_state(
            CaptureStatus::Stopped,
            vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude],
            None,
            Scope::default(),
            None,
            1,
            true,
        ))),
    ));
    let _ = app.ui_intent(Intent::ApplicationCaptureMode, "exclude", "");
    let generation = app.application_capture.generation;
    let _ = app.update(Message::FilePicked(
        desktop_view::Picker::ApplicationCapture(generation),
        Ok(Some(std::path::PathBuf::from(r"C:\Apps\browser.exe"))),
    ));
    let _ = app.ui_intent(Intent::Confirm, "", "");
    let _ = app.update(Message::ApplicationCaptureSaved(
        generation,
        Err(r"WFP prepare failed at C:\Users\alice\secret.exe".into()),
    ));
    app.present_slint(&data, &mut models);
    let err = data.get_modal_error().to_string();
    assert!(err.contains("Your draft was kept"), "{err}");
    assert!(err.contains("WFP prepare failed at <app-path>"), "{err}");
    assert!(!err.contains("alice"), "{err}");
}

#[test]
fn profile_extension_preview_reports_stale_candidate() {
    use peko_client_runtime::engine::{ProfileExtensionDocument, ProfileExtensionPreviewResult};

    let mut editor = profile_extension::Editor::new("fixture".into());
    editor.load(ProfileExtensionDocument {
        draft: Default::default(),
        base_revision: 4,
        editable: true,
    });
    let preview = |revision| ProfileExtensionPreviewResult {
        diff: Default::default(),
        base_revision: revision,
        sha256: "a".repeat(64),
    };
    let original = editor.revision();
    assert!(editor.accept_preview(original, preview(4)));
    assert!(editor.apply_request().is_some());
    assert!(editor.edited().is_some());
    assert!(editor.apply_request().is_none());
    assert!(!editor.accept_preview(original, preview(4)));
    assert!(!editor.accept_preview(editor.revision(), preview(5)));
    assert!(editor.accept_preview(editor.revision(), preview(4)));
    assert!(matches!(
        editor.apply_request(),
        Some(peko_client_runtime::control::Command::ProfileExtensionApply {
            profile_id, expected: 4, preview_sha256, ..
        }) if profile_id == "fixture" && preview_sha256 == "a".repeat(64)
    ));
}

#[test]
fn profile_extension_renderer_projects_only_reviewable_metadata() {
    use peko_client_core::config::profile_extensions::{
        CustomProfile, ExtensionMode, ProfileExtension, ProviderRef, ProviderSource, ScriptDraft,
    };
    use peko_client_runtime::engine::ProfileExtensionDocument;

    let mut app = fixture(Page::Profiles);
    let script_id = uuid::Uuid::new_v4();
    let digest = "a".repeat(64);
    let mut editor = profile_extension::Editor::new("fixture".into());
    editor.load(ProfileExtensionDocument {
        draft: ProfileExtension {
            mode: ExtensionMode::Combined,
            custom: Some(CustomProfile {
                providers: vec![ProviderRef {
                    id: uuid::Uuid::new_v4(),
                    label: "Safe source name".into(),
                    source: ProviderSource::Https {
                        url: "https://example.invalid/?token=source-fixture-secret"
                            .parse()
                            .unwrap(),
                    },
                }],
                groups: Vec::new(),
                dialers: Default::default(),
            }),
            ..Default::default()
        },
        base_revision: 4,
        editable: true,
    });
    editor.script = Some(ScriptDraft {
        id: script_id,
        source: "function main(config) { /* private fixture source */ return config; }".into(),
        origin: None,
        content_sha256: digest.clone(),
    });
    app.profile_extension = Some(editor);
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);
    app.present(&data, &mut models);
    let frame = serde_json::to_string(&data.snapshot()).unwrap();
    assert!(frame.contains("Safe source name"));
    assert!(frame.contains(&format!("{script_id}:{digest}")));
    assert!(!frame.contains("source-fixture-secret"));
    assert!(!frame.contains("private fixture source"));
}

#[test]
fn profile_age_key_drafts_are_absent_from_renderer_frames() {
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Profiles);

    let _ = app.ui_intent(Intent::AddProfile, "", "");
    let import_reset = app.import_age_key_reset.to_string();
    let _ = app.ui_intent(Intent::ProfileAgeKey, "private-import-draft", &import_reset);
    assert_eq!(app.profile_age_key, "private-import-draft");
    app.present(&data, &mut models);
    let frame = data.snapshot();
    assert_eq!(frame.modal, 3);
    assert!(
        !serde_json::to_string(&frame)
            .unwrap()
            .contains("private-import-draft")
    );
    app.reset_import_age_key();
    app.present(&data, &mut models);
    assert_ne!(
        data.snapshot().import_age_key_reset,
        frame.import_age_key_reset
    );
    let _ = app.ui_intent(Intent::ProfileAgeKey, "stale-import-draft", &import_reset);
    assert!(app.profile_age_key.is_empty());
    let current_import_reset = app.import_age_key_reset.to_string();
    let _ = app.ui_intent(
        Intent::ProfileAgeKey,
        "new-import-draft",
        &current_import_reset,
    );
    assert_eq!(app.profile_age_key, "new-import-draft");

    app.reset_import_age_key();
    app.import_open = false;
    let _ = app.ui_intent(Intent::EditProfile, "fixture", "");
    let edit_reset = app.edit_age_key_reset.to_string();
    let _ = app.ui_intent(Intent::EditAgeKey, "private-edit-draft", &edit_reset);
    assert_eq!(
        app.profile_editor.as_ref().unwrap().age_key,
        "private-edit-draft"
    );
    app.present(&data, &mut models);
    let frame = data.snapshot();
    assert_eq!(frame.modal, 2);
    assert!(
        !serde_json::to_string(&frame)
            .unwrap()
            .contains("private-edit-draft")
    );
    app.reset_edit_age_key();
    app.present(&data, &mut models);
    assert_ne!(data.snapshot().edit_age_key_reset, frame.edit_age_key_reset);
    let _ = app.ui_intent(Intent::EditAgeKey, "stale-edit-draft", &edit_reset);
    assert!(app.profile_editor.as_ref().unwrap().age_key.is_empty());
    let current_edit_reset = app.edit_age_key_reset.to_string();
    let _ = app.ui_intent(Intent::EditAgeKey, "new-edit-draft", &current_edit_reset);
    assert_eq!(
        app.profile_editor.as_ref().unwrap().age_key,
        "new-edit-draft"
    );
}

#[test]
fn network_report_is_replaced_and_late_results_cannot_reappear_after_navigation() {
    let report = || network_tools::Report {
        schema: 1,
        tool: network_tools::Tool::Website,
        target: "https://example.test".into(),
        elapsed_ms: 1,
        status: "complete",
        entries: [
            "系统 DNS",
            "内核 DNS",
            "本机代理",
            "HTTPS",
            "HTTP",
            "采用协议",
            "实际线路",
        ]
        .into_iter()
        .map(|label| network_tools::Entry {
            label: label.into(),
            detail: "示例响应".into(),
            success: Some(true),
            code: "ok",
            detail_english: None,
        })
        .collect(),
    };
    let mut app = fixture(Page::Tests);
    app.test_results = vec!["旧记录".into()];
    app.probing = true;
    let generation = app.network_test_generation;
    let _ = app.update(Message::ProbeDone(generation, Ok(report())));
    assert_eq!(app.test_results.len(), 9);
    assert_eq!(app.test_results[0], "检查状态 · 完成 · 1 ms");
    assert!(!app.test_results.iter().any(|line| line.contains("旧记录")));
    let _ = app.update(Message::Navigate(Page::Home));
    assert!(app.test_results.is_empty());
    let _ = app.update(Message::Navigate(Page::Tests));
    let _ = app.update(Message::ProbeDone(generation, Ok(report())));
    assert!(app.test_results.is_empty());
    app.test_results = vec!["新结果".into()];
    app.probing = true;
    let _ = app.update(Message::NetworkTool(network_tools::Tool::Tls.index()));
    assert!(!app.probing);
    assert!(app.test_results.is_empty());
    let _ = app.update(Message::ProbeDone(generation, Ok(report())));
    assert!(app.test_results.is_empty());
    app.probing = true;
    let _ = app.update(Message::ProbeCancel);
    assert!(!app.probing);
    assert_eq!(app.test_results, ["检查已取消"]);
}

#[test]
fn english_network_report_displays_translated_status_and_preserves_raw_evidence() {
    let mut app = fixture(Page::Tests);
    app.presentation_language = Language::English;
    let generation = app.network_test_generation;
    let report = network_tools::Report {
        schema: 1,
        tool: network_tools::Tool::Dns,
        target: "https://example.test".into(),
        elapsed_ms: 42,
        status: "partial",
        entries: vec![network_tools::Entry {
            label: "系统 DNS".into(),
            detail: "系统解析失败或超时".into(),
            success: Some(false),
            code: "dns_failed",
            detail_english: None,
        }],
    };
    let _ = app.update(Message::ProbeDone(generation, Ok(report)));
    assert_eq!(app.test_results[0], "Status · Partial · 42 ms");
    assert_eq!(
        app.test_results[2],
        "System DNS · System DNS failed or timed out"
    );
    assert_eq!(app.network_codes, ["dns_failed"]);
}

#[test]
fn network_report_follows_language_changes_from_another_client() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Tests);
    app.settings.language = LanguagePreference::SimplifiedChinese;
    app.presentation_language = Language::SimplifiedChinese;
    let report = network_tools::Report {
        schema: 1,
        tool: network_tools::Tool::Dns,
        target: "https://example.test".into(),
        elapsed_ms: 42,
        status: "partial",
        entries: vec![network_tools::Entry {
            label: "系统 DNS".into(),
            detail: "保留原始值".into(),
            success: Some(false),
            code: "dns_failed",
            detail_english: None,
        }],
    };
    let generation = app.network_test_generation;
    let _ = app.update(Message::ProbeDone(generation, Ok(report)));
    assert_eq!(app.test_results[0], "检查状态 · 部分完成 · 42 ms");
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_network_results().row_data(0).unwrap(),
        "检查状态 · 部分完成 · 42 ms"
    );
    let mut english = synchronized_reply(&app);
    english.settings.language = LanguagePreference::English;
    let _ = app.update(Message::Finished(Box::new(english)));
    assert_eq!(app.test_results[0], "Status · Partial · 42 ms");
    assert_eq!(app.test_results[2], "System DNS · 保留原始值");
    assert_eq!(app.network_codes, ["dns_failed"]);
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_network_results().row_data(0).unwrap(),
        "Status · Partial · 42 ms"
    );
    assert_eq!(
        data.get_network_results().row_data(2).unwrap(),
        "System DNS · 保留原始值"
    );
    let mut chinese = synchronized_reply(&app);
    chinese.settings.language = LanguagePreference::SimplifiedChinese;
    let _ = app.update(Message::Finished(Box::new(chinese)));
    assert_eq!(app.test_results[0], "检查状态 · 部分完成 · 42 ms");
    assert_eq!(app.test_results[2], "系统 DNS · 保留原始值");

    let _ = app.update(Message::ProbeCancel);
    let mut english = synchronized_reply(&app);
    english.settings.language = LanguagePreference::English;
    let _ = app.update(Message::Finished(Box::new(english)));
    assert_eq!(app.test_results, ["Check cancelled"]);
    assert_eq!(app.network_codes, ["cancelled"]);

    let _ = app.update(Message::Probe(String::new()));
    let generation = app.network_test_generation;
    let _ = app.update(Message::ProbeDone(generation, Err("原始错误".into())));
    let mut chinese = synchronized_reply(&app);
    chinese.settings.language = LanguagePreference::SimplifiedChinese;
    let _ = app.update(Message::Finished(Box::new(chinese)));
    assert_eq!(app.test_results, ["检查失败 · 原始错误"]);
    assert!(app.network_codes.is_empty());

    app.claude.protection_pending = Some(true);
    let _ = app.update(Message::Probe(String::new()));
    assert_eq!(app.test_results, ["Claude 保护切换中，请稍后重试"]);
    let mut english = synchronized_reply(&app);
    english.settings.language = LanguagePreference::English;
    let _ = app.update(Message::Finished(Box::new(english)));
    assert_eq!(
        app.test_results,
        ["Claude protection is changing; try again shortly"]
    );
    assert!(app.network_codes.is_empty());
    let _ = app.update(Message::Navigate(Page::Home));
    let _ = app.update(Message::Navigate(Page::Tests));
    assert!(app.test_results.is_empty());
    assert!(app.network_result.is_none());
}

#[test]
fn english_update_results_localize_projection_without_changing_failure_state() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;
    let failure = "更新失败：安装授权已取消；本次未停止原后台";
    app.update_outcome(failure.into(), true);
    app.present_slint(&data, &mut models);
    let expected = "Update failed: Installation authorization cancelled; existing background process not stopped";
    assert_eq!(data.get_notice(), expected);
    assert_eq!(data.get_update_status(), expected);
    assert_eq!(app.pending_update_failure.as_deref(), Some(failure));
    assert_eq!(app.updates.failure.as_deref(), Some(failure));
    let windows_failure = "更新失败：安装未完成：文件仍被占用（resources/GeoIP.dat），请处理后重试";
    app.update_outcome(windows_failure.into(), true);
    app.present_slint(&data, &mut models);
    let windows_expected = "Update failed: Installation incomplete: File is still in use (resources/GeoIP.dat); resolve the issue and retry";
    assert_eq!(data.get_notice(), windows_expected);
    assert_eq!(data.get_update_status(), windows_expected);
    assert_eq!(app.pending_update_failure.as_deref(), Some(windows_failure));
    let download_failure = "内核代理：安装包 SHA256 校验失败，请重试；系统代理：安装包 SHA256 校验失败，请重试；内核直连：安装包 SHA256 校验失败，请重试（已尝试可用代理和直连）";
    app.fail_update(download_failure.into());
    app.present_slint(&data, &mut models);
    let download_expected = "Update failed: Core proxy: Package SHA256 verification failed; retry; System proxy: Package SHA256 verification failed; retry; Core direct: Package SHA256 verification failed; retry (tried available proxies and direct connections)";
    assert_eq!(data.get_notice(), download_expected);
    assert_eq!(data.get_update_status(), download_expected);
    assert_eq!(
        app.pending_update_failure.as_deref(),
        Some(format!("更新失败：{download_failure}").as_str())
    );
    let _ = app.update(Message::DismissNotice);
    assert!(app.pending_update_failure.is_none());
    assert!(app.updates.failure.is_none());
    app.updates.outcome = Some("已更新至 0.6.7；后台和内核已启动".into());
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_update_status(),
        "Updated to 0.6.7; background process and core started"
    );
    app.updates.outcome = None;
    app.updates.finish(Ok(None));
    app.present_slint(&data, &mut models);
    assert!(data.get_update_status().ends_with("No updates found"));
    assert!(app.updates.status.ends_with("未发现新版本"));
    app.updates.finish_check(Ok(update::Check {
        available: None,
        preview_incomplete: true,
    }));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_update_status()
            .ends_with("Pre-release check incomplete")
    );
    assert!(!data.get_update_status().contains("No updates found"));
    assert!(app.updates.begin());
    let check_id = app.updates.check_id;
    let reason = "检查更新失败（已尝试 4 次）：校验文件格式无效: 東京";
    let _ = app.update(Message::UpdateChecked(check_id, Err(reason.into())));
    app.present_slint(&data, &mut models);
    let expected = "Update check failed after 4 attempts: The checksum file is invalid: 東京";
    assert!(
        data.get_notice().starts_with(expected),
        "{}",
        data.get_notice()
    );
    assert!(data.get_notice().contains("How to resolve:"));
    assert!(data.get_notice_update_actions());
    assert!(data.get_update_status().ends_with(expected));
    assert!(app.updates.status.contains(reason));
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert!(
        data.get_notice().starts_with(reason),
        "{}",
        data.get_notice()
    );
    assert!(data.get_notice().contains("处理建议："));
    assert!(data.get_notice_update_actions());
    assert!(data.get_update_status().ends_with(reason));
    assert!(!data.get_update_status().contains("检查失败：检查更新失败"));

    assert!(app.updates.begin());
    let redirect_id = app.updates.check_id;
    let redirect_reason = "检查更新失败（已尝试 4 次）：内核代理：GitHub 返回 HTTP 301 Moved Permanently；Release 订阅返回 HTTP 301 Moved Permanently，重定向至 https://github.com/Ive4/Peko-Moved/releases/latest（已尝试可用代理和直连）";
    let _ = app.update(Message::UpdateChecked(
        redirect_id,
        Err(redirect_reason.into()),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().contains("处理建议："));
    assert!(
        data.get_notice()
            .contains("https://github.com/Ive4/Peko-Moved/releases")
    );
    assert!(data.get_notice_update_actions());
    assert_eq!(
        app.update_check_notice
            .as_ref()
            .and_then(|notice| notice.release_url()),
        Some("https://github.com/Ive4/Peko-Moved/releases")
    );
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().contains("How to resolve:"));
    assert!(
        data.get_notice()
            .contains("Detected releases page: https://github.com/Ive4/Peko-Moved/releases")
    );
}

#[test]
fn unreachable_recheck_notice_tracks_language_without_changing_the_recorded_result() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Home);
    for (raw, english) in [
        (
            "全部节点不可达，TUN 仍开启。请更换节点；更新失败后会自动尝试直连。",
            "All nodes are unreachable; TUN remains enabled. Choose another node; failed updates will retry using a direct connection.",
        ),
        (
            "全部节点不可达，系统代理仍开启。请更换节点；更新失败后会自动尝试直连。",
            "All nodes are unreachable; system proxy remains enabled. Choose another node; failed updates will retry using a direct connection.",
        ),
    ] {
        app.dismiss_notice();
        app.presentation_language = Language::SimplifiedChinese;
        app.show_unreachable_nodes("测速", 3);
        let (aborter, _) = AbortHandle::new_pair();
        app.recovery_aborter = Some(aborter);
        let _ = app.update(Message::UnreachableRecovered(
            app.delay_generation,
            Ok(Some(raw.into())),
        ));
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_notice(), raw);
        app.presentation_language = Language::English;
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_notice(), english);
        assert_eq!(app.notice, raw);
        assert!(app.notice_network_recovery);
    }
}

#[test]
fn unreachable_notice_and_recheck_failure_follow_language() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Home);
    app.dismiss_notice();
    app.presentation_language = Language::SimplifiedChinese;
    app.show_unreachable_nodes("节点甲", 3);
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().contains("节点甲：3 个节点不可达"));

    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().contains("节点甲: 3 nodes unreachable"));

    let (aborter, _) = AbortHandle::new_pair();
    app.recovery_aborter = Some(aborter);
    let _ = app.update(Message::UnreachableRecovered(
        app.delay_generation,
        Err("provider 原文".into()),
    ));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_notice(), "Node recheck failed: provider 原文");
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_notice(), "节点复测失败：provider 原文");

    app.dismiss_notice();
    app.show_scheduled_unreachable_nodes(1);
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().contains("本次定时测速"));
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().contains("Scheduled latency test"));

    let (aborter, _) = AbortHandle::new_pair();
    app.recovery_aborter = Some(aborter);
    let _ = app.update(Message::UnreachableRecovered(
        app.delay_generation,
        Ok(None),
    ));
    app.present_slint(&data, &mut models);
    assert!(!app.notice_visible);
    assert!(data.get_notice().is_empty());
}

#[test]
fn network_tools_remain_reachable_after_scrolling_other_pages() {
    use slint::platform::WindowEvent;

    let adapter = ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let groups: peko_desktop_protocol::List<_> = (0..100)
        .map(|index| peko_desktop_protocol::GroupItem {
            id: format!("group-{index}").into(),
            title: format!("Group {index}").into(),
            ..Default::default()
        })
        .collect::<Vec<_>>()
        .into();
    let profiles: peko_desktop_protocol::List<_> = (0..100)
        .map(|index| peko_desktop_protocol::ProfileItem {
            id: format!("profile-{index}").into(),
            name: format!("Profile {index}").into(),
            ..Default::default()
        })
        .collect::<Vec<_>>()
        .into();
    let frame = |page, text_scale| peko_desktop_protocol::Frame {
        page,
        text_scale,
        ready: true,
        running: true,
        groups: if page == 1 {
            groups.clone()
        } else {
            Default::default()
        },
        profiles: if page == 2 {
            profiles.clone()
        } else {
            Default::default()
        },
        ..Default::default()
    };
    let events = pointer_events(&window);
    window.show().unwrap();
    for (width, height, text_scale) in [(800, 450, 100), (950, 700, 100), (1280, 800, 130)] {
        adapter.set_size(slint::PhysicalSize::new(width, height));
        for page in [1, 2] {
            let mut previous_network = frame(6, text_scale);
            previous_network.network_results = (0..100)
                .map(|index| format!("Previous diagnostic result {index}").into())
                .collect::<Vec<_>>()
                .into();
            peko_desktop_ui::apply(&previous_network, &data, &mut models);
            data.set_scroll_network(0.);
            motion_frame(&window, 0);
            let viewport = target_bounds("network-detail-viewport");
            window
                .window()
                .dispatch_event(WindowEvent::PointerScrolled {
                    position: slint::LogicalPosition::new(
                        viewport[0] + viewport[2] / 2.,
                        viewport[1] + viewport[3] / 2.,
                    ),
                    delta_x: 0.,
                    delta_y: -100_000.,
                });
            motion_frame(&window, 50);
            assert!(
                data.get_scroll_network() < 0.,
                "{width}x{height}: previous network results must scroll"
            );

            peko_desktop_ui::apply(&frame(page, text_scale), &data, &mut models);
            motion_frame(&window, 0);
            let content = target_bounds("content");
            window
                .window()
                .dispatch_event(WindowEvent::PointerScrolled {
                    position: slint::LogicalPosition::new(
                        content[0] + content[2] / 2.,
                        content[1] + content[3] / 2.,
                    ),
                    delta_x: 0.,
                    delta_y: -100_000.,
                });
            motion_frame(&window, 50);
            let offset = if page == 1 {
                data.get_scroll_proxies()
            } else {
                data.get_scroll_profiles()
            };
            assert!(offset < 0., "{width}x{height} page {page}: {offset}");

            peko_desktop_ui::apply(&frame(6, text_scale), &data, &mut models);
            TARGETS.with(|targets| targets.borrow_mut().clear());
            motion_frame(&window, 0);
            let geometry = window.global::<UiGeometry>();
            geometry.set_revision(geometry.get_revision().wrapping_add(1));
            motion_frame(&window, 5);
            let content = target_bounds("content");
            let first = target_bounds("network-tool:0");
            let viewport = target_bounds("network-detail-viewport");
            let action = target_bounds("button:检查");
            assert!(
                action[1] >= viewport[1] && action[1] + action[3] <= viewport[1] + viewport[3],
                "{width}x{height} from page {page}: action {action:?}, viewport {viewport:?}"
            );
            assert_eq!(
                data.get_scroll_network(),
                0.,
                "{width}x{height} from page {page}: stale detail offset"
            );
            assert!(
                first[1] >= content[1] && first[1] + first[3] <= content[1] + content[3],
                "{width}x{height} from page {page}: tool {first:?}, content {content:?}"
            );
            events.borrow_mut().clear();
            click_target(&window, "network-tool:0");
            assert_eq!(
                events.borrow().last(),
                Some(&(Intent::NetworkTool, "0".into(), "".into()))
            );
            window
                .window()
                .dispatch_event(WindowEvent::PointerScrolled {
                    position: slint::LogicalPosition::new(
                        first[0] + first[2] / 2.,
                        first[1] + first[3] / 2.,
                    ),
                    delta_x: 0.,
                    delta_y: -100_000.,
                });
            motion_frame(&window, 50);
            let last = target_bounds("network-tool:11");
            assert!(
                last[1] >= content[1] && last[1] + last[3] <= content[1] + content[3],
                "{width}x{height} from page {page}: tool {last:?}, content {content:?}"
            );
            events.borrow_mut().clear();
            click_target(&window, "network-tool:11");
            assert_eq!(
                events.borrow().last(),
                Some(&(Intent::NetworkTool, "11".into(), "".into()))
            );
            peko_desktop_ui::apply(&frame(page, text_scale), &data, &mut models);
            motion_frame(&window, 0);
            peko_desktop_ui::apply(&frame(6, text_scale), &data, &mut models);
            motion_frame(&window, 0);
            let reopened = target_bounds("network-tool:0");
            assert!(
                reopened[1] >= content[1] && reopened[1] + reopened[3] <= content[1] + content[3],
                "{width}x{height} return from page {page}: tool {reopened:?}, content {content:?}"
            );
        }
    }
    window.hide().unwrap();
}

#[test]
fn remounted_subscription_list_clamps_a_stale_scroll_position() {
    use slint::platform::WindowEvent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    pointer_events(&window);
    let profiles = (0..100)
        .map(|index| peko_desktop_protocol::ProfileItem {
            id: format!("profile-{index}").into(),
            name: format!("Profile {index}").into(),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let mut profile_frame = peko_desktop_protocol::Frame {
        page: 2,
        text_scale: 100,
        ready: true,
        profiles: profiles.clone().into(),
        ..Default::default()
    };
    peko_desktop_ui::apply(&profile_frame, &data, &mut models);
    window.show().unwrap();
    motion_frame(&window, 0);
    let content = target_bounds("content");
    window
        .window()
        .dispatch_event(WindowEvent::PointerScrolled {
            position: slint::LogicalPosition::new(
                content[0] + content[2] / 2.,
                content[1] + content[3] / 2.,
            ),
            delta_x: 0.,
            delta_y: -100_000.,
        });
    motion_frame(&window, 50);
    assert!(data.get_scroll_profiles() < 0.);
    let network = peko_desktop_protocol::Frame {
        page: 6,
        text_scale: 100,
        ..Default::default()
    };
    peko_desktop_ui::apply(&network, &data, &mut models);
    motion_frame(&window, 0);
    profile_frame.profiles = profiles[..12].to_vec().into();
    peko_desktop_ui::apply(&profile_frame, &data, &mut models);
    TARGETS.with(|targets| targets.borrow_mut().clear());
    motion_frame(&window, 0);
    let geometry = window.global::<UiGeometry>();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    motion_frame(&window, 5);
    let last = target_bounds("profile:profile-11");
    let content = target_bounds("content");
    assert!(
        last[1] >= content[1] && last[1] + last[3] <= content[1] + content[3],
        "last profile {last:?} is outside {content:?}"
    );
    assert!(data.get_scroll_profiles() < 0.);
    peko_desktop_ui::apply(&network, &data, &mut models);
    motion_frame(&window, 0);
    profile_frame.profiles = vec![profiles[0].clone()].into();
    peko_desktop_ui::apply(&profile_frame, &data, &mut models);
    TARGETS.with(|targets| targets.borrow_mut().clear());
    motion_frame(&window, 0);
    let geometry = window.global::<UiGeometry>();
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    motion_frame(&window, 5);
    let profile = target_bounds("profile:profile-0");
    let content = target_bounds("content");
    assert!(
        profile[1] >= content[1] && profile[1] + profile[3] <= content[1] + content[3],
        "profile {profile:?} is outside {content:?}"
    );
    assert_eq!(data.get_scroll_profiles(), 0.);
    window.hide().unwrap();
}

#[test]
fn remounted_long_pages_preserve_valid_scroll_positions() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    pointer_events(&window);
    let mut network = peko_desktop_protocol::Frame {
        page: 6,
        text_scale: 100,
        ready: true,
        ..Default::default()
    };
    network.network_results = (0..100)
        .map(|index| format!("Diagnostic result {index}").into())
        .collect::<Vec<_>>()
        .into();
    let profiles = peko_desktop_protocol::Frame {
        page: 2,
        text_scale: 100,
        ready: true,
        profiles: (0..100)
            .map(|index| peko_desktop_protocol::ProfileItem {
                id: format!("profile-{index}").into(),
                name: format!("Profile {index}").into(),
                ..Default::default()
            })
            .collect::<Vec<_>>()
            .into(),
        ..Default::default()
    };
    let home = peko_desktop_protocol::Frame {
        text_scale: 100,
        ready: true,
        ..Default::default()
    };
    window.show().unwrap();
    for (page, network_page) in [(&network, true), (&profiles, false)] {
        peko_desktop_ui::apply(page, &data, &mut models);
        motion_frame(&window, 5);
        if network_page {
            data.set_scroll_network(-100.);
        } else {
            data.set_scroll_profiles(-100.);
        }
        motion_frame(&window, 5);
        let offset = if network_page {
            data.get_scroll_network()
        } else {
            data.get_scroll_profiles()
        };
        assert_eq!(offset, -100.);
        peko_desktop_ui::apply(&home, &data, &mut models);
        motion_frame(&window, 5);
        peko_desktop_ui::apply(page, &data, &mut models);
        motion_frame(&window, 5);
        let restored = if network_page {
            data.get_scroll_network()
        } else {
            data.get_scroll_profiles()
        };
        assert_eq!(restored, offset, "page {}", page.page);
    }
    window.hide().unwrap();
}

#[test]
fn window_controls_remain_available_during_subscription_and_proxy_updates() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    pointer_events(&window);
    let closed = std::rc::Rc::new(std::cell::Cell::new(0));
    let requests = closed.clone();
    window.window().on_close_requested(move || {
        requests.set(requests.get() + 1);
        slint::CloseRequestResponse::KeepWindowShown
    });
    window.window().set_maximized(false);
    window.window().set_minimized(false);
    window.show().unwrap();
    let profiles: peko_desktop_protocol::List<_> = ["original", "temporary"]
        .into_iter()
        .map(|name| peko_desktop_protocol::ProfileItem {
            id: name.into(),
            name: name.into(),
            source: "https://example.test/subscription".into(),
            ..Default::default()
        })
        .collect::<Vec<_>>()
        .into();
    let nodes = (0..4)
        .map(|index| peko_desktop_protocol::NodePair {
            left: peko_desktop_protocol::NodeItem {
                name: format!("fixture-node-{index}").into(),
                valid: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let groups: peko_desktop_protocol::List<_> = (0..4)
        .map(|index| peko_desktop_protocol::GroupItem {
            id: format!("group-{index}").into(),
            title: format!("Group {index}").into(),
            expanded: true,
            nodes: nodes.clone().into(),
            ..Default::default()
        })
        .collect::<Vec<_>>()
        .into();
    for (index, (page, working, modal)) in [
        (2, true, 0),
        (1, false, 0),
        (2, true, 1),
        (1, true, 0),
        (2, false, 0),
        (1, false, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let frame = peko_desktop_protocol::Frame {
            page,
            working,
            modal,
            text_scale: 100,
            ready: true,
            running: true,
            profiles: if page == 2 {
                profiles.clone()
            } else {
                Default::default()
            },
            groups: if page == 1 {
                groups.clone()
            } else {
                Default::default()
            },
            ..Default::default()
        };
        peko_desktop_ui::apply(&frame, &data, &mut models);
        motion_frame(&window, 0);
        if modal == 0 {
            ui_testing::advance(1000);
            click_target(&window, "window-drag");
            click_target(&window, "window-drag");
            assert!(
                window.window().is_maximized(),
                "maximize during update {index}"
            );
            ui_testing::advance(1000);
            click_target(&window, "window-drag");
            click_target(&window, "window-drag");
            assert!(
                !window.window().is_maximized(),
                "restore during update {index}"
            );
        }
        click_target(&window, "window-close");
        assert_eq!(closed.get(), index + 1, "close during update {index}");
    }
    window.hide().unwrap();
}

#[test]
fn home_overview_reports_host_exit_dns_and_each_service_without_overclaiming() {
    use peko::overview::{Health, Status, TARGETS};
    ui_testing::initialize(950, 700);
    let ip = |text: &str| text.parse::<std::net::IpAddr>().unwrap();
    let mut app = fixture(Page::Home);
    app.settings
        .set_dns_mode(peko_client_core::config::DnsResolutionMode::FakeIp);
    app.visible = true;
    let _ = app.overview_tick();
    assert!(app.overview.busy());
    let _ = app.overview_tick();
    let generation = 1;
    let _ = app.update(Message::OverviewHost(
        generation,
        Ok(platform::HostInfo {
            addresses: vec![ip("192.168.1.23")],
            dns: vec![ip("223.5.5.5")],
        }),
    ));
    let _ = app.update(Message::OverviewDns(
        generation,
        Ok((vec!["198.18.0.9".into()], 12)),
    ));
    let _ = app.update(Message::OverviewExit(
        generation,
        Ok(ip_check::CheckResult {
            state: ip_check::State::Identified,
            summary: "203.0.113.2".into(),
            country: "🇩🇪 德国".into(),
            millis: Some(188),
            authentication_check_skipped: false,
            detail: String::new(),
            target_exit: None,
        }),
    ));
    for (index, (health, status, millis)) in [
        (Health::Ok, 204, 142),
        (Health::Reachable, 403, 264),
        (Health::Error, 502, 50),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = app.update(Message::OverviewService(
            generation,
            index,
            Ok(Status {
                health,
                status,
                millis,
            }),
        ));
    }
    let _ = app.update(Message::OverviewService(
        generation,
        3,
        Err("无法连接".into()),
    ));
    let _ = app.update(Message::OverviewService(
        0,
        4,
        Ok(Status {
            health: Health::Ok,
            status: 200,
            millis: 1,
        }),
    ));
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let network = data.get_overview_network();
    assert_eq!(network.row_count(), 6);
    let row = |index| network.row_data(index).unwrap();
    assert_eq!(
        (row(0).value.as_str(), row(0).detail.as_str()),
        ("192.168.1.23", "仅 IPv4")
    );
    assert_eq!(row(1).value.as_str(), "203.0.113.2");
    assert!(row(1).flagged);
    assert_eq!(row(1).flag.as_str(), "🇩🇪");
    assert_eq!(row(1).detail.as_str(), "德国");
    assert_eq!((row(1).delay.as_str(), row(1).delay_tone), ("188 ms", 1));
    assert_eq!(row(2).value.as_str(), "223.5.5.5");
    assert_eq!(row(3).value.as_str(), "198.18.0.9");
    assert_eq!(row(3).detail.as_str(), "github.com · Fake-IP");
    assert_eq!(row(4).id.as_str(), "port");
    assert_eq!(
        row(4).value.as_str(),
        format!("127.0.0.1:{}", app.settings.mixed_port)
    );
    assert_eq!(row(4).detail.as_str(), "HTTP / SOCKS5");
    assert_eq!(row(5).id.as_str(), "stack");
    assert_eq!(row(5).value.as_str(), "IPv6 · UDP");
    assert_eq!(row(5).detail.as_str(), "DNS 覆盖 · Fake-IP");
    let services = data.get_overview_services();
    let item = |index| services.row_data(index).unwrap();
    assert_eq!((item(0).tone, item(0).value.as_str()), (1, "142 ms"));
    assert_eq!(
        (item(1).tone, item(1).detail.as_str()),
        (2, "HTTP 403 · 可达")
    );
    assert_eq!(item(1).delay_tone, 1);
    assert_eq!((item(2).tone, item(2).value.as_str()), (3, "服务异常"));
    assert_eq!((item(3).tone, item(3).value.as_str()), (3, "无法连接"));
    assert_eq!((item(4).tone, item(4).value.as_str()), (4, "检测中…"));
    assert!(!data.get_overview_network_busy());
    assert!(data.get_overview_services_busy());

    let _ = app.ui_intent(Intent::OverviewPrivacy, "", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_privacy_hidden());
    let hidden = data.get_overview_network();
    for (index, real) in [(0, "192.168.1.23"), (1, "203.0.113.2"), (2, "223.5.5.5")] {
        let row = hidden.row_data(index).unwrap();
        assert!(row.fogged);
        assert_ne!(row.value.as_str(), real);
        assert_eq!(row.value.len(), real.len());
        assert!(row.value.parse::<std::net::IpAddr>().is_ok());
    }
    let first = hidden.row_data(0).unwrap().value;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_overview_network().row_data(0).unwrap().value,
        first
    );
    let hidden_lookup = hidden.row_data(3).unwrap();
    assert!(hidden_lookup.fogged);
    assert!(hidden_lookup.detail.contains("github.com"));
    assert!(hidden_lookup.detail.contains("Fake-IP"));
    assert!(!hidden_lookup.value.contains("198.18.0.9"));
    assert!(hidden_lookup.value.parse::<std::net::IpAddr>().is_ok());
    assert!(!hidden.row_data(4).unwrap().fogged);
    assert_eq!(
        hidden.row_data(4).unwrap().value.as_str(),
        format!("127.0.0.1:{}", app.settings.mixed_port)
    );
    assert!(!hidden.row_data(5).unwrap().fogged);
    assert_eq!(hidden.row_data(5).unwrap().value.as_str(), "IPv6 · UDP");
    let _ = app.ui_intent(Intent::OverviewPrivacy, "", "");
    app.present_slint(&data, &mut models);
    assert!(!data.get_privacy_hidden());
    assert_eq!(
        data.get_overview_network()
            .row_data(0)
            .unwrap()
            .value
            .as_str(),
        "192.168.1.23"
    );
    for index in 4..TARGETS.len() {
        let _ = app.update(Message::OverviewService(
            generation,
            index,
            Err("超时".into()),
        ));
    }
    assert!(!app.overview.busy());
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_overview_status().as_str(), "可访问 2 / 8");
    let _ = app.overview_tick();
    assert!(!app.overview.busy());
    app.snapshot.running = false;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_overview_services()
            .row_data(0)
            .unwrap()
            .value
            .as_str(),
        "未检测"
    );
    assert_eq!(
        data.get_overview_network()
            .row_data(1)
            .unwrap()
            .detail
            .as_str(),
        "启动内核后检测"
    );
    assert_eq!(
        data.get_overview_network()
            .row_data(4)
            .unwrap()
            .detail
            .as_str(),
        "内核未运行"
    );
    assert_eq!(data.get_overview_network().row_data(5).unwrap().tone, 4);
}

#[test]
fn leaving_home_aborts_overview_and_late_results_do_not_repopulate_it() {
    let mut app = fixture(Page::Home);
    app.visible = true;
    let _ = app.overview_tick();
    assert!(app.overview.busy());
    let _ = app.update(Message::Navigate(Page::Profiles));
    assert!(!app.overview.busy());
    let _ = app.update(Message::OverviewDns(1, Ok((vec!["198.18.0.9".into()], 12))));
    assert!(app.overview.dns.is_none());
    let _ = app.update(Message::OverviewNetworkRefresh);
    assert!(!app.overview.busy());
    let _ = app.update(Message::OverviewServicesRefresh);
    assert!(!app.overview.busy());
    app.page = Page::Home;
    app.visible = false;
    let _ = app.update(Message::OverviewNetworkRefresh);
    let _ = app.update(Message::OverviewServicesRefresh);
    assert!(!app.overview.busy());
    app.visible = true;
    app.working = true;
    let _ = app.update(Message::OverviewNetworkRefresh);
    let _ = app.update(Message::OverviewServicesRefresh);
    assert!(!app.overview.busy());
}

#[test]
fn home_network_and_service_refreshes_are_independent() {
    use peko::overview::{Health, Status, TARGETS};

    ui_testing::initialize(950, 700);
    let ip = |text: &str| text.parse::<std::net::IpAddr>().unwrap();
    let mut app = fixture(Page::Home);
    app.visible = true;
    let _ = app.overview_tick();
    assert!(app.overview.busy());

    let generation = 1;
    let _ = app.update(Message::OverviewHost(
        generation,
        Ok(platform::HostInfo {
            addresses: vec![ip("192.168.1.23")],
            dns: vec![ip("223.5.5.5")],
        }),
    ));
    let _ = app.update(Message::OverviewDns(
        generation,
        Ok((vec!["198.18.0.9".into()], 12)),
    ));
    let _ = app.update(Message::OverviewExit(
        generation,
        Ok(ip_check::CheckResult {
            state: ip_check::State::Identified,
            summary: "203.0.113.2".into(),
            country: "🇩🇪 德国".into(),
            millis: Some(188),
            authentication_check_skipped: false,
            detail: String::new(),
            target_exit: None,
        }),
    ));
    for index in 0..TARGETS.len() {
        let _ = app.update(Message::OverviewService(
            generation,
            index,
            Ok(Status {
                health: Health::Ok,
                status: 204,
                millis: 100 + index as u128,
            }),
        ));
    }
    assert!(!app.overview.busy());

    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert!(!data.get_overview_network_busy());
    assert!(!data.get_overview_services_busy());
    assert_eq!(data.get_overview_status().as_str(), "可访问 8 / 8");

    // Refreshing network only clears network probes while keeping service status intact.
    let _ = app.ui_intent(Intent::OverviewNetworkRefresh, "", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_overview_network_busy());
    assert!(!data.get_overview_services_busy());
    assert_eq!(data.get_overview_status().as_str(), "可访问 8 / 8");
    assert_eq!(
        data.get_overview_network()
            .row_data(0)
            .unwrap()
            .value
            .as_str(),
        "检测中…"
    );
    assert_eq!(
        data.get_overview_services()
            .row_data(0)
            .unwrap()
            .value
            .as_str(),
        "100 ms"
    );

    // Finish network refresh, then refresh services independently.
    let net_generation = 2;
    let _ = app.update(Message::OverviewHost(
        net_generation,
        Ok(platform::HostInfo {
            addresses: vec![ip("192.168.1.24")],
            dns: vec![ip("223.5.5.5")],
        }),
    ));
    let _ = app.update(Message::OverviewDns(
        net_generation,
        Ok((vec!["198.18.0.10".into()], 15)),
    ));
    let _ = app.update(Message::OverviewExit(
        net_generation,
        Ok(ip_check::CheckResult {
            state: ip_check::State::Identified,
            summary: "203.0.113.3".into(),
            country: "🇩🇪 德国".into(),
            millis: Some(150),
            authentication_check_skipped: false,
            detail: String::new(),
            target_exit: None,
        }),
    ));
    let _ = app.ui_intent(Intent::OverviewServicesRefresh, "", "");
    app.present_slint(&data, &mut models);
    assert!(!data.get_overview_network_busy());
    assert!(data.get_overview_services_busy());
    assert_eq!(data.get_overview_status().as_str(), "检测中…");
    assert_eq!(
        data.get_overview_network()
            .row_data(0)
            .unwrap()
            .value
            .as_str(),
        "192.168.1.24"
    );
    assert_eq!(
        data.get_overview_services()
            .row_data(0)
            .unwrap()
            .value
            .as_str(),
        "检测中…"
    );
}

#[test]
fn home_mode_choices_have_visible_hit_targets_and_dispatch_each_action() {
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Home);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    data.set_ready(true);
    data.set_proxy_mode(2);
    data.set_proxy_system(false);
    data.set_proxy_tun(false);
    data.set_proxy_pac(false);
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    for (title, expected, value) in [
        ("规则", Intent::Mode, "0"),
        ("全局", Intent::Mode, "1"),
        ("直连", Intent::Mode, "2"),
    ] {
        let key = format!("button:{title}");
        let bounds = target_bounds(&key);
        assert!(
            bounds[2] >= 40.0 && bounds[3] >= 28.0,
            "{title}: {bounds:?}"
        );
        events.borrow_mut().clear();
        click_target(&window, &key);
        let recorded = events.borrow();
        assert_eq!(recorded.len(), 1, "{title}: {recorded:?}");
        assert_eq!(recorded[0].0, expected);
        assert_eq!(recorded[0].1.as_str(), value);
    }
    let bar = target_bounds("proxy-method-bar");
    assert!(bar[2] >= 150.0 && bar[3] >= 32.0, "{bar:?}");
    let mode_bounds: Vec<[f32; 4]> = ["button:规则", "button:全局", "button:直连"]
        .into_iter()
        .map(target_bounds)
        .collect();
    let proxy_bounds: Vec<[f32; 4]> = [
        "proxy-toggle:system",
        "proxy-toggle:tun",
        "proxy-toggle:pac",
    ]
    .into_iter()
    .map(target_bounds)
    .collect();
    let ref_btn = mode_bounds[0];
    for (idx, b) in mode_bounds.iter().chain(proxy_bounds.iter()).enumerate() {
        assert!(
            (b[2] - ref_btn[2]).abs() <= 1.0 && (b[3] - ref_btn[3]).abs() <= 1.0,
            "all 6 home mode/proxy buttons must have symmetric size: idx={idx} ref={ref_btn:?} b={b:?}"
        );
    }
    let left_bar_width = mode_bounds[2][0] + mode_bounds[2][2] - mode_bounds[0][0] + 6.0;
    assert!(
        (left_bar_width - bar[2]).abs() <= 1.0 && ((ref_btn[3] + 6.0) - bar[3]).abs() <= 1.0,
        "left mode bar ({left_bar_width}x{}) must match proxy-method-bar ({bar:?})",
        ref_btn[3] + 6.0
    );
    for (method, value) in [("system", "system"), ("tun", "tun"), ("pac", "pac")] {
        let key = format!("proxy-toggle:{method}");
        let bounds = target_bounds(&key);
        assert!(
            bounds[2] >= 40.0 && bounds[3] >= 26.0,
            "{method}: {bounds:?}"
        );
        events.borrow_mut().clear();
        click_target(&window, &key);
        let recorded = events.borrow();
        assert_eq!(recorded.len(), 1, "{method}: {recorded:?}");
        assert_eq!(recorded[0].0, Intent::ProxyToggle);
        assert_eq!(recorded[0].1.as_str(), value);
    }
    data.set_proxy_system(true);
    data.set_proxy_tun(true);
    data.set_proxy_pac(false);
    motion_frame(&window, 0);
    events.borrow_mut().clear();
    click_target(&window, "proxy-toggle:system");
    let recorded = events.borrow();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].0, Intent::ProxyToggle);
    assert_eq!(recorded[0].1.as_str(), "system");
    data.set_pac_error("PAC 初始化失败".into());
    motion_frame(&window, 0);
    window.hide().unwrap();
}

#[test]
fn home_proxy_toggle_intents_queue_independent_proxy_actions() {
    use crate::application::commands::ProxyMethod;
    let mut app = fixture(Page::Home);
    app.busy = true;
    for (value, expected) in [
        ("system", ProxyMethod::System),
        ("tun", ProxyMethod::Tun),
        ("pac", ProxyMethod::Pac),
    ] {
        let _ = app.ui_intent(Intent::ProxyToggle, value, "");
        assert!(
            matches!(app.queued_actions.back(), Some(Action::ToggleProxy(method)) if *method == expected),
            "{value}: {:?}",
            app.queued_actions.back()
        );
    }
}

#[test]
fn startup_install_failure_reaches_the_visible_recoverable_notice_and_close_action() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    let failure = "更新失败：安装程序退出（代码 68）；请检查安装目录后重试";
    app.prepare_initialization(Some((failure.into(), true)));
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);
    track_targets(&window);
    app.present_slint(&data, &mut models);
    window.show().unwrap();
    motion_frame(&window, 250);
    assert!(window.get_notice_mounted());
    assert_eq!(data.get_notice(), failure);
    assert!(data.get_notice_error() && !data.get_notice_critical());
    click_target(&window, "notice-message");
    assert!(events.borrow().is_empty());
    let coordinates: Vec<f32> = window.get_notice_close_target().iter().collect();
    assert!(coordinates[2] > 0.0 && coordinates[3] > 0.0);
    ui_testing::click(
        window.window(),
        coordinates[0] + coordinates[2] / 2.0,
        coordinates[1] + coordinates[3] / 2.0,
    );
    assert_eq!(events.borrow().last().unwrap().0, Intent::DismissNotice);
    let _ = app.ui_intent(Intent::DismissNotice, "", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_notice().is_empty());
    window.hide().unwrap();
}

#[test]
fn errors_require_an_explicit_close_and_success_messages_allow_body_clicks() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let events = pointer_events(&window);
    track_targets(&window);
    window.show().unwrap();
    for (error, critical) in [(false, false), (true, false), (true, true)] {
        data.set_notice("测试通知，错误详情不会因点击正文丢失".into());
        data.set_notice_error(error);
        data.set_notice_critical(critical);
        let _ = window.window().take_snapshot().unwrap();
        events.borrow_mut().clear();
        if error {
            click_target(&window, "notice-message");
            assert!(events.borrow().is_empty());
        }
        let target = window.get_notice_close_target();
        let coordinates: Vec<f32> = target.iter().collect();
        ui_testing::click(
            window.window(),
            coordinates[0] + coordinates[2] / 2.0,
            coordinates[1] + coordinates[3] / 2.0,
        );
        assert_eq!(events.borrow().len(), 1);
        assert_eq!(events.borrow()[0].0, Intent::DismissNotice);
        data.set_notice("".into());
    }
}

#[test]
fn long_subscription_names_preserve_visible_actions_and_the_full_model() {
    let name = format!(
        "🚀 超长订阅配置名称{}",
        "VeryLongUnbrokenName0123456789".repeat(12)
    );
    for (width, height, scale) in [(800, 450, 100), (950, 700, 130)] {
        ui_testing::initialize(width, height);
        let mut app = fixture(Page::Profiles);
        app.profiles[0].name = name.clone();
        app.profiles[0].source = "https://example.invalid/subscription".into();
        let window = AppWindow::new().unwrap();
        let data = window.global::<UiData>();
        let mut models = ViewModels::default();
        models.attach(&data);
        app.present_slint(&data, &mut models);
        data.set_text_scale(scale);
        let events = pointer_events(&window);
        window.show().unwrap();
        let _ = window.window().take_snapshot().unwrap();
        let mut previous_right = 0.0;
        for action in ["use", "update", "edit"] {
            let bounds = target_bounds(&format!("profile-{action}:fixture"));
            assert!(bounds[0] >= previous_right);
            assert!(bounds[0] + bounds[2] <= width as f32);
            assert!(bounds[1] >= 0.0 && bounds[1] + bounds[3] <= height as f32);
            previous_right = bounds[0] + bounds[2];
        }
        assert_eq!(models.profiles.row_data(0).unwrap().name.as_str(), name);
        click_target(&window, "profile-update:fixture");
        assert_eq!(events.borrow()[0].0, Intent::UpdateProfile);
        assert_eq!(events.borrow()[0].1.as_str(), "fixture");
        window.hide().unwrap();
    }
}

#[test]
fn closing_a_foreground_window_while_the_tray_starts_waits_before_exiting() {
    let mut app = fixture(Page::Home);
    app.visible = true;
    app.tray_startup = Some(tray::Startup::new(
        Duration::from_millis(1),
        app.presentation_language,
    ));
    let id = runtime::window::Id::unique();

    let _ = app.update(Message::Window((
        id,
        runtime::window::Event::CloseRequested,
    )));
    assert!(app.visible);
    assert!(!app.exiting);
    assert_eq!(app.tray_close_requested, Some(id));
    assert!(!app.notice_visible);

    let _ = app.update(Message::ShowWindow(Some(id)));
    assert!(app.tray_close_requested.is_none());
    let _ = app.update(Message::Window((
        id,
        runtime::window::Event::CloseRequested,
    )));
    assert_eq!(app.tray_close_requested, Some(id));
    let _ = app.update(Message::Window((
        id,
        runtime::window::Event::CloseRequested,
    )));
    assert!(app.exiting);
    assert!(app.tray_close_requested.is_none());
}

#[test]
fn dropping_rules_uses_identities_in_the_full_draft_and_ignores_stale_rows() {
    let mut app = fixture(Page::Rules);
    let document = rule_manager::Document::from_raw(
        "fixture",
        false,
        "proxies: []\nrules: ['DOMAIN,github.one,DIRECT', 'DOMAIN,hidden.test,DIRECT', 'DOMAIN,github.two,DIRECT', 'MATCH,DIRECT']\n",
    ).unwrap();
    app.rule_state
        .load(Arc::new(document), Arc::new(ProfileRules::default()));
    let before: Vec<_> = app
        .rule_state
        .rows
        .iter()
        .map(|row| row.id.clone())
        .collect();
    assert!(before.len() >= 3);
    let _ = app.ui_intent(Intent::RuleFilter, "3", "");
    let _ = app.ui_intent(Intent::Query, "github", "");
    let _ = app.ui_intent(Intent::RuleDrop, &before[0], &before[2]);
    let after: Vec<_> = app
        .rule_state
        .rows
        .iter()
        .map(|row| row.id.clone())
        .collect();
    assert_eq!(after[2], before[0]);
    assert_eq!(app.rule_state.selected.as_deref(), Some(before[0].as_str()));
    assert_eq!(app.rule_state.saved.order, Vec::<String>::new());
    assert!(app.rule_state.dirty());
    let draft = app.rule_state.draft.clone();
    let _ = app.ui_intent(Intent::RuleDrop, &before[0], "removed-target");
    let _ = app.ui_intent(Intent::RuleDrop, "removed-source", &before[1]);
    assert_eq!(app.rule_state.draft, draft);
    app.working = true;
    let _ = app.ui_intent(Intent::RuleDrop, &before[0], &before[1]);
    assert_eq!(app.rule_state.draft, draft);
}

#[test]
fn rule_warnings_follow_the_desktop_language_without_changing_rule_data() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Rules);
    app.profiles[0].name = "机场订阅 · 原名".into();
    let document = rule_manager::Document::from_raw(
        "fixture",
        false,
        "proxies: []\nrules: ['DOMAIN,duplicate.test,DIRECT', 'MATCH,DIRECT', 'DOMAIN,hidden.test,DIRECT']\n",
    )
    .unwrap();
    let policy = "店铺“香港”；東京";
    let mut order = vec!["s:removed-rule".into()];
    order.extend(document.original.iter().map(|row| row.id.clone()));
    let draft = Arc::new(ProfileRules {
        custom: vec![
            rule_manager::CustomRule {
                id: "duplicate".into(),
                rule: "DOMAIN,duplicate.test,DIRECT".into(),
                enabled: true,
            },
            rule_manager::CustomRule {
                id: "missing-policy".into(),
                rule: format!("DOMAIN,policy.test,{policy}"),
                enabled: true,
            },
        ],
        order,
        ..Default::default()
    });
    let mut reply = synchronized_reply(&app);
    reply.settings.language = LanguagePreference::SimplifiedChinese;
    reply
        .settings
        .rule_profiles
        .insert("fixture".into(), draft.clone());
    reply.rule_document = Some(Arc::new(document));
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert_eq!(app.rule_state.warnings.len(), 4);
    let unknown = "订阅更新后有供应商提示；请保留原文";
    app.rule_state.warnings.push(unknown.into());
    let raw = app.rule_state.warnings.clone();
    let chinese = [
        "有 1 条自定义规则已包含在订阅或其他规则中，保留原规则，不重复加入。",
        "订阅更新后有 1 条原规则已删除或更改；旧排序引用已跳过，可恢复订阅顺序重新整理。",
        "MATCH 之后有 1 条规则不会被匹配，请检查顺序。",
        "订阅中未找到策略“店铺“香港”；東京”，请确认名称或改选策略；应用时会再次校验。",
        unknown,
    ]
    .join("\n");
    let english = [
        "Skipped duplicate custom rules already present in the subscription or other rules (1).",
        "Skipped stale ordering references (1) to subscription rules that were removed or changed. Restore the subscription order to reorder the rules.",
        "Rules after MATCH will never be evaluated (1 affected). Check the rule order.",
        "Policy “店铺“香港”；東京” was not found in the subscription. Check its name or choose another policy. It will be validated again when you apply the rules.",
        unknown,
    ]
    .join("\n");

    for (language, expected) in [
        (LanguagePreference::SimplifiedChinese, &chinese),
        (LanguagePreference::English, &english),
        (LanguagePreference::SimplifiedChinese, &chinese),
    ] {
        let mut reply = synchronized_reply(&app);
        reply.settings.language = language;
        let _ = app.update(Message::Finished(Box::new(reply)));
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_rule_warning().as_str(), expected);
        assert_eq!(data.get_rule_profile(), "机场订阅 · 原名");
        assert_eq!(app.rule_state.warnings, raw);
        assert!(Arc::ptr_eq(&app.rule_state.draft, &draft));
    }
}

#[test]
fn desktop_rule_handle_edges_lift_the_real_row_and_follow_the_pointer() {
    use slint::platform::{PointerEventButton, WindowEvent, software_renderer::RepaintBufferType};
    let adapter = ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Rules);
    let document = rule_manager::Document::from_raw(
        "fixture",
        false,
        "proxies: []\nrules: ['DOMAIN,first.test,DIRECT', 'DOMAIN,second.test,DIRECT', 'DOMAIN,third.test,DIRECT', 'MATCH,DIRECT']\n",
    )
    .unwrap();
    app.rule_state
        .load(Arc::new(document), Arc::new(ProfileRules::default()));
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    data.set_appearance(1);
    data.set_accent(0);
    let events = pointer_events(&window);
    window.show().unwrap();
    let mut pixels = vec![slint::Rgb8Pixel::default(); 950 * 700];
    window.window().request_redraw();
    assert!(adapter.draw_if_needed(|renderer| {
        renderer.set_repaint_buffer_type(RepaintBufferType::NewBuffer);
        renderer.render(&mut pixels, 950);
        renderer.set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
        renderer.render(&mut pixels, 950);
    }));
    let mut border_y = || {
        window.window().request_redraw();
        assert!(adapter.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 950);
            let mut full = vec![slint::Rgb8Pixel::default(); 950 * 700];
            renderer.set_repaint_buffer_type(RepaintBufferType::NewBuffer);
            renderer.render(&mut full, 950);
            assert!(pixels == full, "the drag preview must repaint correctly");
            renderer.set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
            renderer.render(&mut pixels, 950);
        }));
        let accent = window.global::<peko_client_ui::Theme>().get_accent();
        let accent = slint::Rgb8Pixel::new(accent.red(), accent.green(), accent.blue());
        (0..700)
            .find(|&y| (350..600).all(|x| pixels[y * 950 + x] == accent))
            .expect("the lifted row must render a full-width accent border")
    };
    let bounds = target_bounds("rule-drag");
    let distance = bounds[3].round() as usize;
    for horizontal in [1.0, bounds[2] - 1.0] {
        let start =
            slint::LogicalPosition::new(bounds[0] + horizontal, bounds[1] + bounds[3] / 2.0);
        window
            .window()
            .dispatch_event(WindowEvent::PointerMoved { position: start });
        window.window().dispatch_event(WindowEvent::PointerPressed {
            position: start,
            button: PointerEventButton::Left,
        });
        let top = border_y();
        let end = slint::LogicalPosition::new(start.x, start.y + distance as f32);
        window
            .window()
            .dispatch_event(WindowEvent::PointerMoved { position: end });
        assert_eq!(
            border_y(),
            top + distance,
            "the preview must follow the pointer"
        );
        window
            .window()
            .dispatch_event(WindowEvent::PointerReleased {
                position: end,
                button: PointerEventButton::Left,
            });
        assert!(
            events
                .borrow_mut()
                .iter()
                .any(|event| event.0 == Intent::RuleDrop),
            "the full rules page must dispatch the reorder"
        );
        events.borrow_mut().clear();
    }
    window.hide().unwrap();
}

#[test]
fn rule_editor_round_trip_and_cancel_preserve_the_draft_through_ui_intents() {
    let mut app = fixture(Page::Rules);
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let _ = app.ui_intent(Intent::RuleTextMode, "true", "");
    let _ = app.ui_intent(Intent::RuleTextMode, "false", "");
    assert!(!app.rule_state.editor.as_ref().unwrap().text_mode);
    assert!(app.rule_state.editor.as_ref().unwrap().error.is_empty());
    let _ = app.ui_intent(Intent::RulePayload, "example.test", "");
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    assert!(app.confirmation.is_some());
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    assert_eq!(
        app.rule_state.editor.as_ref().unwrap().payload,
        "example.test"
    );
    let _ = app.ui_intent(Intent::Confirm, "", "");
    assert!(app.rule_state.editor.is_none());
    assert!(app.rule_state.dirty());
}

#[test]
fn projection_reuses_models_and_releases_hidden_and_inactive_lists() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Connections);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let first = data.get_connections();
    assert_eq!(first.row_count(), 3);
    app.present_slint(&data, &mut models);
    assert_eq!(
        first,
        data.get_connections(),
        "polling must preserve model identity"
    );
    let _ = app.ui_intent(Intent::ConnectionSort, "download-rate", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_connections().row_data(0).unwrap().id, "2");
    let _ = app.ui_intent(Intent::ConnectionSort, "download-rate", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_connections().row_data(0).unwrap().id, "3");
    app.visible = false;
    app.present_slint(&data, &mut models);
    assert_eq!(
        first.row_count(),
        0,
        "hidden window must release projected rows"
    );
    app.visible = true;
    app.page = Page::Settings;
    app.present_slint(&data, &mut models);
    assert_eq!(first.row_count(), 0);
}

#[test]
fn connection_sort_clicks_redraw_the_header_immediately_and_third_click_restores_rows() {
    use slint::platform::software_renderer::RepaintBufferType;
    let adapter = ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Connections);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let mut pixels = vec![slint::Rgb8Pixel::default(); 950 * 700];
    let mut frame_number = 0;
    let mut header = || {
        frame_number += 1;
        assert!(adapter.draw_if_needed(|renderer| {
            renderer.set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
            renderer.render(&mut pixels, 950);
            let mut reference = vec![slint::Rgb8Pixel::default(); 950 * 700];
            renderer.set_repaint_buffer_type(RepaintBufferType::NewBuffer);
            renderer.render(&mut reference, 950);
            if let Some(index) = pixels.iter().zip(&reference).position(|(a, b)| a != b) {
                let differences: Vec<_> = pixels
                    .iter()
                    .zip(&reference)
                    .enumerate()
                    .filter(|(_, (actual, expected))| actual != expected)
                    .collect();
                let max_delta = differences
                    .iter()
                    .map(|(_, (actual, expected))| {
                        actual.r.abs_diff(expected.r)
                            .max(actual.g.abs_diff(expected.g))
                            .max(actual.b.abs_diff(expected.b))
                    })
                    .max()
                    .unwrap();
                panic!(
                    "frame {frame_number}: {} pixels differ, largest channel delta {max_delta}; first at ({}, {}): {:?} versus {:?}",
                    differences.len(),
                    index % 950,
                    index / 950,
                    pixels[index],
                    reference[index]
                );
            }
            renderer.set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
            // Changing buffer modes clears Slint's damage cache. Warm it now,
            // so the next click really renders incrementally into this buffer.
            renderer.render(&mut pixels, 950);
        }));
        let bounds = target_bounds("connection-header");
        let left = bounds[0].round() as usize;
        let right = (bounds[0] + bounds[2]).round() as usize;
        pixels
            .as_chunks::<950>()
            .0
            .iter()
            .skip(bounds[1].round() as usize)
            .take(bounds[3].round() as usize)
            .flat_map(|row| row[left..right].iter().copied())
            .collect::<Vec<_>>()
    };
    let before = header();
    let original = data
        .get_connections()
        .iter()
        .map(|row| row.id)
        .collect::<Vec<_>>();
    for (field, first_descending) in [
        ("download-rate", true),
        ("download-total", true),
        ("upload-rate", true),
        ("upload-total", true),
        ("rule", false),
        ("chain", false),
        ("name", false),
        ("start", true),
    ] {
        let mut frames = Vec::new();
        for click in 0..3 {
            click_target(&window, &format!("connection-sort:{field}"));
            let event = events
                .borrow_mut()
                .pop()
                .expect("heading must dispatch one sort intent");
            assert_eq!(event.0, Intent::ConnectionSort);
            assert_eq!(event.1, field);
            let _ = app.ui_intent(event.0, &event.1, &event.2);
            app.present_slint(&data, &mut models);
            assert_eq!(data.get_page(), Page::Connections as i32);
            assert_eq!(
                data.get_connection_sort(),
                if click == 2 { "" } else { field }
            );
            assert_eq!(
                data.get_descending(),
                match click {
                    0 => first_descending,
                    1 => !first_descending,
                    _ => false,
                },
                "wrong direction for {field} on click {click}"
            );
            frames.push(header());
        }
        assert_ne!(
            frames[0], before,
            "first click must render an arrow without navigation"
        );
        assert_ne!(
            frames[1], frames[0],
            "second click must reverse the arrow immediately"
        );
        assert_eq!(frames[2], before, "third click must remove the indicator");
        assert_eq!(
            data.get_connections()
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            original
        );
    }
    // Record the normal down-arrow frame, then return to unsorted before a
    // burst of real pointer events with no rendered frame between callbacks.
    let _ = app.ui_intent(Intent::ConnectionSort, "download-rate", "");
    app.present_slint(&data, &mut models);
    let expected = header();
    for _ in 0..2 {
        let _ = app.ui_intent(Intent::ConnectionSort, "download-rate", "");
    }
    app.present_slint(&data, &mut models);
    assert_eq!(header(), before);
    for _ in 0..4 {
        for field in ["upload-rate", "chain", "name", "download-rate"] {
            rapid_target(&window, &format!("connection-sort:{field}"));
        }
    }
    let pending = std::mem::take(&mut *events.borrow_mut());
    assert_eq!(pending.len(), 16, "rapid clicks must each dispatch once");
    for (index, (intent, a, b)) in pending.into_iter().enumerate() {
        let _ = app.ui_intent(intent, &a, &b);
        if index % 3 == 0 {
            // A completed background connection refresh must not overwrite
            // newer sort intent while the queued UI commands are being drained.
            let mut snapshot = app.snapshot.clone();
            snapshot.connections.connections[0].download += 4096;
            let _ = app.update(Message::Finished(Box::new(Reply {
                view_revision: 0,
                request_diagnostics_enabled: false,
                request_diagnostics_unconfirmed: false,
                remote: false,
                profile_edit: false,
                profile_import: false,
                profile_updated: false,
                selected_node: None,
                scope: Scope::Connections,
                recovery_failed: false,
                start_requested: false,
                stop_requested: false,
                settings: app.settings.clone(),
                profiles: None,
                snapshot: Some(snapshot),
                rule_document: None,
                rule_library: None,
                application_capture: None,
                rules_applied: false,
                notice: Ok(String::new()),
                running: true,
                geo_status: String::new(),
                autostart: false,
                protection_changed: false,
                tray_nodes: None,
                reauth_profile: None,
            })));
        }
        app.present_slint(&data, &mut models);
    }
    assert_eq!(data.get_connection_sort(), "download-rate");
    assert!(data.get_descending());
    assert_eq!(
        header(),
        expected,
        "burst clicks must paint the final arrow"
    );
    window.hide().unwrap();
}

#[test]
fn request_diagnostics_tabs_are_present_on_connections_page() {
    for (width, height, language, scale) in [
        (950, 700, Language::SimplifiedChinese, 100),
        (800, 450, Language::English, 130),
    ] {
        ui_testing::initialize(width, height);
        let mut app = fixture(Page::Connections);
        app.presentation_language = language;
        app.settings.text_scale = scale;
        let window = AppWindow::new().unwrap();
        slint::select_bundled_translation(language.text("", "en")).unwrap();
        let data = window.global::<UiData>();
        let mut models = ViewModels::default();
        models.attach(&data);
        app.present_slint(&data, &mut models);
        let events = pointer_events(&window);
        data.set_ready(true);
        track_targets(&window);
        window.show().unwrap();
        motion_frame(&window, 250);
        for key in [
            "connections-live",
            "connections-recent",
            "connections-failed",
            "connections-dns",
            "connections-recording",
        ] {
            let bounds = target_bounds(key);
            assert!(
                bounds[0] >= 0. && bounds[0] + bounds[2] <= width as f32,
                "{key}: {bounds:?}"
            );
        }
        click_target(&window, "connections-recording");
        assert!(events.borrow().iter().any(|(intent, enabled, view)| {
            *intent == Intent::ConnectionRecording
                && enabled == "true"
                && view == &data.get_connection_recording_view()
        }));
        window.hide().unwrap();
    }
}

fn diagnostic_history_fixture() -> request_diagnostics::Contents {
    request_diagnostics::Contents::History(serde_json::from_value(serde_json::json!([
        {
            "seq": 2,
            "connection": {
                "id": "failed", "start": "2026-12-07T01:00:00Z",
                "metadata": {"host": "failed.test", "network": "tcp", "process": "browser"},
                "rule": "DomainSuffix", "rulePayload": "failed.test", "chains": ["Proxy group"]
            },
            "diagnostic": {"outcome": "dialFailed", "policy": "Proxy group", "outbound": "节点 A"},
            "end": "2026-12-07T01:00:00.150Z"
        },
        {
            "seq": 1,
            "connection": {"id": "connected", "rulePayload": "failed.test"},
            "diagnostic": {"outcome": "connected"}
        }
    ])).unwrap())
}

#[test]
fn failed_request_renders_known_outbound_and_unknown_dns() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Connections);
    let mut enabled = synchronized_reply(&app);
    enabled.request_diagnostics_enabled = true;
    let _ = app.update(Message::Finished(Box::new(enabled)));
    let _ = app.ui_intent(Intent::ConnectionView, "failed", "");
    let _ = app.update(Message::ConnectionRecordsLoaded(
        app.connection_diagnostics.generation,
        Ok(diagnostic_history_fixture()),
    ));
    let window = AppWindow::new().unwrap();
    let events = pointer_events(&window);
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    for (filter, matching, absent) in [
        ("app", "browser", "other-browser"),
        ("policy", "proxy group", "节点 A"),
        ("outbound", "节点 A", "proxy group"),
        ("protocol", "TCP", "udp"),
        ("rule", "failed.test", "other.test"),
    ] {
        let _ = app.ui_intent(Intent::ConnectionFilter, filter, "");
        let _ = app.ui_intent(Intent::Query, absent, "");
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_connection_records().row_count(), 0, "{filter}");
        let _ = app.ui_intent(Intent::Query, matching, "");
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_connection_records().row_count(), 1, "{filter}");
    }
    data.set_ready(true);
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 250);
    click_target(&window, "connection-record:failed");
    let (intent, id, argument) = events.borrow().last().cloned().unwrap();
    assert_eq!(intent, Intent::ConnectionDetail);
    let _ = app.ui_intent(intent, &id, &argument);
    app.present_slint(&data, &mut models);
    assert!(data.get_connection_detail_recorded());
    let details = data.get_modal_copy();
    for line in [
        "请求结果：拨号失败",
        "实际出口：节点 A",
        "命中策略：Proxy group",
        "连接 DNS：未知",
        "耗时：150 ms",
    ] {
        assert!(details.contains(line), "{details}");
    }
    track_targets(&window);
    motion_frame(&window, 500);
    TARGETS.with(|targets| assert!(!targets.borrow().contains_key("dialog-close-connection")));
    window.hide().unwrap();
}

#[test]
fn request_diagnostics_archived_detail_opens_through_tab_and_keyboard_activation() {
    use slint::platform::{Key, WindowEvent};

    ui_testing::initialize(950, 700);
    for activation in [slint::SharedString::from(Key::Return), " ".into()] {
        let mut app = fixture(Page::Connections);
        let mut enabled = synchronized_reply(&app);
        enabled.request_diagnostics_enabled = true;
        let _ = app.update(Message::Finished(Box::new(enabled)));
        let _ = app.ui_intent(Intent::ConnectionView, "failed", "");
        let _ = app.update(Message::ConnectionRecordsLoaded(
            app.connection_diagnostics.generation,
            Ok(diagnostic_history_fixture()),
        ));

        let window = AppWindow::new().unwrap();
        let events = pointer_events(&window);
        let data = window.global::<UiData>();
        let mut models = ViewModels::default();
        models.attach(&data);
        app.present_slint(&data, &mut models);
        data.set_ready(true);
        window.show().unwrap();
        motion_frame(&window, 250);

        let press = |text: slint::SharedString| {
            window
                .window()
                .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            window
                .window()
                .dispatch_event(WindowEvent::KeyReleased { text });
        };
        let detail = (0..40).find_map(|_| {
            press(Key::Tab.into());
            press(activation.clone());
            events
                .borrow_mut()
                .drain(..)
                .find(|(intent, _, _)| *intent == Intent::ConnectionDetail)
        });
        let (intent, id, argument) = detail.expect("Tab must reach the archived request row");
        assert_eq!(id, "failed");
        let _ = app.ui_intent(intent, &id, &argument);
        app.present_slint(&data, &mut models);
        assert!(data.get_connection_detail_recorded());
        assert!(data.get_modal_copy().contains("failed.test"));
        data.set_ready(true);
        data.set_modal(1);
        let _ = window.window().take_snapshot().unwrap();

        press(activation);
        assert!(
            events
                .borrow()
                .iter()
                .all(|(intent, _, _)| *intent != Intent::ConnectionDetail)
        );
        window.hide().unwrap();
    }
}

#[test]
fn request_diagnostics_confirmed_off_poll_restores_the_recording_control() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Connections);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);

    let mut unconfirmed = synchronized_reply(&app);
    unconfirmed.request_diagnostics_unconfirmed = true;
    let _ = app.update(Message::Finished(Box::new(unconfirmed)));
    app.present_slint(&data, &mut models);
    assert!(data.get_connection_recording_unconfirmed());
    assert!(!data.get_connection_recording());

    let mut confirmed_off = synchronized_reply(&app);
    confirmed_off.view_revision = app.view_revision;
    confirmed_off.request_diagnostics_enabled = false;
    confirmed_off.request_diagnostics_unconfirmed = false;
    let _ = app.update(Message::Finished(Box::new(confirmed_off)));
    app.present_slint(&data, &mut models);
    assert!(!data.get_connection_recording_unconfirmed());
    assert!(!data.get_connection_recording());
    assert!(data.get_connection_diagnostics_available());
}

// Constructing a local owner on macOS may recover a system DNS lease.
#[cfg(not(target_os = "macos"))]
#[test]
fn request_diagnostics_queued_opt_in_is_discarded_after_core_revision_changes() {
    ui_testing::initialize(950, 700);
    let directory = tempfile::tempdir().unwrap();
    let mut app = fixture(Page::Connections);
    app.engine = Some(Arc::new(Mutex::new(inactive_engine(directory.path()))));
    app.backend_remote = true;
    app.view_revision = 21;
    app.updates.started = true;
    app.busy = true;
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);

    app.present_slint(&data, &mut models);
    let view = data.get_connection_recording_view();
    let _ = app.ui_intent(Intent::ConnectionRecording, "true", view.as_str());
    app.present_slint(&data, &mut models);
    assert!(!data.get_connection_diagnostics_available());

    let replacement = synchronized_reply(&app);
    let _ = app.update(Message::Finished(Box::new(replacement)));
    app.present_slint(&data, &mut models);
    assert!(!data.get_connection_recording());
    assert!(
        data.get_connection_diagnostics_available(),
        "the replacement core awaits a new opt-in"
    );

    let view = data.get_connection_recording_view();
    let _ = app.ui_intent(Intent::ConnectionRecording, "true", view.as_str());
    app.present_slint(&data, &mut models);
    assert!(
        !data.get_connection_diagnostics_available(),
        "a new opt-in starts normally"
    );
}

#[test]
fn request_diagnostics_rejects_recording_click_from_previous_render() {
    let mut app = fixture(Page::Connections);
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);
    let old_view = data.get_connection_recording_view();
    let replacement = synchronized_reply(&app);
    let _ = app.update(Message::Finished(Box::new(replacement)));
    app.present(&data, &mut models);
    let current_view = data.get_connection_recording_view();
    assert_ne!(old_view, current_view);

    app.busy = true;
    let _ = app.ui_intent(Intent::ConnectionRecording, "true", old_view.as_str());
    assert!(app.queued_actions.is_empty());

    let _ = app.ui_intent(Intent::ConnectionRecording, "true", current_view.as_str());
    assert!(matches!(
        app.queued_actions.front(),
        Some(Action::RequestDiagnostics { enabled: true, revision })
            if *revision == app.view_revision
    ));
}

#[test]
fn request_diagnostics_ignores_late_history_after_navigation_profile_change_and_stop() {
    let mut app = fixture(Page::Connections);
    let mut enabled = synchronized_reply(&app);
    enabled.request_diagnostics_enabled = true;
    let _ = app.update(Message::Finished(Box::new(enabled)));
    let _ = app.ui_intent(Intent::ConnectionView, "recent", "");
    let _ = app.ui_intent(Intent::Query, "failed.test", "");
    let initial = app.connection_diagnostics.generation;
    let _ = app.update(Message::Navigate(Page::Home));
    let _ = app.update(Message::Navigate(Page::Connections));
    let _ = app.ui_intent(Intent::ConnectionView, "recent", "");
    let _ = app.update(Message::ConnectionRecordsLoaded(
        initial,
        Ok(diagnostic_history_fixture()),
    ));
    assert!(app.connection_diagnostics.history().is_empty());
    assert_eq!(app.connection_diagnostics.query(), "failed.test");

    let before_profile = app.connection_diagnostics.generation;
    let _ = app.update(Message::ConnectionRecordsLoaded(
        before_profile,
        Ok(diagnostic_history_fixture()),
    ));
    let _ = app.ui_intent(Intent::ConnectionDetail, "failed", "");
    let mut profile = synchronized_reply(&app);
    profile.settings.active_profile = Some("new-profile".into());
    let _ = app.update(Message::Finished(Box::new(profile)));
    let _ = app.update(Message::ConnectionRecordsLoaded(
        before_profile,
        Ok(diagnostic_history_fixture()),
    ));
    assert!(app.connection_diagnostics.history().is_empty());
    assert!(app.connection_detail.is_none());

    let before_stop = app.connection_diagnostics.generation;
    let _ = app.update(Message::ConnectionRecordsLoaded(
        before_stop,
        Ok(diagnostic_history_fixture()),
    ));
    assert_eq!(app.connection_diagnostics.history().len(), 2);
    let mut disabled = synchronized_reply(&app);
    disabled.request_diagnostics_enabled = false;
    let _ = app.update(Message::Finished(Box::new(disabled)));
    let _ = app.update(Message::ConnectionRecordsLoaded(
        before_stop,
        Ok(diagnostic_history_fixture()),
    ));
    let _ = app.ui_intent(Intent::ConnectionView, "recent", "");
    assert!(app.live_connection_view());
    assert!(app.connection_diagnostics.history().is_empty());

    let mut reenabled = synchronized_reply(&app);
    reenabled.request_diagnostics_enabled = true;
    let _ = app.update(Message::Finished(Box::new(reenabled)));
    let _ = app.ui_intent(Intent::ConnectionView, "recent", "");
    let before_restart = app.connection_diagnostics.generation;
    let mut stopped = synchronized_reply(&app);
    stopped.request_diagnostics_enabled = false;
    stopped.running = false;
    stopped.snapshot = Some(Snapshot::default());
    let _ = app.update(Message::Finished(Box::new(stopped)));
    let mut restarted = synchronized_reply(&app);
    restarted.running = true;
    restarted.snapshot = Some(Snapshot {
        running: true,
        ..Snapshot::default()
    });
    let _ = app.update(Message::Finished(Box::new(restarted)));
    let _ = app.update(Message::ConnectionRecordsLoaded(
        before_restart,
        Ok(diagnostic_history_fixture()),
    ));
    assert!(app.live_connection_view());
    assert!(app.connection_diagnostics.history().is_empty());
}

#[test]
fn request_diagnostics_live_search_uses_app_and_protocol_while_recording() {
    let mut app = fixture(Page::Connections);
    app.snapshot.connections = serde_json::from_value(serde_json::json!({
        "connections": [
            {"id": "matching", "metadata": {"process": "fixture-browser", "network": "tcp"},
             "rule": "DomainSuffix", "chains": ["fixture-outlet"]},
            {"id": "other", "metadata": {"process": "fixture-browser", "network": "udp"},
             "rule": "DomainSuffix", "chains": ["fixture-outlet"]}
        ]
    }))
    .unwrap();
    let _ = app.ui_intent(
        Intent::Query,
        "fixture-browser TCP DomainSuffix fixture-outlet",
        "",
    );
    let (total, rows) = app.connection_rows();
    assert_eq!(total, 1);
    assert_eq!(rows[0].id, "matching");

    // An attached owner can confirm the recording setting separately from a connection poll.
    let mut enabled = synchronized_reply(&app);
    enabled.request_diagnostics_enabled = true;
    enabled.snapshot = None;
    let _ = app.update(Message::Finished(Box::new(enabled)));
    assert!(app.connection_diagnostics.recording);
    assert!(!app.connection_diagnostics.unconfirmed);
    let (total, rows) = app.connection_rows();
    assert_eq!(total, 1);
    assert_eq!(rows[0].id, "matching");

    let mut unconfirmed = synchronized_reply(&app);
    unconfirmed.view_revision = app.view_revision;
    unconfirmed.request_diagnostics_enabled = false;
    unconfirmed.request_diagnostics_unconfirmed = true;
    unconfirmed.snapshot = None;
    let _ = app.update(Message::Finished(Box::new(unconfirmed)));
    assert!(!app.connection_diagnostics.recording);
    assert!(app.connection_diagnostics.unconfirmed);
}

#[test]
fn request_diagnostics_host_dns_cache_is_available_with_recording_off() {
    let mut app = fixture(Page::Connections);
    let _ = app.ui_intent(Intent::ConnectionView, "dns", "");
    let cache = vec![peko::api::DnsCacheRecord {
        name: "cached.test".into(),
        ips: vec!["203.0.113.4".parse().unwrap()],
        from_server: None,
        ttl: 45,
    }];
    let _ = app.update(Message::ConnectionRecordsLoaded(
        app.connection_diagnostics.generation,
        Ok(request_diagnostics::Contents::Dns(cache)),
    ));
    let data = peko_desktop_protocol::UiData::default();
    app.present(
        &data,
        &mut peko_desktop_protocol::models::ViewModels::default(),
    );
    assert!(!data.get_connection_recording());
    assert!(
        data.get_connection_details()
            .with_rows(|rows| rows.is_empty())
    );
    data.get_dns_cache_items().with_rows(|rows| {
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host.as_str(), "cached.test");
        assert_eq!(rows[0].answers.as_str(), "203.0.113.4");
        assert_eq!(rows[0].server.as_str(), "未知");
    });
    let _ = app.ui_intent(Intent::ConnectionView, "live", "");
    app.busy = true;
    let _ = app.ui_intent(Intent::CloseConnection, "1", "");
    assert!(matches!(app.queued_actions.front(), Some(Action::Close(id)) if id == "1"));
}

#[test]
fn request_diagnostics_replaces_stale_dns_search_results() {
    let mut app = fixture(Page::Connections);
    let _ = app.ui_intent(Intent::ConnectionView, "dns", "");
    let old_generation = app.connection_diagnostics.generation;
    let _ = app.ui_intent(Intent::Query, " 192.0.2.7 ", "");
    assert_ne!(app.connection_diagnostics.generation, old_generation);
    let _ = app.update(Message::ConnectionRecordsLoaded(
        old_generation,
        Ok(request_diagnostics::Contents::Dns(vec![
            peko::api::DnsCacheRecord {
                name: "old-cache.test".into(),
                ips: vec![],
                from_server: None,
                ttl: 0,
            },
        ])),
    ));
    assert!(!matches!(
        app.connection_diagnostics.contents,
        request_diagnostics::Contents::Dns(_)
    ));
    let _ = app.update(Message::ConnectionRecordsLoaded(
        app.connection_diagnostics.generation,
        Ok(request_diagnostics::Contents::Dns(vec![
            peko::api::DnsCacheRecord {
                name: "query-matched-address.test".into(),
                ips: vec!["192.0.2.7".parse().unwrap()],
                from_server: None,
                ttl: 0,
            },
        ])),
    ));
    let data = peko_desktop_protocol::UiData::default();
    app.present(
        &data,
        &mut peko_desktop_protocol::models::ViewModels::default(),
    );
    data.get_dns_cache_items().with_rows(|rows| {
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host.as_str(), "query-matched-address.test");
    });
}

#[test]
fn connection_detail_exposes_all_fields_and_copies_the_same_values() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Connections);
    app.snapshot.connections.connections[0].metadata.process = "test-browser".into();
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let _ = app.ui_intent(Intent::ConnectionDetail, "1", "");
    app.present_slint(&data, &mut models);
    let _events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    let close = target_bounds("dialog-dismiss");
    for key in ["dialog-copy", "dialog-close-connection"] {
        let bounds = target_bounds(key);
        assert_eq!(bounds[2], close[2], "{key} must use the same button width");
        assert_eq!(bounds[3], close[3], "{key} must use the same button height");
    }
    let details = data.get_connection_details();
    assert_eq!(details.row_count(), 15);
    for row in details.iter() {
        assert!(!row.value.is_empty());
        assert!(
            data.get_modal_copy()
                .contains(&format!("{}：{}", row.label, row.value))
        );
    }
    assert!(data.get_modal_copy().contains("下载速度：256.0 KiB/s"));
    assert!(data.get_modal_copy().contains("域名：one.test"));
    assert!(data.get_modal_copy().contains("嗅探域名：—"));
    assert!(data.get_modal_copy().contains("目标 IP：—"));
    assert!(
        details
            .iter()
            .any(|row| row.label == "进程" && row.value == "test-browser")
    );
    assert!(data.get_modal_copy().contains("进程：test-browser"));
    let _ = app.update(Message::Finished(Box::new(Reply {
        view_revision: 0,
        request_diagnostics_enabled: false,
        request_diagnostics_unconfirmed: false,
        remote: false,
        profile_edit: false,
        profile_import: false,
        profile_updated: false,
        selected_node: None,
        scope: Scope::Connections,
        recovery_failed: false,
        start_requested: false,
        stop_requested: false,
        settings: app.settings.clone(),
        profiles: None,
        snapshot: Some(Snapshot {
            running: true,
            ..Snapshot::default()
        }),
        rule_document: None,
        rule_library: None,
        application_capture: None,
        rules_applied: false,
        notice: Ok(String::new()),
        running: true,
        geo_status: String::new(),
        autostart: false,
        protection_changed: false,
        tray_nodes: None,
        reauth_profile: None,
    })));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_connection_details().row_count(), 0);
    assert!(data.get_modal_copy().is_empty());
    assert!(data.get_modal_description().contains("已结束"));
    window.hide().unwrap();
}

#[test]
fn english_connection_detail_actions_fit_a_scaled_window() {
    ui_testing::initialize(800, 450);
    let mut app = fixture(Page::Connections);
    app.presentation_language = Language::English;
    app.settings.text_scale = 130;
    let window = AppWindow::new().unwrap();
    slint::select_bundled_translation("en").unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let _ = app.ui_intent(Intent::ConnectionDetail, "1", "");
    app.present_slint(&data, &mut models);
    let _events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 250);
    let close = target_bounds("dialog-dismiss");
    for key in ["dialog-copy", "dialog-close-connection"] {
        let bounds = target_bounds(key);
        assert_eq!(bounds[2], close[2], "{key} must use the same button width");
        assert!(
            bounds[0] >= 0. && bounds[0] + bounds[2] <= 800.,
            "{key}: {bounds:?}"
        );
        assert!(
            bounds[1] >= 0. && bounds[1] + bounds[3] <= 450.,
            "{key}: {bounds:?}"
        );
    }
    window.hide().unwrap();
    slint::select_bundled_translation("").unwrap();
}

#[test]
fn ip_response_times_preserve_availability_and_use_independent_latency_tones() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Websites);
    app.site_show_results = true;
    for millis in [128, 420, 925] {
        app.site_results.push(Some(Ok(ip_check::CheckResult {
            state: ip_check::State::Confirmed,
            summary: "Confirmed service".into(),
            country: String::new(),
            detail: String::new(),
            millis: Some(millis),
            authentication_check_skipped: false,
            target_exit: None,
        })));
    }
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    for (index, (delay, tone)) in [("128 ms", 1), ("420 ms", 2), ("925 ms", 3)]
        .into_iter()
        .enumerate()
    {
        let row = data.get_site_results().row_data(index).unwrap();
        assert_eq!(row.delay, delay);
        assert_eq!(row.delay_tone, tone);
        assert_eq!(row.tone, 1);
        assert!(!row.source.contains("ms"));
    }
}

#[test]
fn imported_file_reaches_dialog_and_cancel_or_exit_requires_confirmation() {
    let mut app = fixture(Page::Profiles);
    app.profile_name.clear();
    app.profile_source.clear();
    let _ = app.ui_intent(Intent::AddProfile, "", "");
    let _ = app.ui_intent(Intent::ProfileSource, "/home/user/subscription.yaml", "");
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    assert!(app.confirmation.is_some());
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    assert!(app.import_open);
    let _ = app.request_exit();
    assert!(app.confirmation.is_some());
    assert!(!app.exiting);
}

#[test]
fn clicking_a_node_selects_it_but_its_latency_button_only_tests_it() {
    use peko_client_ui::{GroupItem, NodeItem, NodePair};
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Proxies);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    models.set_groups(vec![(
        GroupItem {
            id: "Proxy".into(),
            title: "Proxy".into(),
            expanded: true,
            ..Default::default()
        },
        vec![NodePair {
            left: NodeItem {
                group: "Proxy".into(),
                name: "node-a".into(),
                kind: "AnyTLS".into(),
                valid: true,
                ..Default::default()
            },
            ..Default::default()
        }],
    )]);
    let events = std::rc::Rc::new(RefCell::new(Vec::new()));
    let recorded = events.clone();
    track_targets(&window);
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| recorded.borrow_mut().push((intent, a, b)));
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "node-detail:node-a");
    assert!(
        events.borrow().is_empty(),
        "details must not select or test a node"
    );
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "node-detail:node-a");
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "node-delay:node-a");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::NodeDelay, "node-a".into(), "".into())],
        "the first button click must run the action, not only focus it"
    );
    events.borrow_mut().clear();
    click_target_at(&window, "node:node-a", 0.15, 0.2);
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::SelectNode, "Proxy".into(), "node-a".into())],
        "clicking the card must select the node in its own group"
    );
    events.borrow_mut().clear();
    data.set_protected(true);
    let _ = window.window().take_snapshot().unwrap();
    click_target_at(&window, "node:node-a", 0.15, 0.2);
    assert!(
        events.borrow().is_empty(),
        "protected nodes must not dispatch a selection"
    );
    data.set_protected(false);
    let _ = window.window().take_snapshot().unwrap();
    events.borrow_mut().clear();
    click_target(&window, "group:Proxy");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::ToggleGroup, "Proxy".into(), "".into())]
    );
    events.borrow_mut().clear();
    click_target(&window, "node-delay:node-a");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::NodeDelay, "node-a".into(), "".into())],
        "the latency button must consume the click without selecting the node"
    );
    // While testing, the latency spinner absorbs repeated clicks without re-testing or selecting the node.
    models.set_groups(vec![(
        GroupItem {
            id: "Proxy".into(),
            title: "Proxy".into(),
            expanded: true,
            ..Default::default()
        },
        vec![NodePair {
            left: NodeItem {
                group: "Proxy".into(),
                name: "node-a".into(),
                kind: "AnyTLS".into(),
                testing: true,
                valid: true,
                ..Default::default()
            },
            ..Default::default()
        }],
    )]);
    let _ = window.window().take_snapshot().unwrap();
    events.borrow_mut().clear();
    click_target(&window, "node-delay:node-a");
    assert!(
        events.borrow().is_empty(),
        "a testing latency button must not re-dispatch delay or select the node"
    );
    window.hide().unwrap();
}

#[test]
fn node_card_footer_stays_aligned_across_delay_labels_and_views() {
    use peko_client_ui::{GroupItem, NodeItem, NodePair};
    let _surface = ui_testing::initialize(950, 700);
    let app = fixture(Page::Proxies);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let specs = [
        ("node-0", "Fallback", "290 ms", false),
        ("node-1", "VLESS", "28 ms", false),
        ("node-2", "Shadowsocks", "64 ms", false),
        ("node-3", "AnyTLS", "超时", false),
        ("node-4", "VLESS", "未测速", false),
        ("node-5", "Trojan", "128 ms", false),
        ("node-6", "Direct", "9999 ms", true),
        ("node-7", "AnyTLS", "42 ms", false),
        ("node-8", "Shadowsocks", "未测速", false),
        ("node-9", "VLESS", "12 ms", false),
    ];
    let nodes: Vec<_> = specs
        .iter()
        .map(|(name, kind, delay, testing)| NodeItem {
            group: "Proxy".into(),
            name: (*name).into(),
            kind: (*kind).into(),
            delay: (*delay).into(),
            testing: *testing,
            valid: true,
            ..Default::default()
        })
        .collect();
    models.set_groups(vec![(
        GroupItem {
            id: "Proxy".into(),
            title: "Proxy".into(),
            expanded: true,
            ..Default::default()
        },
        nodes
            .chunks(2)
            .map(|pair| NodePair {
                left: pair[0].clone(),
                right: pair.get(1).cloned().unwrap_or_default(),
            })
            .collect(),
    )]);
    window.show().unwrap();
    track_targets(&window);
    motion_frame(&window, 250);

    let assert_grid_aligned = || {
        let mut columns: Vec<Vec<&str>> = Vec::new();
        for (name, _, _, _) in &specs {
            let card = target_bounds(&format!("node:{name}"));
            if let Some(column) = columns.iter_mut().find(|group| {
                let anchor = target_bounds(&format!("node:{}", group[0]));
                (card[0] - anchor[0]).abs() < 1.0
            }) {
                column.push(name);
            } else {
                columns.push(vec![name]);
            }
        }
        assert!(
            columns.iter().filter(|col| col.len() >= 2).count() >= 2,
            "expected multiple multi-row columns at 950x700: {columns:?}"
        );
        for column in columns {
            let base_card = target_bounds(&format!("node:{}", column[0]));
            let base_kind = target_bounds(&format!("node-kind:{}", column[0]));
            let base_detail = target_bounds(&format!("node-detail:{}", column[0]));
            let base_delay = target_bounds(&format!("node-delay:{}", column[0]));
            assert!(
                (base_kind[0] - (base_card[0] + 10.)).abs() < 1.5,
                "protocol label must align with compact card left padding: card={base_card:?} kind={base_kind:?}"
            );
            for name in &column[1..] {
                let card = target_bounds(&format!("node:{name}"));
                let kind = target_bounds(&format!("node-kind:{name}"));
                let detail = target_bounds(&format!("node-detail:{name}"));
                let delay = target_bounds(&format!("node-delay:{name}"));
                assert!(
                    (card[0] - base_card[0]).abs() < 1.,
                    "{name}: expected same column as {}: {card:?} vs {base_card:?}",
                    column[0]
                );
                assert!(
                    (kind[0] - base_kind[0]).abs() < 1.,
                    "{name}: protocol label drifted horizontally: {kind:?} vs {base_kind:?}"
                );
                assert!(
                    (detail[0] - base_detail[0]).abs() < 1.
                        && (detail[2] - base_detail[2]).abs() < 1.,
                    "{name}: detail button shifted or resized with delay label: {detail:?} vs {base_detail:?}"
                );
                assert!(
                    (delay[0] - base_delay[0]).abs() < 1. && (delay[2] - base_delay[2]).abs() < 1.,
                    "{name}: delay slot shifted or resized across delay labels: {delay:?} vs {base_delay:?}"
                );
            }
        }
    };

    assert_grid_aligned();

    // Expanding details ("详情" -> "收起") must not shift the detail or delay columns.
    click_target(&window, "node-detail:node-3");
    motion_frame(&window, 0);
    assert_grid_aligned();

    // List view must also keep delay and detail columns aligned across different labels.
    click_target(&window, "nodes-view");
    motion_frame(&window, 250);
    let base_list_delay = target_bounds("node-delay:node-0");
    let base_list_detail = target_bounds("node-detail:node-0");
    for name in ["node-3", "node-4", "node-6", "node-8"] {
        let delay = target_bounds(&format!("node-delay:{name}"));
        let detail = target_bounds(&format!("node-detail:{name}"));
        assert!(
            (delay[0] - base_list_delay[0]).abs() < 1.
                && (delay[2] - base_list_delay[2]).abs() < 1.,
            "{name}: list delay button misaligned: {delay:?} vs {base_list_delay:?}"
        );
        assert!(
            (detail[0] - base_list_detail[0]).abs() < 1.
                && (detail[2] - base_list_detail[2]).abs() < 1.,
            "{name}: list detail button misaligned: {detail:?} vs {base_list_detail:?}"
        );
    }
    click_target(&window, "nodes-view");
    motion_frame(&window, 250);
    window.hide().unwrap();
}

#[test]
fn resizing_a_node_grid_preserves_odd_tail_nodes_and_their_own_actions() {
    use peko_client_ui::{GroupItem, NodeItem, NodePair};
    let surface = ui_testing::initialize(1600, 900);
    let app = fixture(Page::Proxies);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let nodes: Vec<_> = (0..5)
        .map(|index| NodeItem {
            group: "Proxy".into(),
            name: format!("node-{index}").into(),
            kind: "VLESS".into(),
            valid: true,
            ..Default::default()
        })
        .collect();
    models.set_groups(vec![(
        GroupItem {
            id: "Proxy".into(),
            title: "Proxy".into(),
            expanded: true,
            ..Default::default()
        },
        nodes
            .chunks(2)
            .map(|pair| NodePair {
                left: pair[0].clone(),
                right: pair.get(1).cloned().unwrap_or_default(),
            })
            .collect(),
    )]);
    let events = pointer_events(&window);
    window.show().unwrap();
    window.global::<peko_client_ui::Motion>().set_enabled(true);
    motion_frame(&window, 250);
    let geometry = window.global::<UiGeometry>();
    geometry.set_enabled(false);
    motion_frame(&window, 0);
    TARGETS.with(|targets| targets.borrow_mut().clear());
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    motion_frame(&window, 0);
    assert!(TARGETS.with(|targets| targets.borrow().is_empty()));
    geometry.set_enabled(true);
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
    motion_frame(&window, 0);
    assert!(target_bounds("node:node-0")[2] > 0.);
    assert!(target_bounds("node-delay:node-0")[2] > 0.);
    for (width, height) in [
        (1600, 900),
        (950, 700),
        (875, 700),
        (865, 700),
        (885, 700),
        (940, 700),
        (1200, 700),
    ] {
        surface.set_size(slint::PhysicalSize::new(width, height));
        motion_frame(&window, 0);
        let expected_sidebar = if width < 880 { 60. } else { 216. };
        let content = target_bounds("content");
        assert!(
            (content[0] - expected_sidebar - 24.).abs() < 1.,
            "{width}x{height}: content must retain its page padding after sidebar reflow: {content:?}"
        );
        let initial_bounds: Vec<_> = (0..5)
            .map(|index| target_bounds(&format!("node:node-{index}")))
            .collect();
        motion_frame(&window, 250);
        assert!(
            !window.window().has_active_animations(),
            "{width}x{height}: resizing must not leave an animation running"
        );
        for (index, bounds) in initial_bounds.iter().enumerate() {
            assert_eq!(
                target_bounds(&format!("node:node-{index}")),
                *bounds,
                "{width}x{height}: node geometry must follow the resize without a delayed transition"
            );
            events.borrow_mut().clear();
            click_target_at(&window, &format!("node:node-{index}"), 0.15, 0.2);
            assert_eq!(
                events.borrow().as_slice(),
                &[(
                    Intent::SelectNode,
                    "Proxy".into(),
                    format!("node-{index}").into()
                )],
                "{width}x{height}: each visible card must retain its original node"
            );
        }
    }
    click_target(&window, "nodes-view");
    motion_frame(&window, 250);
    assert!(
        window
            .global::<peko_client_ui::PageViews>()
            .get_nodes_list()
    );
    let first = target_bounds("node:node-0");
    let second = target_bounds("node:node-1");
    assert!(
        first[3] < 52.,
        "node list rows must stay compact: {first:?}"
    );
    let delay = target_bounds("node-delay:node-0");
    let detail = target_bounds("node-detail:node-0");
    assert!(
        delay[0] < detail[0],
        "latency must precede the detail action"
    );
    assert!((first[0] - second[0]).abs() < 1.);
    assert!(second[1] >= first[1] + first[3]);
    events.borrow_mut().clear();
    click_target(&window, "node-delay:node-1");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::NodeDelay, "node-1".into(), "".into())]
    );
    click_target(&window, "nodes-view");
    motion_frame(&window, 250);
    assert!(
        !window
            .global::<peko_client_ui::PageViews>()
            .get_nodes_list()
    );
    window.hide().unwrap();
}

#[test]
fn sidebar_toggle_keeps_manual_choice_across_breakpoints_and_respects_reduced_motion() {
    let surface = ui_testing::initialize(950, 700);
    let app = fixture(Page::Home);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let _events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    assert!(target_bounds("sidebar-toggle")[1] > 500.0);
    let expanded = target_bounds("content");
    click_target(&window, "sidebar-toggle");
    motion_frame(&window, 0);
    assert!(window.get_sidebar_collapsed());
    assert!(window.get_compact_sidebar());
    let collapsed = target_bounds("content");
    assert!((expanded[0] - collapsed[0] - 156.).abs() < 1.);
    surface.set_size(slint::PhysicalSize::new(800, 450));
    motion_frame(&window, 0);
    assert!(window.get_compact_sidebar());
    assert!(window.get_sidebar_collapsed());
    surface.set_size(slint::PhysicalSize::new(950, 700));
    motion_frame(&window, 0);
    assert!(window.get_sidebar_collapsed());
    click_target(&window, "sidebar-toggle");
    motion_frame(&window, 0);
    assert!(!window.get_compact_sidebar());
    let motion = window.global::<peko_client_ui::Motion>();
    motion.set_enabled(true);
    motion_frame(&window, 250);
    click_target(&window, "sidebar-toggle");
    motion_frame(&window, 60);
    let moving = target_bounds("content")[0];
    assert!(moving > collapsed[0] && moving < expanded[0]);
    motion_frame(&window, 250);
    assert!(!window.window().has_active_animations());
    motion.set_reduced_motion(true);
    click_target(&window, "sidebar-toggle");
    motion_frame(&window, 0);
    assert!(!window.get_sidebar_collapsed());
    assert!((target_bounds("content")[0] - expanded[0]).abs() < 1.);
    assert_eq!(data.get_page(), Page::Home as i32);
    window.hide().unwrap();
}

#[test]
fn sidebar_toggle_does_not_replay_animation_when_returning_to_toggled_width() {
    let surface = ui_testing::initialize(950, 700);
    let app = fixture(Page::Home);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let _events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    let expanded = target_bounds("content");
    let motion = window.global::<peko_client_ui::Motion>();
    motion.set_enabled(true);
    motion.set_reduced_motion(false);
    motion_frame(&window, 250);
    click_target(&window, "sidebar-toggle");
    motion_frame(&window, 250);
    assert!(window.get_sidebar_collapsed());
    click_target(&window, "sidebar-toggle");
    motion_frame(&window, 250);
    assert!(!window.get_sidebar_collapsed());
    assert!(!window.window().has_active_animations());
    surface.set_size(slint::PhysicalSize::new(800, 450));
    motion_frame(&window, 0);
    assert!(window.get_compact_sidebar());
    surface.set_size(slint::PhysicalSize::new(950, 700));
    motion_frame(&window, 0);
    assert!(!window.get_compact_sidebar());
    assert!((target_bounds("content")[0] - expanded[0]).abs() < 1.);
    assert!(!window.window().has_active_animations());
    window.hide().unwrap();
}

#[test]
fn subscription_search_filters_names_and_sources_without_replacing_the_model() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Profiles);
    let mut backup = app.profiles[0].clone();
    backup.id = "backup".into();
    backup.name = "备用线路".into();
    backup.source = "https://backup.example.test/config".into();
    app.profiles.push(backup);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let rows = data.get_profiles();
    assert_eq!(rows.row_count(), 2);
    for query in ["备用", "BACKUP.EXAMPLE.TEST"] {
        app.query = query.into();
        app.present_slint(&data, &mut models);
        assert_eq!(rows, data.get_profiles());
        assert_eq!(rows.row_count(), 1);
        assert_eq!(rows.row_data(0).unwrap().id, "backup");
    }
    app.query = "no matching subscription".into();
    app.present_slint(&data, &mut models);
    assert_eq!(rows.row_count(), 0);
    app.query.clear();
    app.present_slint(&data, &mut models);
    assert_eq!(rows.row_count(), 2);
}

#[test]
fn subscription_usage_changes_language_without_altering_metadata() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Profiles);
    let usage = "upload=1048576; download=2147483648; total=3221225472; expire=0";
    app.profiles[0].source = "https://example.test/subscription".into();
    app.profiles[0].usage = Some(usage.into());
    let timestamp = 1813147200;
    let mut dated = app.profiles[0].clone();
    dated.id = "dated".into();
    dated.usage = Some(format!("expire={timestamp}"));
    let mut missing = dated.clone();
    missing.id = "missing".into();
    missing.usage = None;
    app.profiles.extend([dated, missing]);
    let profiles = app.profiles.clone();
    let date = chrono::DateTime::from_timestamp(timestamp, 0)
        .unwrap()
        .with_timezone(&chrono::Local)
        .format("%Y-%m-%d");
    app.settings.language = LanguagePreference::SimplifiedChinese;
    app.presentation_language = Language::SimplifiedChinese;
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let _events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    let rows = data.get_profiles();
    let assert_summaries = |used, expires, unavailable| {
        assert_eq!(rows, data.get_profiles());
        assert_eq!(rows.row_data(0).unwrap().detail, used);
        assert_eq!(
            rows.row_data(1).unwrap().detail,
            format!("{expires} {date}")
        );
        assert_eq!(rows.row_data(2).unwrap().detail, unavailable);
    };
    assert_summaries("已用 2/3 GiB · 不限期", "到期", "未提供用量与到期");

    click_target(&window, "profiles-view");
    motion_frame(&window, 0);
    click_target(&window, "profile-more:fixture");
    motion_frame(&window, 0);
    for (language, used, expires, unavailable) in [
        (
            LanguagePreference::English,
            "Used 2/3 GiB · No expiry",
            "Expires",
            "Usage and expiry unavailable",
        ),
        (
            LanguagePreference::SimplifiedChinese,
            "已用 2/3 GiB · 不限期",
            "到期",
            "未提供用量与到期",
        ),
    ] {
        let mut reply = synchronized_reply(&app);
        reply.settings.language = language;
        let _ = app.update(Message::Finished(Box::new(reply)));
        app.present_slint(&data, &mut models);
        track_targets(&window);
        motion_frame(&window, 0);
        assert_summaries(used, expires, unavailable);
        assert_eq!(app.profiles, profiles);
        let summary = target_bounds("profile-usage:fixture");
        let delete = target_bounds("profile-delete:fixture");
        assert!(summary[1] + summary[3] <= delete[1]);
    }
    window.hide().unwrap();
}

#[test]
fn subscription_forms_use_the_available_width_without_truncating_stored_input() {
    let surface = ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let _events = pointer_events(&window);
    let name = "A long subscription name with emoji 🚀 and multiple words";
    let source = "https://example.test/subscription/config.yaml?client=desktop&format=mihomo";
    data.set_profile_name(name.into());
    data.set_profile_source(source.into());
    data.set_edit_name(name.into());
    data.set_edit_source(source.into());
    data.set_modal_title("订阅".into());
    data.set_modal_accept("保存".into());
    window.show().unwrap();
    for width in [800, 950, 1600] {
        surface.set_size(slint::PhysicalSize::new(width, 700));
        for kind in [2, 3] {
            data.set_modal(kind);
            motion_frame(&window, 0);
            let name_bounds = target_bounds("field:profile-edit-name");
            let source_bounds = target_bounds("field:profile-edit-source");
            assert!(
                name_bounds[2] >= 500.,
                "{width}px, modal {kind}: {name_bounds:?}"
            );
            assert_eq!(name_bounds[0], source_bounds[0]);
            assert_eq!(name_bounds[2], source_bounds[2]);
            assert!(name_bounds[0] >= 0.);
            assert!(name_bounds[0] + name_bounds[2] <= width as f32);
            assert!(source_bounds[1] >= name_bounds[1] + name_bounds[3]);
        }
    }
    assert_eq!(data.get_profile_name(), name);
    assert_eq!(data.get_profile_source(), source);
    assert_eq!(data.get_edit_name(), name);
    assert_eq!(data.get_edit_source(), source);
    window.hide().unwrap();
}

#[test]
fn profile_views_keep_local_actions_available_and_builtin_actions_disabled() {
    ui_testing::initialize(1600, 1000);
    let mut app = fixture(Page::Profiles);
    app.profiles[0].source = "/fixture/imported.yaml".into();
    let mut remote = app.profiles[0].clone();
    remote.id = "remote".into();
    remote.name = "Remote subscription".into();
    remote.source = "https://example.test/subscription".into();
    let mut builtin = app.profiles[0].clone();
    builtin.id = "builtin".into();
    builtin.name = "默认直连".into();
    builtin.source = "/fixture/default.yaml".into();
    builtin.builtin = true;
    app.profiles.extend([remote, builtin]);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let imported = data
        .get_profiles()
        .iter()
        .find(|profile| profile.id == "fixture")
        .unwrap();
    assert!(imported.local);
    assert!(!imported.builtin);
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    let first = target_bounds("profile:fixture");
    let second = target_bounds("profile:remote");
    let third = target_bounds("profile:builtin");
    assert!((first[1] - second[1]).abs() < 1.);
    assert!((first[3] - second[3]).abs() < 1.);
    assert!((first[3] - third[3]).abs() < 1.);
    assert!(second[0] >= first[0] + first[2]);
    for suffix in ["use", "update", "edit", "more"] {
        for id in ["fixture", "remote", "builtin"] {
            let _ = target_bounds(&format!("profile-{suffix}:{id}"));
        }
    }
    for key in [
        "profile-use:fixture",
        "profile-update:fixture",
        "profile-update:builtin",
        "profile-edit:builtin",
    ] {
        click_target(&window, key);
    }
    assert!(events.borrow().is_empty());
    click_target(&window, "profile-edit:fixture");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::EditProfile, "fixture".into(), "".into())]
    );
    events.borrow_mut().clear();
    click_target(&window, "profiles-view");
    motion_frame(&window, 0);
    assert!(
        window
            .global::<peko_client_ui::PageViews>()
            .get_profiles_list()
    );
    let first = target_bounds("profile:fixture");
    let second = target_bounds("profile:remote");
    assert!(
        first[3] < 60.,
        "profile list rows must stay compact: {first:?}"
    );
    assert!((first[0] - second[0]).abs() < 1.);
    assert!(second[1] >= first[1] + first[3]);
    click_target(&window, "profile-edit:fixture");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::EditProfile, "fixture".into(), "".into())]
    );
    let _ = app.ui_intent(Intent::EditProfile, "fixture", "");
    assert_eq!(app.profile_editor.as_ref().unwrap().id, "fixture");
    assert_eq!(
        app.profile_editor.as_ref().unwrap().source,
        "/fixture/imported.yaml"
    );
    let _ = app.ui_intent(Intent::EditProfile, "builtin", "");
    assert_eq!(app.profile_editor.as_ref().unwrap().id, "fixture");
    let _ = app.ui_intent(Intent::EditName, "Renamed local file", "");
    app.busy = true;
    let _ = app.ui_intent(Intent::SaveProfile, "", "");
    assert!(app.profile_editor.as_ref().unwrap().error.is_empty());
    assert!(app.queued_actions.iter().any(|action| matches!(
        action,
        Action::EditProfile(id, name, source, peko_client_core::subscription::AgeKeyUpdate::Keep)
            if id == "fixture" && name == "Renamed local file" && source == "/fixture/imported.yaml"
    )));
    events.borrow_mut().clear();
    click_target(&window, "profile-more:fixture");
    motion_frame(&window, 0);
    click_target(&window, "profile-delete:fixture");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::DeleteProfile, "fixture".into(), "".into())]
    );
    events.borrow_mut().clear();
    track_targets(&window);
    motion_frame(&window, 0);
    click_target(&window, "profile-more:builtin");
    motion_frame(&window, 0);
    let _ = target_bounds("profile-delete:builtin");
    click_target(&window, "profile-delete:builtin");
    click_target(&window, "profile-edit:builtin");
    assert!(events.borrow().is_empty());
    window.hide().unwrap();
}

#[test]
fn pointer_keyboard_escape_and_modal_input_use_the_production_callbacks() {
    use slint::platform::{Key, WindowEvent};
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Home);
    let window = AppWindow::new().unwrap();
    let mut models = ViewModels::default();
    let data = window.global::<UiData>();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = std::rc::Rc::new(RefCell::new(Vec::new()));
    let recorded = events.clone();
    track_targets(&window);
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| recorded.borrow_mut().push((intent, a, b)));
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "nav:代理");
    assert_eq!(events.borrow().last().unwrap().0, Intent::Navigate);
    assert_eq!(events.borrow().last().unwrap().1, "1");
    events.borrow_mut().clear();
    window
        .window()
        .dispatch_event(WindowEvent::KeyPressed { text: " ".into() });
    assert_eq!(events.borrow().last().unwrap().0, Intent::Navigate);
    assert_eq!(events.borrow().last().unwrap().1, "1");
    window.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert_eq!(
        events.borrow().last().unwrap().0,
        Intent::Escape,
        "Escape must bubble from focused controls"
    );
    events.borrow_mut().clear();
    data.set_modal(1);
    data.set_modal_title("确认删除？".into());
    data.set_modal_description("不会改变真实配置".into());
    data.set_modal_accept("删除".into());
    data.set_modal_can_accept(true);
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "nav:代理");
    assert!(
        events.borrow().is_empty(),
        "modal overlay must block background actions"
    );
    window.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert_eq!(events.borrow().last().unwrap().0, Intent::Escape);
    data.set_modal(0);
    data.set_notice("检查更新失败：测试网络不可用".into());
    data.set_notice_error(true);
    data.set_notice_critical(false);
    data.set_notice_update_actions(true);
    let _ = window.window().take_snapshot().unwrap();
    events.borrow_mut().clear();
    click_target(&window, "notice-open-release");
    assert_eq!(events.borrow().last().unwrap().0, Intent::OpenRelease);
    click_target(&window, "notice-retry-update");
    assert_eq!(events.borrow().last().unwrap().0, Intent::CheckUpdate);
    data.set_notice_update_actions(false);
    events.borrow_mut().clear();
    click_target(&window, "nav:代理");
    assert_eq!(
        events.borrow().last().unwrap().0,
        Intent::Navigate,
        "a recoverable failure must not block navigation"
    );
    data.set_notice("内核无法启动：测试权限不足".into());
    data.set_notice_critical(true);
    let _ = window.window().take_snapshot().unwrap();
    events.borrow_mut().clear();
    click_target(&window, "nav:代理");
    assert!(
        events.borrow().is_empty(),
        "the centered error must block navigation behind it"
    );
    data.set_modal(2);
    data.set_edit_name("Unsaved subscription".into());
    data.set_edit_source("https://example.invalid/draft".into());
    let _ = window.window().take_snapshot().unwrap();
    window
        .window()
        .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
    assert_eq!(data.get_edit_name(), "Unsaved subscription");
    assert_eq!(data.get_modal(), 2);
    window.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert_eq!(
        events.borrow().last().unwrap().0,
        Intent::DismissNotice,
        "Escape must dismiss the error before closing the underlying editor"
    );
    assert_eq!(data.get_edit_source(), "https://example.invalid/draft");
    window.hide().unwrap();
}

#[test]
fn yaml_draft_requires_confirmation_before_desktop_navigation() {
    use peko_client_ui::YamlDocument;
    use slint::platform::{Key, WindowEvent};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    data.set_page(2);
    let document = window.global::<YamlDocument>();
    document.set_available(true);
    let events = std::rc::Rc::new(RefCell::new(Vec::new()));
    let recorded = events.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, destination, _| {
            recorded.borrow_mut().push((intent, destination))
        });
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);
    click_target(&window, "profile-more-menu");
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "global-override");
    assert_eq!(document.get_mode(), 1);
    document.set_loaded(true);
    document.set_text("prepend-rules: []".into());
    document.set_dirty(true);

    click_target(&window, "nav:规则");
    motion_frame(&window, 300);
    assert!(window.get_modal_mounted());
    assert!(document.get_confirm_close());
    assert!(events.borrow().is_empty());

    window.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    motion_frame(&window, 300);
    assert!(!document.get_confirm_close());
    assert_eq!(document.get_text(), "prepend-rules: []");
    assert!(events.borrow().is_empty());

    click_target(&window, "nav:规则");
    motion_frame(&window, 300);
    click_target(&window, "yaml-discard-confirm");
    assert_eq!(document.get_mode(), 0);
    assert!(document.get_text().is_empty());
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::Navigate, "4".into())]
    );
    window.hide().unwrap();
}

// Small fixtures used only by the interaction tests above. Visual previews
// inject their own data into ui/preview.slint without compiling the desktop.
pub(super) fn fixture(page: Page) -> App {
    let mut app = App::initial_state(Err(anyhow::anyhow!("isolated UI test")), None);
    app.page = page;
    app.notification_prepared = true;
    app.snapshot.running = true;
    app.core_failure = None;
    app.notice_visible = false;
    app.updates.checking = false;
    app.settings.active_profile = Some("fixture".into());
    app.profiles.push(Profile {
        age_secret_key: None,
        builtin: false,
        id: "fixture".into(),
        name: "Test subscription".into(),
        source: String::new(),
        updated: 0,
        usage: None,
    });
    if page == Page::Rules {
        let doc = rule_manager::Document::from_raw("fixture", false,
            "proxies: []\nproxy-groups: [{name: Proxy, type: select, proxies: [DIRECT]}]\nrules: ['MATCH,Proxy']\n").unwrap();
        app.rule_state
            .load(Arc::new(doc), Arc::new(ProfileRules::default()));
    } else if page == Page::Connections {
        app.snapshot.connections = serde_json::from_value(serde_json::json!({"connections": [
            {"id":"1","metadata":{"host":"one.test"},"upload":0,"download":262144},
            {"id":"2","metadata":{"host":"two.test"},"upload":0,"download":2097152},
            {"id":"3","metadata":{"host":"three.test"},"upload":0,"download":0}
        ]}))
        .unwrap();
        let mut previous = app.snapshot.connections.connections.clone();
        for connection in &mut previous {
            connection.download = 0;
        }
        connection::sample_rates(
            &mut app.snapshot.connections.connections,
            &previous,
            Duration::from_secs(1),
        );
    }
    app
}

type UiEventLog = std::rc::Rc<RefCell<Vec<(Intent, slint::SharedString, slint::SharedString)>>>;
thread_local! {
    static TARGETS: RefCell<std::collections::HashMap<String, [f32; 4]>> = RefCell::new(std::collections::HashMap::new());
}

fn track_targets(window: &AppWindow) {
    TARGETS.with(|targets| targets.borrow_mut().clear());
    window.global::<UiGeometry>().on_measured(|key, bounds| {
        let bounds: Vec<f32> = bounds.iter().collect();
        if let [horizontal, vertical, width, height] = bounds.as_slice()
            && *width > 0.0
            && *height > 0.0
        {
            TARGETS.with(|targets| {
                targets
                    .borrow_mut()
                    .insert(key.to_string(), [*horizontal, *vertical, *width, *height]);
            });
        }
    });
    let geometry = window.global::<UiGeometry>();
    geometry.set_enabled(true);
    geometry.set_revision(geometry.get_revision().wrapping_add(1));
}

fn target_bounds(key: &str) -> [f32; 4] {
    TARGETS.with(|targets| {
        *targets
            .borrow()
            .get(key)
            .unwrap_or_else(|| panic!("missing rendered target: {key}"))
    })
}

fn click_target(window: &AppWindow, key: &str) {
    click_target_at(window, key, 0.5, 0.5);
}

fn click_target_at(window: &AppWindow, key: &str, horizontal: f32, vertical: f32) {
    let bounds = target_bounds(key);
    ui_testing::click(
        window.window(),
        bounds[0] + bounds[2] * horizontal,
        bounds[1] + bounds[3] * vertical,
    );
}

fn click_popup_target(window: &AppWindow, trigger: &str, key: &str) {
    let (x, y) = popup_target_center(window, trigger, key);
    ui_testing::click(window.window(), x, y);
}

fn popup_target_center(window: &AppWindow, trigger: &str, key: &str) -> (f32, f32) {
    let popup = target_bounds(&format!("popup:{trigger}"));
    let option = target_bounds(key);
    let scale = window.window().scale_factor();
    let size = window.window().size();
    let width = size.width as f32 / scale;
    let height = size.height as f32 / scale;
    let popup_x = popup[0].clamp(0.0, (width - popup[2]).max(0.0));
    let popup_y = popup[1].clamp(0.0, (height - popup[3]).max(0.0));
    (
        popup_x + option[0] + option[2] / 2.0,
        popup_y + option[1] + option[3] / 2.0,
    )
}

fn rapid_target(window: &AppWindow, key: &str) {
    let bounds = target_bounds(key);
    ui_testing::rapid_click(
        window.window(),
        bounds[0] + bounds[2] / 2.0,
        bounds[1] + bounds[3] / 2.0,
    );
}

fn pointer_events(window: &AppWindow) -> UiEventLog {
    track_targets(window);
    // Existing interaction assertions intentionally inspect the settled UI.
    // Dedicated motion tests below enable animations and advance the clock.
    window.global::<peko_client_ui::Motion>().set_enabled(false);
    let events = std::rc::Rc::new(RefCell::new(Vec::new()));
    let recorded = events.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| recorded.borrow_mut().push((intent, a, b)));
    events
}

#[test]
fn custom_window_controls_remain_available_during_errors_and_preserve_close_policy() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let events = pointer_events(&window);
    let closed = std::rc::Rc::new(std::cell::Cell::new(0));
    let requests = closed.clone();
    window.window().on_close_requested(move || {
        requests.set(requests.get() + 1);
        slint::CloseRequestResponse::KeepWindowShown
    });
    window.window().set_maximized(false);
    window.window().set_minimized(false);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    ui_testing::advance(1000);
    click_target(&window, "window-drag");
    click_target(&window, "window-drag");
    assert!(window.window().is_maximized());
    ui_testing::advance(1000);
    click_target(&window, "window-drag");
    click_target(&window, "window-drag");
    assert!(!window.window().is_maximized());
    data.set_modal(1);
    data.set_edit_name("unfinished subscription".into());
    data.set_notice("内核启动失败".into());
    data.set_notice_error(true);
    data.set_notice_critical(true);
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "window-close");
    assert_eq!(closed.get(), 1);
    assert!(window.window().is_visible());
    assert_eq!(data.get_edit_name(), "unfinished subscription");
    assert_eq!(data.get_notice(), "内核启动失败");
    assert!(events.borrow().is_empty());
    window
        .window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed {
            text: slint::platform::Key::Escape.into(),
        });
    assert_eq!(events.borrow().last().unwrap().0, Intent::DismissNotice);
    window.window().set_maximized(false);
    window.hide().unwrap();
}

#[test]
fn node_sort_popup_dispatches_each_clicked_option_and_reorders_real_models() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Proxies);
    app.busy = true; // retain effects for inspection without starting a real core
    app.group_expansion.insert("Proxy".into(), true);
    app.snapshot.proxies = serde_json::from_value(serde_json::json!({"proxies": {
        "Proxy": {"type":"Selector", "now":"node2", "all":["node10","node2","node1"]},
        "node10": {"type":"AnyTLS", "history":[{"delay":20}]},
        "node2": {"type":"AnyTLS", "history":[{"delay":10}]},
        "node1": {"type":"AnyTLS", "history":[{"delay":30}]}
    }}))
    .unwrap();
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_node_sort(),
        3,
        "new preferences default to name order"
    );
    let events = pointer_events(&window);
    window.show().unwrap();
    for (index, names) in [
        // Configuration order shows how a fallback group walks its members.
        (0, ["node10", "node2", "node1"]),
        (1, ["node2", "node10", "node1"]),
        (2, ["node1", "node10", "node2"]),
        (3, ["node1", "node2", "node10"]),
    ] {
        let _ = window.window().take_snapshot().unwrap();
        click_target(&window, "node-sort");
        let _ = window.window().take_snapshot().unwrap();
        click_popup_target(&window, "node-sort", &format!("option:node-sort/{index}"));
        let events = events.borrow_mut().drain(..).collect::<Vec<_>>();
        assert_eq!(
            events.len(),
            1,
            "one pointer selection must emit one intent"
        );
        assert_eq!(
            events[0],
            (Intent::NodeSort, index.to_string().into(), "".into())
        );
        let _ = app.ui_intent(events[0].0, &events[0].1, &events[0].2);
        app.present_slint(&data, &mut models);
        let group = data.get_groups().row_data(0).unwrap();
        let first = group.nodes.row_data(0).unwrap();
        let second = group.nodes.row_data(1).unwrap();
        assert_eq!(
            [
                first.left.name.as_str(),
                first.right.name.as_str(),
                second.left.name.as_str()
            ],
            names
        );
        assert!(
            matches!(app.queued_actions.pop_back(), Some(Action::NodeSort(mode)) if mode == NodeSort::ALL[index])
        );
    }
    window.hide().unwrap();
}

#[test]
fn a_discarded_software_surface_is_fully_repainted_after_restore() {
    use slint::platform::software_renderer::RepaintBufferType;
    let adapter = ui_testing::initialize(950, 700);
    let app = fixture(Page::Settings);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    window.show().unwrap();
    let mut before = vec![slint::Rgb8Pixel::default(); 950 * 700];
    assert!(adapter.draw_if_needed(|renderer| {
        renderer.set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
        renderer.render(&mut before, 950);
    }));
    let mut restored = vec![slint::Rgb8Pixel::default(); 950 * 700];
    // DWM/compositor invalidation is independent of changes to the UI models.
    bindings::invalidate_window_for_test(window.window());
    assert!(adapter.draw_if_needed(|renderer| {
        renderer.render(&mut restored, 950);
        renderer.set_repaint_buffer_type(RepaintBufferType::NewBuffer);
    }));
    assert_eq!(
        before, restored,
        "restored surface must contain the unchanged full window"
    );
    window.hide().unwrap();
}

#[test]
fn appearance_remains_interactive_while_geo_owns_the_engine_and_late_reply_cannot_undo_it() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Settings);
    app.busy = true;
    app.working = true;
    app.updates.started = true;
    let old_settings = app.settings.clone();
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "settings-section:2");
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "accent-inline:1");
    let chosen = events
        .borrow_mut()
        .pop()
        .expect("busy Geo must not disable inline appearance controls");
    assert_eq!(chosen.0, Intent::AccentColor);
    assert_eq!(chosen.1, "1");
    assert_eq!(data.get_modal(), 0);
    let _ = app.ui_intent(chosen.0, &chosen.1, &chosen.2);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_accent(), 1);
    for color in [2, 3, 5] {
        let _ = app.ui_intent(Intent::AccentColor, &color.to_string(), "");
    }
    assert_eq!(app.queued_actions.len(), 1, "rapid changes must coalesce");
    let _ = app.update(Message::Finished(Box::new(Reply {
        view_revision: 0,
        request_diagnostics_enabled: false,
        request_diagnostics_unconfirmed: false,
        remote: false,
        profile_edit: false,
        profile_import: false,
        profile_updated: false,
        selected_node: None,
        scope: Scope::Other,
        recovery_failed: false,
        start_requested: false,
        stop_requested: false,
        settings: old_settings,
        profiles: None,
        rule_document: None,
        rule_library: None,
        application_capture: None,
        rules_applied: false,
        snapshot: None,
        notice: Ok("Geo 数据已更新".into()),
        running: true,
        geo_status: "更新完成".into(),
        autostart: false,
        protection_changed: false,
        tray_nodes: None,
        reauth_profile: None,
    })));
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_accent(),
        5,
        "old engine reply must preserve the most recent color"
    );
    window.hide().unwrap();
}

#[test]
fn font_popup_changes_the_saved_request_and_rendered_font_at_fractional_scale() {
    use peko_client_ui::Theme;
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Settings);
    app.busy = true;
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "settings-section:2");
    let _ = window.window().take_snapshot().unwrap();
    let before = window.global::<Theme>().get_body_size();
    click_target(&window, "text-scale");
    let _ = window.window().take_snapshot().unwrap();
    click_popup_target(&window, "text-scale", "option:text-scale/4");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::TextScale, "125%".into(), "".into())]
    );
    let _ = app.ui_intent(Intent::TextScale, "125%", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::TextScale(125))
    ));
    app.settings.text_scale = 125;
    app.present_slint(&data, &mut models);
    slint::platform::update_timers_and_animations();
    let _ = window.window().take_snapshot().unwrap();
    assert!((window.global::<Theme>().get_body_size() - before * 1.25).abs() < 0.01);
    // Restoring 100% must shrink the same rendered controls again.
    app.settings.text_scale = 100;
    app.present_slint(&data, &mut models);
    slint::platform::update_timers_and_animations();
    let _ = window.window().take_snapshot().unwrap();
    assert!((window.global::<Theme>().get_body_size() - before).abs() < 0.01);
    window.hide().unwrap();
}

#[test]
fn rule_header_groups_override_and_shortcuts_and_the_row_opens_a_drawer() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Rules);
    app.settings.global_override_enabled = true;
    app.presentation_language = Language::SimplifiedChinese;
    let row_key = format!("rule-detail:{}", app.rule_state.rows[0].id);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let document = window.global::<peko_client_ui::YamlDocument>();
    document.set_available(true);
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.global::<peko_client_ui::Motion>().set_enabled(true);
    window.show().unwrap();
    motion_frame(&window, 300);
    let override_button = target_bounds("rules-global-override");
    let shortcuts = target_bounds("rule-shortcuts-open");
    assert!(override_button[0] + override_button[2] <= shortcuts[0]);
    assert_eq!(override_button[1], shortcuts[1]);
    click_target(&window, "rules-global-override");
    assert_eq!(document.get_mode(), 1);
    document.invoke_close();
    motion_frame(&window, 300);

    click_target(&window, &row_key);
    let event = events.borrow_mut().pop().unwrap();
    assert_eq!(event.0, Intent::RuleSelect);
    assert_eq!(event.2, "detail");
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 15);
    assert_eq!(data.get_modal_title(), "规则详情");
    assert_eq!(data.get_modal_description(), "来源：订阅 · 已启用");
    assert_eq!(data.get_modal_copy(), app.rule_state.rows[0].raw.as_ref());
    motion_frame(&window, 50);
    let entering = target_bounds("rule-details-panel");
    motion_frame(&window, 250);
    let settled = target_bounds("rule-details-panel");
    assert!(entering[0] > settled[0], "{entering:?} -> {settled:?}");
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal_title(), "Rule details");
    assert_eq!(
        data.get_modal_description(),
        "Source: Subscription · Enabled"
    );
    click_target(&window, "dialog-dismiss");
    let event = events.borrow_mut().pop().unwrap();
    assert_eq!(event.0, Intent::CancelConfirm);
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    app.present_slint(&data, &mut models);
    motion_frame(&window, 250);
    assert!(!window.get_modal_mounted());
    assert!(!app.rule_state.dirty());
    window.hide().unwrap();
}

#[test]
fn shortcut_dialog_edits_the_draft_and_keeps_disabled_choices_after_document_release() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Rules);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "rule-shortcuts-open");
    let _ = window.window().take_snapshot().unwrap();
    assert!(window.get_rule_shortcuts_open());
    click_target(&window, "rule-shortcut:0");
    let event = events.borrow_mut().pop().unwrap();
    assert_eq!(event, (Intent::RuleToggle, "0".into(), "true".into()));
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    app.present_slint(&data, &mut models);
    assert!(app.rule_state.draft.enabled[0]);
    assert!(!app.rule_state.saved.enabled[0]);
    assert!(data.get_rule_dirty());
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "rule-shortcuts-close");
    assert!(!window.get_rule_shortcuts_open());
    assert!(app.rule_state.dirty());
    assert!(events.borrow().is_empty());
    app.rule_state.release_document();
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_shortcuts().row_count(), 5);
    assert!(data.get_shortcut_available().iter().all(|value| !value));
    assert!(data.get_shortcut_values().iter().all(|value| !value));
    assert_eq!(data.get_rule_policies().row_count(), 0);
    window.hide().unwrap();
}

#[test]
fn rule_editor_popups_deliver_type_and_policy_inside_a_modal() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Rules);
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    let kind_index = data
        .get_rule_types()
        .iter()
        .position(|kind| kind == "DOMAIN-KEYWORD")
        .unwrap();
    click_target(&window, "rule-kind");
    let _ = window.window().take_snapshot().unwrap();
    click_popup_target(
        &window,
        "rule-kind",
        &format!("option:rule-kind/{kind_index}"),
    );
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::RuleKind, "DOMAIN-KEYWORD".into(), "".into())]
    );
    let event = events.borrow_mut().pop().unwrap();
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    app.present_slint(&data, &mut models);
    let _ = window.window().take_snapshot().unwrap();
    assert_eq!(data.get_rule_kind(), "DOMAIN-KEYWORD");
    let policy = data.get_rule_policies().row_data(1).unwrap();
    click_target(&window, "rule-policy");
    let _ = window.window().take_snapshot().unwrap();
    click_popup_target(&window, "rule-policy", "option:rule-policy/1");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::RulePolicy, policy.clone(), "".into())]
    );
    let event = events.borrow_mut().pop().unwrap();
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_rule_policy(), policy);
    assert!(data.get_tray_speed_supported());
    assert_eq!(
        data.get_tray_speed_hide_icon_supported(),
        cfg!(target_os = "macos")
    );
    window.hide().unwrap();
}

#[test]
fn hardware_acceleration_and_fake_ip_close_work_during_protection_and_coalesce_while_busy() {
    let mut app = fixture(Page::Settings);
    app.busy = true;
    app.claude.protection_pending = Some(true);
    let _ = app.ui_intent(Intent::HardwareAcceleration, "true", "");
    assert!(app.settings.hardware_acceleration);
    assert!(app.hardware_acceleration_pending());
    assert_eq!(app.queued_actions.len(), 1);
    let _ = app.ui_intent(Intent::HardwareAcceleration, "false", "");
    assert!(!app.settings.hardware_acceleration);
    assert_eq!(app.queued_actions.len(), 1);
    assert!(matches!(
        app.queued_actions.back(),
        Some(Action::HardwareAcceleration(false))
    ));
    let _ = app.dispatch(Action::HardwareAcceleration(true));
    assert!(app.settings.hardware_acceleration);
    let _ = app.dispatch(Action::DisableHardwareAccelerationFallback);
    assert!(!app.settings.hardware_acceleration);
    assert!(!app.hardware_acceleration_pending());
    assert_eq!(app.queued_actions.len(), 1);
    assert!(matches!(
        app.queued_actions.back(),
        Some(Action::DisableHardwareAccelerationFallback)
    ));

    app.fake_ip_editor = true;
    app.fake_ip_input = "example.com".into();
    let _ = app.ui_intent(Intent::FakeIpAdd, "", "");
    assert_eq!(app.queued_actions.len(), 1);
    let _ = app.ui_intent(Intent::FakeIpEditor, "false", "");
    assert!(!app.fake_ip_editor);
}

#[test]
fn setting_and_toolbar_intents_preserve_their_values_in_the_command_queue() {
    let cases = [
        (
            Intent::Appearance,
            "1",
            "",
            Action::Appearance(ThemeMode::Light),
        ),
        (Intent::TextScale, "125%", "", Action::TextScale(125)),
        (
            Intent::HardwareAcceleration,
            "true",
            "",
            Action::HardwareAcceleration(true),
        ),
        (Intent::TraySpeed, "true", "", Action::TraySpeed(true)),
        (
            Intent::TraySpeedHideIcon,
            "true",
            "",
            Action::TraySpeedHideIcon(true),
        ),
        (
            Intent::Language,
            "en",
            "",
            Action::SetLanguage(LanguagePreference::English),
        ),
        (Intent::DnsOverride, "false", "", Action::DnsOverride(false)),
        (Intent::FakeIp, "false", "", Action::FakeIp(false)),
        (Intent::Ipv6, "true", "", Action::Ipv6(true)),
        (Intent::Udp, "false", "", Action::Udp(false)),
        (Intent::Autostart, "true", "", Action::Autostart(true)),
        (
            Intent::ProxyMode,
            "1",
            "",
            Action::ProxyMode(ProxyMode::Tun),
        ),
        (Intent::Mode, "2", "", Action::Mode("direct".into())),
        (
            Intent::SelectNode,
            "Proxy",
            "node2",
            Action::Select("Proxy".into(), "node2".into()),
        ),
        (Intent::CloseConnection, "1", "", Action::Close("1".into())),
        (Intent::CloseAll, "", "", Action::CloseAll),
        (Intent::ClearLogs, "", "", Action::ClearLogs),
        (
            Intent::ActivateProfile,
            "fixture",
            "",
            Action::Activate("fixture".into()),
        ),
    ];
    for (intent, a, b, expected) in cases {
        let mut app = fixture(match intent {
            Intent::CloseConnection | Intent::CloseAll => Page::Connections,
            _ => Page::Settings,
        });
        app.busy = true;
        let _ = app.ui_intent(intent, a, b);
        assert_eq!(
            format!("{:?}", app.queued_actions.pop_back().unwrap()),
            format!("{expected:?}")
        );
    }
    let mut app = fixture(Page::Settings);
    app.busy = true;
    app.subscription_busy = true;
    let _ = app.ui_intent(Intent::UpdateProfile, "fixture", "");
    assert!(app.queued_actions.is_empty());
    let mut app = fixture(Page::Settings);
    app.busy = true;
    let _ = app.ui_intent(Intent::MixedPort, "7899", "");
    let _ = app.ui_intent(Intent::SavePorts, "", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::SavePorts(7899))
    ));
    let _ = app.ui_intent(Intent::MixedPort, "invalid", "");
    let _ = app.ui_intent(Intent::SavePorts, "", "");
    assert!(app.queued_actions.is_empty());
    let mut app = fixture(Page::Settings);
    app.busy = true;
    app.settings.fake_ip = true;
    app.settings.fake_ip_exclusions = vec!["existing.test".into()];
    app.fake_ip_input = "+.example.test, ds.example.test".into();
    let _ = app.ui_intent(Intent::FakeIpAdd, "", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::FakeIpAdd(values))
            if values == vec![
                "+.example.test".to_owned(),
                "ds.example.test".to_owned()
            ]
    ));
    let mut app = fixture(Page::Settings);
    app.busy = true;
    app.settings.fake_ip_exclusions = vec!["existing.test".into(), "another.test".into()];
    let _ = app.ui_intent(Intent::FakeIpRemove, "existing.test", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::FakeIpRemove(domain)) if domain == "existing.test"
    ));
    let mut app = fixture(Page::Settings);
    let _ = app.ui_intent(Intent::FakeIpEditor, "true", "");
    assert!(app.fake_ip_editor);
    let _ = app.ui_intent(Intent::FakeIpEditor, "false", "");
    assert!(!app.fake_ip_editor);
    let mut app = fixture(Page::Settings);
    app.busy = true;
    let _ = app.ui_intent(Intent::IntervalInput, "15", "");
    let _ = app.ui_intent(Intent::SaveInterval, "", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::DelayInterval(15))
    ));
}

#[test]
fn desktop_language_menu_dispatches_stable_tags_in_both_catalogs() {
    ui_testing::initialize(800, 450);
    let window = AppWindow::new().unwrap();
    peko_desktop_ui::install_localized_names(&window);
    let data = window.global::<UiData>();
    data.set_page(9);
    data.set_ready(true);
    data.set_protected(true);
    let mut models = ViewModels::default();
    models.attach(&data);
    track_targets(&window);
    let events = pointer_events(&window);
    window.show().unwrap();

    for (locale, title, network_title, status_label, option, expected) in [
        (
            "en",
            "Settings",
            "Website check",
            "Available",
            "option:language/1",
            "zh-CN",
        ),
        (
            "",
            "设置",
            "网站检查",
            "确认可用",
            "option:language/2",
            "en",
        ),
    ] {
        slint::select_bundled_translation(locale).unwrap();
        let original = if locale == "en" {
            LanguagePreference::English
        } else {
            LanguagePreference::SimplifiedChinese
        };
        data.set_language(original.tag().into());
        data.set_ready(true);
        data.set_protected(true);
        assert_eq!(window.get_page_title(), title);
        assert_eq!(
            window
                .global::<NetworkTools>()
                .get_titles()
                .row_data(0)
                .unwrap(),
            network_title
        );
        assert_eq!(
            window
                .global::<IpStatusText>()
                .invoke_label("确认可用".into()),
            status_label
        );
        assert_eq!(
            window.global::<IpStatusText>().invoke_label("全球".into()),
            if locale == "en" { "Global" } else { "全球" }
        );
        let _ = window.window().take_snapshot().unwrap();
        click_target(&window, "language");
        let _ = window.window().take_snapshot().unwrap();
        click_popup_target(&window, "language", option);
        assert_eq!(
            events.borrow_mut().pop(),
            Some((Intent::Language, expected.into(), "".into()))
        );
        let mut app = fixture(Page::Settings);
        app.settings.language = original;
        app.presentation_language = original.resolve_desktop();
        app.profile_name = "Unsaved draft".into();
        let mut reply = synchronized_reply(&app);
        reply.settings.language = LanguagePreference::from_tag(expected).unwrap();
        let _ = app.update(Message::Finished(Box::new(reply)));
        assert_eq!(app.profile_name, "Unsaved draft");
        assert_eq!(app.page, Page::Settings);
        assert!(app.snapshot.running);
        let projection = peko_desktop_protocol::UiData::default();
        let mut projected = peko_desktop_protocol::models::ViewModels::default();
        projected.attach(&projection);
        app.present(&projection, &mut projected);
        let frame = projection.snapshot();
        assert!(!peko_desktop_ui::apply_if_current(&frame, &data, &mut models, 1, 2).unwrap());
        assert_eq!(window.get_page_title(), title);
        assert!(peko_desktop_ui::apply_if_current(&frame, &data, &mut models, 2, 2).unwrap());
        assert_eq!(
            window.get_page_title(),
            if expected == "en" {
                "Settings"
            } else {
                "设置"
            }
        );
        assert_eq!(
            window.global::<IpStatusText>().invoke_label("德国".into()),
            if expected == "en" {
                "Germany"
            } else {
                "德国"
            }
        );
        if let Some(prefix) = std::env::var_os("COR_LIVE_LANGUAGE_PREVIEW") {
            data.set_ready(true);
            let image = window.window().take_snapshot().unwrap();
            let size = window.window().size();
            let mut bytes = format!("P6\n{} {}\n255\n", size.width, size.height).into_bytes();
            for pixel in image.as_bytes().as_chunks::<4>().0 {
                bytes.extend_from_slice(&pixel[..3]);
            }
            std::fs::write(
                format!("{}-{expected}.ppm", prefix.to_string_lossy()),
                bytes,
            )
            .unwrap();
        }
    }
    let mut app = fixture(Page::Settings);
    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    app.profile_name = "Unsaved draft".into();
    let mut failed = synchronized_reply(&app);
    failed.notice = Err("Settings save failed".into());
    let _ = app.update(Message::Finished(Box::new(failed)));
    assert_eq!(app.presentation_language, Language::English);
    assert_eq!(app.settings.language, LanguagePreference::English);
    assert_eq!(app.profile_name, "Unsaved draft");
    let mut reply = synchronized_reply(&app);
    reply.settings.language = LanguagePreference::System;
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert_eq!(
        app.presentation_language,
        LanguagePreference::System.resolve_desktop()
    );
    assert_eq!(app.profile_name, "Unsaved draft");
    data.set_language("en".into());
    slint::select_bundled_translation("en").unwrap();
    let projection = peko_desktop_protocol::UiData::default();
    let mut projected = peko_desktop_protocol::models::ViewModels::default();
    projected.attach(&projection);
    app.present(&projection, &mut projected);
    assert!(
        peko_desktop_ui::apply_if_current(&projection.snapshot(), &data, &mut models, 3, 3)
            .unwrap()
    );
    assert_eq!(
        window.get_page_title(),
        app.presentation_language.text("设置", "Settings")
    );
    window.hide().unwrap();
}

#[test]
fn english_sample_actions_fit_and_dispatch_in_a_scaled_dialog() {
    ui_testing::initialize(800, 450);
    let window = AppWindow::new().unwrap();
    slint::select_bundled_translation("en").unwrap();
    let data = window.global::<UiData>();
    data.set_text_scale(130);
    data.set_modal(8);
    data.set_browser_session(true);
    window.global::<peko_client_ui::Motion>().set_enabled(false);
    track_targets(&window);
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 250);
    for (key, intent) in [
        ("button:Copy script", Intent::ClaudeCopyScript),
        ("button:Import clipboard", Intent::ClaudeImport),
        ("button:Close callback", Intent::ClaudeCloseSession),
        ("button:Open sample page", Intent::ClaudeBrowser),
    ] {
        let bounds = target_bounds(key);
        assert!(bounds[0] >= 0. && bounds[0] + bounds[2] <= 800.);
        assert!(bounds[1] >= 0. && bounds[1] + bounds[3] <= 450.);
        click_target(&window, key);
        assert_eq!(events.borrow_mut().pop().unwrap().0, intent);
    }
    window.hide().unwrap();
    slint::select_bundled_translation("").unwrap();
}

#[test]
fn ip_report_uses_emoji_in_summary_rows_and_details() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Websites);
    app.site_results.push(Some(Ok(ip_check::CheckResult {
        state: ip_check::State::Identified,
        summary: "203.0.113.2".into(),
        country: "🇩🇪 德国".into(),
        millis: Some(4),
        authentication_check_skipped: false,
        detail: String::new(),
        target_exit: None,
    })));
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert!(data.get_site_exit_flagged());
    assert_eq!(data.get_site_exit_country(), "德国");
    assert_eq!(data.get_site_exit_flag(), "🇩🇪");
    assert!(!data.get_site_summary().contains('🇩'));
    let _ = app.ui_intent(Intent::SiteDetail, "exit-ip", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_modal_flagged());
    assert_eq!(data.get_modal_flag(), "🇩🇪");
    assert_eq!(data.get_modal_country(), "德国");
    assert!(!data.get_modal_description().contains('🇩'));
}

#[test]
fn ip_report_localizes_an_open_exit_failure_without_changing_the_outcome() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Websites);
    let original = "出口 IP 查询未返回有效结果（HTTP 503）";
    app.site_results.push(Some(Err(original.into())));
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let _ = app.ui_intent(Intent::SiteDetail, "exit-ip", "");
    for (language, expected) in [
        (Language::SimplifiedChinese, original),
        (
            Language::English,
            "Exit IP lookup returned no valid result (HTTP 503)",
        ),
    ] {
        app.presentation_language = language;
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_modal_description(), expected);
        assert_eq!(
            app.site_results[0].as_ref().unwrap().as_ref().unwrap_err(),
            original
        );
    }
}

#[test]
fn ip_report_shows_each_target_exit_and_its_measurement_state() {
    let preview = std::env::var_os("COR_IP_DESKTOP_PREVIEW");
    ui_testing::initialize(1100, if preview.is_some() { 1800 } else { 900 });
    let mut app = fixture(Page::Websites);
    app.site_has_run = true;
    app.site_show_results = true;
    app.site_category = CategoryFilter::Group("AI");
    app.site_results
        .resize_with(ip_check::services().len(), || None);
    app.site_results[0] = Some(Ok(ip_check::CheckResult {
        state: ip_check::State::Identified,
        summary: "203.0.113.42".into(),
        country: "香港".into(),
        millis: Some(4),
        authentication_check_skipped: false,
        detail: String::new(),
        target_exit: None,
    }));
    let index = |id| {
        ip_check::services()
            .iter()
            .position(|service| service.id == id)
            .unwrap()
    };
    let claude = ip_check::CheckResult {
        state: ip_check::State::Reachable,
        summary: "网页可达".into(),
        country: String::new(),
        millis: Some(12),
        authentication_check_skipped: false,
        detail: String::new(),
        target_exit: Some(ip_check::TargetExit {
            host: "claude.ai".into(),
            ip: "203.0.113.12".parse().unwrap(),
            country: Some("香港".into()),
        }),
    };
    let chatgpt = ip_check::CheckResult {
        state: ip_check::State::Confirmed,
        summary: "确认可用".into(),
        country: "美国".into(),
        millis: Some(218),
        authentication_check_skipped: false,
        detail: String::new(),
        target_exit: Some(ip_check::TargetExit {
            host: "chatgpt.com".into(),
            ip: "203.0.113.13".parse().unwrap(),
            country: Some("美国".into()),
        }),
    };
    app.site_results[index("AIUnlockTest_Claude")] = Some(Ok(claude.clone()));
    app.site_results[index("MediaUnlockTest_ChatGPT")] = Some(Ok(chatgpt.clone()));
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let summary = data.get_site_summary();
    assert!(summary.contains("Cloudflare 探针出口：203.0.113.42"));
    let rows = data.get_site_results().iter().collect::<Vec<_>>();
    let row = |id: &str| rows.iter().find(|row| row.id == id).unwrap();
    assert_eq!(row("AIUnlockTest_Claude").value, "仅网页可达");
    assert_eq!(row("MediaUnlockTest_ChatGPT").value, "确认可用");
    assert_eq!(
        row("AIUnlockTest_Claude").detail,
        "同域出口：203.0.113.12 · 香港"
    );
    assert_eq!(
        row("MediaUnlockTest_ChatGPT").detail,
        "同域出口：203.0.113.13 · 美国"
    );
    assert_eq!(
        row("AIUnlockTest_Gemini_location").detail,
        "同域出口：待检测"
    );
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert!(data.get_site_summary().contains("Cloudflare probe exit:"));
    let available = data.get_site_counts().row_data(0).unwrap();
    assert_eq!(available.id, "确认可用");
    assert!(available.label.starts_with("Available "));
    let english_rows = data.get_site_results().iter().collect::<Vec<_>>();
    let english_claude = english_rows
        .iter()
        .find(|row| row.id == "AIUnlockTest_Claude")
        .unwrap();
    assert_eq!(english_claude.status_label, "仅网页可达");
    assert_eq!(english_claude.value, "Website reachable");
    assert_eq!(
        english_claude.detail,
        "Same-domain exit: 203.0.113.12 · Hong Kong SAR China"
    );
    app.presentation_language = Language::SimplifiedChinese;
    app.site_results[index("AIUnlockTest_Claude")] = None;
    app.site_results[index("MediaUnlockTest_ChatGPT")] = Some(Err("请求失败".into()));
    app.present_slint(&data, &mut models);
    let rows = data.get_site_results().iter().collect::<Vec<_>>();
    let row = |id: &str| rows.iter().find(|row| row.id == id).unwrap();
    assert_eq!(row("AIUnlockTest_Claude").detail, "同域出口：待检测");
    assert_eq!(row("MediaUnlockTest_ChatGPT").detail, "同域出口：未确认");
    assert_eq!(row("AIUnlockTest_Claude").status_label, "未检测");
    assert_eq!(row("MediaUnlockTest_ChatGPT").status_label, "超时或失败");
    let netflix = index("MediaUnlockTest_Netflix");
    app.site_results[netflix] = Some(Ok(ip_check::CheckResult {
        state: ip_check::State::Confirmed,
        summary: "确认可用".into(),
        country: "美国".into(),
        millis: Some(150),
        authentication_check_skipped: false,
        detail: String::new(),
        target_exit: Some(ip_check::TargetExit {
            host: "www.netflix.com".into(),
            ip: "203.0.113.14".parse().unwrap(),
            country: Some("美国".into()),
        }),
    }));
    app.site_category = CategoryFilter::Group("全球");
    app.present_slint(&data, &mut models);
    let rows = data.get_site_results().iter().collect::<Vec<_>>();
    assert_eq!(
        rows.iter()
            .find(|row| row.id == "MediaUnlockTest_Netflix")
            .unwrap()
            .detail,
        "同域出口：203.0.113.14 · 美国"
    );
    app.site_category = CategoryFilter::Group("AI");
    if let Some(path) = preview {
        app.site_results[index("AIUnlockTest_Claude")] = Some(Ok(claude));
        app.site_results[index("MediaUnlockTest_ChatGPT")] = Some(Ok(chatgpt));
        app.present_slint(&data, &mut models);
        window.show().unwrap();
        motion_frame(&window, 250);
        let image = window.window().take_snapshot().unwrap();
        let size = window.window().size();
        let mut bytes = format!("P6\n{} {}\n255\n", size.width, size.height).into_bytes();
        for pixel in image.as_bytes().as_chunks::<4>().0 {
            bytes.extend_from_slice(&pixel[..3]);
        }
        std::fs::write(path, bytes).unwrap();
        window.hide().unwrap();
    }
}

#[test]
fn ip_report_localizes_details_and_preserves_raw_evidence_in_both_languages() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Websites);
    app.site_show_results = true;
    let (index, service) = ip_check::services()
        .iter()
        .enumerate()
        .find(|(_, service)| service.id == "MediaUnlockTest_DisneyPlus")
        .unwrap();
    app.site_category = CategoryFilter::Group(&service.group);
    app.site_results.resize_with(index + 1, || None);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);

    let evidence = "Originals Only (上游原文)";
    let detail = format!("原生地区检测结果：{evidence}");
    app.site_results[index] = Some(Ok(ip_check::CheckResult {
        state: ip_check::State::Partial,
        summary: "仅自制内容".into(),
        country: "🇯🇵 日本".into(),
        millis: Some(0),
        authentication_check_skipped: false,
        detail,
        target_exit: None,
    }));
    let _ = app.ui_intent(Intent::SiteDetail, &service.id, "");

    for (language, country, summary, row_value, prefix) in [
        (
            Language::SimplifiedChinese,
            "日本",
            "仅自制内容",
            "部分可用 · 仅自制内容",
            "原生地区检测结果：",
        ),
        (
            Language::English,
            "Japan",
            "Originals only",
            "Partially available · Originals only",
            "Native region check result: ",
        ),
    ] {
        app.presentation_language = language;
        app.present_slint(&data, &mut models);
        let row = data
            .get_site_results()
            .iter()
            .find(|row| row.id == service.id.as_str())
            .unwrap();
        let description = format!("{summary}\n0 ms\n\n{prefix}{evidence}");
        assert_eq!(data.get_modal(), 11);
        assert_eq!(row.value, row_value);
        assert_eq!(data.get_modal_country(), country);
        assert_eq!(data.get_modal_flag(), "🇯🇵");
        assert_eq!(data.get_modal_description(), description);
        assert_eq!(data.get_modal_copy(), format!("{country}\n{description}"));
    }

    let Ok(result) = app.site_results[index].as_mut().unwrap() else {
        unreachable!();
    };
    result.state = ip_check::State::Unknown;
    result.summary = "平台自定义摘要".into();
    result.detail = "原始说明：提到原生地区检测结果，但不是固定前缀".into();
    for language in [Language::SimplifiedChinese, Language::English] {
        app.presentation_language = language;
        app.present_slint(&data, &mut models);
        assert_eq!(
            data.get_modal_description(),
            "平台自定义摘要\n0 ms\n\n原始说明：提到原生地区检测结果，但不是固定前缀"
        );
    }
}

#[test]
fn ip_report_projects_skipped_authentication_and_real_zero_in_both_languages() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Websites);
    app.site_show_results = true;
    let service = ip_check::services()
        .iter()
        .find(|service| service.id == "MediaUnlockTest_DisneyPlus")
        .unwrap();
    app.site_category = CategoryFilter::Group(&service.group);
    app.site_status = StatusFilter::Status(Status::Unknown);
    let index = ip_check::services()
        .iter()
        .position(|entry| entry.id == service.id)
        .unwrap();
    app.site_results
        .resize_with(ip_check::services().len(), || None);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let _ = app.ui_intent(Intent::SiteDetail, &service.id, "");
    for (language, status, duration, reason, exit) in [
        (
            Language::SimplifiedChinese,
            "结果未确认",
            "无响应测量",
            "未执行认证检测",
            "同域出口：",
        ),
        (
            Language::English,
            "Unconfirmed",
            "No response measurement",
            "Authentication check was not run",
            "Same-domain exit: ",
        ),
    ] {
        app.presentation_language = language;
        for skipped in [true, false] {
            app.site_results[index] = Some(Ok(ip_check::CheckResult {
                state: ip_check::State::Unknown,
                summary: "fixture".into(),
                country: "未提供".into(),
                millis: Some(0),
                authentication_check_skipped: skipped,
                detail: "fixture evidence".into(),
                target_exit: None,
            }));
            app.present_slint(&data, &mut models);
            let row = data
                .get_site_results()
                .iter()
                .find(|row| row.id == service.id.as_str())
                .unwrap();
            let detail = data.get_modal_description();
            let category = data
                .get_categories()
                .iter()
                .find(|category| category.id == service.group.as_str())
                .unwrap();
            let category_total = ip_check::services()
                .iter()
                .filter(|item| item.group == service.group)
                .count();
            assert_eq!(category.count, format!("{category_total}"));
            let pending = category_total - 1;
            assert_eq!(
                category.detail,
                match language {
                    Language::SimplifiedChinese => format!("结果未确认 1 · 未检测 {pending}"),
                    _ => format!("Unconfirmed 1 · Not checked {pending}"),
                }
            );
            let country = if skipped && language == Language::English {
                "Not provided"
            } else {
                "未提供"
            };
            assert_eq!(row.source, country);
            assert_eq!(data.get_modal_country(), country);
            assert!(row.detail.contains(exit));
            if skipped {
                assert_eq!(row.value, status);
                assert_eq!(detail.lines().next(), Some(status));
                assert_eq!(data.get_modal_copy(), format!("{country}\n{detail}"));
                assert!(row.delay.is_empty());
                assert_eq!(row.delay_tone, 4);
                assert!(row.detail.contains(duration));
                assert!(detail.contains(duration) && detail.contains(reason));
                assert!(!detail.contains("0 ms"));
            } else {
                assert_eq!(row.delay, "0 ms");
                assert_eq!(row.delay_tone, 1);
                assert!(detail.contains("0 ms") && detail.contains("fixture evidence"));
                assert!(!row.detail.contains(duration));
            }
        }
    }
}

#[test]
fn ip_report_uses_the_china_flag_for_hong_kong_macao_and_taiwan() {
    ui_testing::initialize(950, 700);
    for (country, expected) in [
        ("🇭🇰 香港", "香港"),
        ("🇲🇴 澳门", "澳门"),
        ("🇹🇼 台湾", "台湾"),
    ] {
        let mut app = fixture(Page::Websites);
        app.site_results.push(Some(Ok(ip_check::CheckResult {
            state: ip_check::State::Identified,
            summary: "203.0.113.2".into(),
            country: country.into(),
            millis: Some(4),
            authentication_check_skipped: false,
            detail: String::new(),
            target_exit: None,
        })));
        let window = AppWindow::new().unwrap();
        let data = window.global::<UiData>();
        let mut models = ViewModels::default();
        models.attach(&data);
        app.present_slint(&data, &mut models);
        assert!(data.get_site_exit_flagged(), "{country}");
        assert_eq!(data.get_site_exit_country(), expected, "{country}");
        assert_eq!(data.get_site_exit_flag(), "🇨🇳", "{country}");
        let _ = app.ui_intent(Intent::SiteDetail, "exit-ip", "");
        app.present_slint(&data, &mut models);
        assert!(data.get_modal_flagged(), "{country}");
        assert_eq!(data.get_modal_country(), expected, "{country}");
        assert_eq!(data.get_modal_flag(), "🇨🇳", "{country}");
    }
}

#[test]
fn node_names_reach_all_views_without_rewriting_prefixes_or_emoji() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Proxies);
    let group_name = "🚀 策略组 ❤️";
    app.group_expansion.insert(group_name.into(), true);
    let nodes = [
        "🇺🇸 美国 01",
        "日本 01",
        "🇩🇪 德国 01",
        "🇭🇰 香港 01",
        "澳门 01",
        "TW-台湾 01",
        "DIRECT",
        "🚀 🇯🇵 日本 02",
        "  😀 US-美国 02 ❤️",
        "👩🏽‍💻 工作线路",
        "🇽🇽 原始名称",
        "🇩🇪",
    ];
    app.snapshot.proxies = serde_json::from_value(serde_json::json!({"proxies": {
        "🚀 策略组 ❤️": {"type":"Selector", "now":nodes[0], "all":nodes}
    }}))
    .unwrap();
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    for name in nodes {
        app.snapshot.active_node = Some(name.into());
        app.snapshot
            .proxies
            .proxies
            .get_mut(group_name)
            .unwrap()
            .now = name.into();
        app.present_slint(&data, &mut models);
        assert_eq!(data.get_node(), name);
        let group = data.get_groups().row_data(0).unwrap();
        assert_eq!(group.id, group_name);
        assert_eq!(group.title, group_name);
        assert_eq!(group.current, name);
        let node = group
            .nodes
            .iter()
            .flat_map(|pair| [pair.left, pair.right])
            .find(|node| node.name == name)
            .unwrap();
        assert_eq!(node.group, group_name);
        assert_eq!(node.name, name);
        assert!(node.selected, "{name}");
        assert_eq!(app.snapshot.active_node.as_deref(), Some(name));
    }
}

#[test]
fn claude_report_rows_keep_titles_and_labeled_explanations() {
    use peko::claude_check::{Environment, Group, Report, Route, Signal};

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Claude);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut report = Report::new(Environment::Core, "fixture");
    let mut signal = Signal::unknown(Group::Dns, "temporary", "DNS fixture", "未取得结果");
    signal.title = " ".into();
    signal.value.clear();
    signal.advice = "稍后重新检测".into();
    report.signals.push(signal);
    report.routes.push(Route {
        chain: "节点 A".into(),
        rule: "DOMAIN".into(),
        time: "2026-11-12T08:00:00Z".into(),
        outcome: " ".into(),
        ..Default::default()
    });
    report.routes.push(Route {
        host: "direct.example".into(),
        chain: "DIRECT".into(),
        outcome: "内核已选路".into(),
        ..Default::default()
    });
    app.claude.reports[0] = Some(report);
    app.present_slint(&data, &mut models);
    let rows = data.get_claude_results();
    assert_eq!(rows.iter().filter(|row| row.tone == 0).count(), 5);
    let route = rows.iter().find(|row| row.title == "连接检查").unwrap();
    assert_eq!(route.title, "连接检查");
    assert_eq!(route.value, "仅记录选路");
    assert!(route.detail.contains("线路：节点 A"));
    assert!(route.detail.contains("时间：2026-11-12T08:00:00Z"));
    assert_eq!(route.source, "内核连接记录");
    let direct = rows
        .iter()
        .find(|row| row.title == "direct.example")
        .unwrap();
    assert_eq!(direct.value, "异常线路 · 内核已选路");
    assert_eq!(direct.tone, 3);
    let signal = rows
        .iter()
        .find(|row| row.title == "DNS 地区" && row.tone != 0)
        .unwrap();
    assert_eq!(signal.title, "DNS 地区");
    assert_eq!(signal.value, "未确认");
    assert_eq!(signal.detail, "说明：未取得结果\n建议：稍后重新检测");
}

#[test]
fn english_claude_report_keeps_original_keys_and_evidence() {
    use peko::claude_check::{Environment, Evidence, Group, Report, Route, Signal};

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Claude);
    app.presentation_language = Language::English;
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join(".claude");
    let settings = config.join("settings.json");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(&settings, r#"{"env":{"NO_PROXY":"claude.ai"}}"#).unwrap();
    let audit = peko::claude_check::audit::scan(
        peko::claude_check::audit::Inputs {
            home: home.path().to_owned(),
            config,
            current: None,
            managed: Vec::new(),
            mixed_port: 7890,
        },
        &Default::default(),
    );
    app.claude.audit = Some(audit);
    let original_audit = serde_json::to_value(&app.claude.audit).unwrap();
    let mut report = Report::new(Environment::Core, "fixture");
    report.signals.push(Signal::new(
        Group::Quality,
        "出口 IP 质量 · 203.0.113.12",
        "机房或托管网络：是 · 2 项待确认",
        "IPQuery、IPLogs",
        Evidence::Inferred,
        "已标记\n机房或托管网络：IPQuery 是、IPLogs 否",
    ));
    report.routes = ["api.anthropic.com", "claude.ai"]
        .into_iter()
        .map(|host| Route {
            host: host.into(),
            chain: "Node A".into(),
            rule: "DOMAIN".into(),
            ..Default::default()
        })
        .collect();
    let original = serde_json::to_value(&report).unwrap();
    app.claude.reports[0] = Some(report);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let rows = data.get_claude_results();
    let quality = rows
        .iter()
        .find(|row| row.title == "Exit IP quality · 203.0.113.12")
        .unwrap();
    assert_eq!(quality.id, "出口与 IP 属性");
    assert_eq!(quality.value, "Datacenter or hosting: Yes · 2 unconfirmed");
    assert!(quality.detail.contains("IPQuery: Yes, IPLogs: No"));
    let routes = rows
        .iter()
        .find(|row| row.title == "Claude domain routes")
        .unwrap();
    assert_eq!(routes.id, "Claude 连接与选路");
    assert_eq!(routes.value, "2 domains · Route recorded");
    assert!(routes.detail.contains("api.anthropic.com"));
    assert!(routes.detail.contains("claude.ai"));
    let proxy_bypass = rows.iter().find(|row| row.title == "NO_PROXY").unwrap();
    assert_eq!(
        proxy_bypass.value,
        "Matches Claude domains or all addresses"
    );
    assert_eq!(std::path::Path::new(proxy_bypass.source.as_str()), settings);
    assert!(proxy_bypass.detail.starts_with("Details: Claude requests"));
    assert!(proxy_bypass.detail.contains("\nAdvice: Remove unintended"));
    assert_eq!(
        original_audit["findings"][0]["value"],
        "包含 Claude 域名或全部地址"
    );
    assert_eq!(
        serde_json::to_value(&app.claude.audit).unwrap(),
        original_audit
    );
    assert_eq!(
        serde_json::to_value(app.claude.reports[0].as_ref().unwrap()).unwrap(),
        original
    );
    app.settings.language = LanguagePreference::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert!(
        data.get_claude_results()
            .iter()
            .any(|row| row.title == "Claude domain routes")
    );
}

#[test]
fn claude_route_section_keeps_each_domain_and_failure() {
    use peko::claude_check::{Environment, Evidence, Group, Report, Route, Signal};

    let preview = std::env::var_os("COR_CLAUDE_REPORT_PREVIEW");
    ui_testing::initialize(1100, if preview.is_some() { 1200 } else { 1000 });
    let mut app = fixture(Page::Claude);
    let mut report = Report::new(Environment::Core, "fixture");
    report.routes = ["api.anthropic.com", "claude.ai", "claude.com"]
        .into_iter()
        .map(|host| Route {
            host: host.into(),
            rule: "DOMAIN".into(),
            chain: "演示节点".into(),
            time: "08:00".into(),
            ..Default::default()
        })
        .collect();
    report.routes.push(Route {
        host: "failed.example".into(),
        outcome: "连接失败".into(),
        ..Default::default()
    });
    report.signals.push(Signal::new(
        Group::Quality,
        "出口 IP 质量 · 203.0.113.12",
        "机房或托管网络来源不一致 · 2 项待确认 · 1 个来源查询未完成",
        "IPQuery、IPLogs、Layer3 Intel",
        Evidence::Inferred,
        "来源不一致\n机房或托管网络：IPQuery 是、IPLogs 否\n\n已有结果未标记\nVPN 地址：IPQuery 否、IPLogs 否\n\n尚未确认\n爬虫地址：未提供\n\n查询未完成\nLayer3 Intel：请求超时",
    ));
    for (group, title, value) in [
        (Group::Exit, "Claude 出口", "美国 · 203.0.113.12"),
        (Group::Dns, "递归 DNS", "美国"),
        (Group::Connectivity, "Claude 连通性", "连接成功"),
    ] {
        report.signals.push(Signal::new(
            group,
            title,
            value,
            "演示数据",
            Evidence::Measured,
            "仅用于报告预览",
        ));
    }
    app.claude.reports[0] = Some(report);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_claude_normal(), "3");
    assert_eq!(data.get_claude_risk(), "1");
    assert_eq!(data.get_claude_clues(), "4");
    let rows = data.get_claude_results();
    let header = rows
        .iter()
        .find(|row| row.tone == 0 && row.title == "Claude 连接与选路")
        .unwrap();
    assert_eq!(header.detail, "1 项需关注");
    assert!(header.value.contains("failed.example"));
    assert!(header.value.contains("3 个域名 · 仅记录选路"));
    let grouped = rows
        .iter()
        .find(|row| row.title == "Claude 域名选路" && row.tone == 2)
        .unwrap();
    assert_eq!(grouped.value, "3 个域名 · 仅记录选路");
    for expected in [
        "api.anthropic.com",
        "claude.ai",
        "claude.com",
        "规则：DOMAIN",
        "线路：演示节点",
        "时间：08:00",
    ] {
        assert!(grouped.detail.contains(expected), "{expected}");
    }
    assert!(
        rows.iter()
            .any(|row| row.title == "failed.example" && row.tone == 3)
    );
    assert_eq!(
        rows.iter()
            .find(|row| row.title == "出口与 IP 属性" && row.tone == 0)
            .unwrap()
            .detail,
        "1 项来源不一致"
    );
    if preview.is_some() {
        let report = app.claude.reports[0].as_mut().unwrap();
        for signal in &mut report.signals {
            match signal.group {
                Group::Quality => {
                    signal.value = "机房或托管网络：是 · 2 项待确认 · 1 个来源查询未完成".into();
                    signal.detail = "已标记\n机房或托管网络：IPQuery 是、IPLogs 否\n\n尚未确认\n爬虫地址：未提供\n\n查询未完成\nLayer3 Intel：请求超时".into();
                }
                Group::Exit | Group::Dns => {
                    signal.title = if signal.group == Group::Exit {
                        "Claude 网页实际出口"
                    } else {
                        "实际递归 DNS"
                    }
                    .into();
                    signal.value = "203.0.113.12 · 美国".into();
                    signal.ip = "203.0.113.12".into();
                    signal.country = "US".into();
                }
                Group::Connectivity => {
                    signal.title = "claude.ai 连通性".into();
                    signal.value = "响应 3/3 · 中位 42 ms · HTTP 200".into();
                }
                _ => {}
            }
        }
        let mut guard = Report::new(Environment::Desktop, "演示数据");
        let route = Route {
            host: "api.anthropic.com".into(),
            chain: "DIRECT".into(),
            outcome: "异常连接已关闭".into(),
            ..Default::default()
        };
        let snapshot = peko::claude_check::guard::Snapshot {
            total: 8,
            blocked: 1,
            connected: true,
            routes: [route.clone()].into(),
            ..Default::default()
        };
        guard
            .signals
            .push(peko::claude_check::guard::report_signal(&snapshot));
        guard.routes.push(route);
        app.claude.reports[2] = Some(guard);
        app.claude.reports[0]
            .as_mut()
            .unwrap()
            .signals
            .push(Signal::new(
                Group::Browser,
                "语言偏好",
                "zh-CN、en-US",
                "演示数据",
                Evidence::Measured,
                "按浏览器返回的优先顺序排列。",
            ));
        app.present_slint(&data, &mut models);
    }
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 250);
    let capture = |stage: &str| {
        if let Some(prefix) = &preview {
            let image = window.window().take_snapshot().unwrap();
            let size = window.window().size();
            let mut bytes = format!("P6\n{} {}\n255\n", size.width, size.height).into_bytes();
            for pixel in image.as_bytes().as_chunks::<4>().0 {
                bytes.extend_from_slice(&pixel[..3]);
            }
            std::fs::write(format!("{}-{stage}.ppm", prefix.to_string_lossy()), bytes).unwrap();
        }
    };
    capture("overview");
    if preview.is_some() {
        app.presentation_language = Language::English;
        slint::select_bundled_translation("en").unwrap();
        app.present_slint(&data, &mut models);
        motion_frame(&window, 50);
        capture("english");
        app.presentation_language = Language::SimplifiedChinese;
        slint::select_bundled_translation("").unwrap();
        app.present_slint(&data, &mut models);
        window
            .window()
            .set_size(slint::PhysicalSize::new(1100, 2200));
        motion_frame(&window, 50);
    }
    click_target(&window, "claude-block:Claude 连接与选路");
    motion_frame(&window, 50);
    assert_eq!(
        events.borrow().last(),
        Some(&(Intent::ClaudeFilter, "Claude 连接与选路".into(), "".into()))
    );
    let _ = app.claude_event(claude_view::Event::ResultsFilter(Some(1)));
    app.present_slint(&data, &mut models);
    motion_frame(&window, 50);
    let routes = data.get_claude_results();
    let grouped_index = routes
        .iter()
        .position(|row| row.title == "Claude 域名选路")
        .unwrap();
    assert!(
        routes
            .iter()
            .any(|row| row.title == "failed.example" && row.tone == 3)
    );
    let grouped_key = format!("claude-result:{grouped_index}");
    let grouped_height = target_bounds(&grouped_key)[3];
    click_target(&window, &format!("claude-result-detail:{grouped_index}"));
    motion_frame(&window, 50);
    assert!(target_bounds(&grouped_key)[3] > grouped_height);
    capture("details");
    let _ = app.claude_event(claude_view::Event::ResultsFilter(Some(2)));
    app.present_slint(&data, &mut models);
    let exit = data.get_claude_results();
    assert!(
        exit.iter()
            .any(|row| row.detail.contains("IPQuery 是、IPLogs 否"))
    );
    assert!(!exit.iter().any(|row| row.title == "failed.example"));
    window.hide().unwrap();
}

#[test]
fn claude_guard_block_keeps_status_and_interceptions_together() {
    use peko::claude_check::{Environment, Evidence, Report, Route, guard};

    ui_testing::initialize(1100, 1000);
    let mut app = fixture(Page::Claude);
    let mut report = Report::new(Environment::Core, "fixture");
    report.routes = ["api.anthropic.com", "claude.ai"]
        .into_iter()
        .map(|host| Route {
            host: host.into(),
            chain: "演示节点".into(),
            ..Default::default()
        })
        .collect();
    report.routes.push(Route {
        host: "observed.example".into(),
        chain: "DIRECT".into(),
        outcome: "内核已选路".into(),
        ..Default::default()
    });
    app.claude.reports[0] = Some(report);
    let mut snapshot = guard::Snapshot {
        total: 8,
        blocked: 1,
        alerts: 2,
        connected: true,
        error: "异常连接关闭失败".into(),
        routes: vec![
            Route {
                host: "closed.example".into(),
                chain: "DIRECT".into(),
                outcome: "异常连接已关闭".into(),
                ..Default::default()
            },
            Route {
                host: "failed.example".into(),
                chain: "DIRECT".into(),
                outcome: "异常连接关闭失败".into(),
                ..Default::default()
            },
        ]
        .into(),
        ..Default::default()
    };
    app.claude.guard_report(&snapshot);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_claude_guard().as_str(),
        "后台实时保护中 · 已关闭 1 条异常连接"
    );
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_claude_guard().as_str(),
        "Live protection active · 1 abnormal connections closed"
    );
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    let rows = data.get_claude_results();
    let guard_header = rows
        .iter()
        .find(|row| row.tone == 0 && row.title == guard::REPORT_SECTION)
        .unwrap();
    assert_eq!(guard_header.block_items, 3);
    assert!(guard_header.value.contains("异常连接关闭失败"));
    assert!(guard_header.value.contains("已关闭 1 条异常连接"));
    for (host, outcome) in [
        ("closed.example", "异常连接已关闭"),
        ("failed.example", "异常连接关闭失败"),
    ] {
        let row = rows.iter().find(|row| row.title == host).unwrap();
        assert_eq!(row.id, guard::REPORT_SECTION);
        assert_eq!(row.value, outcome);
        assert_eq!(row.source, "实时拦截 · 内核连接记录");
        assert_eq!(row.tone, 3);
    }
    let observed = rows
        .iter()
        .find(|row| row.title == "observed.example")
        .unwrap();
    assert_eq!(observed.id, "Claude 连接与选路");
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 250);
    let _ = app.claude_event(claude_view::Event::ResultsFilter(Some(0)));
    app.present_slint(&data, &mut models);
    motion_frame(&window, 50);
    let signal_index = data
        .get_claude_results()
        .iter()
        .position(|row| row.title == guard::REPORT_SECTION)
        .unwrap();
    let item_key = format!("claude-result:{signal_index}");
    let collapsed_height = target_bounds(&item_key)[3];
    click_target(&window, &format!("claude-result-detail:{signal_index}"));
    motion_frame(&window, 50);
    assert!(target_bounds(&item_key)[3] > collapsed_height);
    snapshot.total += 1;
    app.claude.guard_report(&snapshot);
    app.present_slint(&data, &mut models);
    motion_frame(&window, 50);
    assert!(
        target_bounds(&item_key)[3] > collapsed_height,
        "refreshing live protection counts closed the expanded explanation"
    );
    app.claude.clear_guard();
    let _ = app.claude_event(claude_view::Event::ResultsFilter(None));
    app.present_slint(&data, &mut models);
    let rows = data.get_claude_results();
    let guard_header = rows
        .iter()
        .find(|row| row.tone == 0 && row.title == guard::REPORT_SECTION)
        .unwrap();
    assert!(guard_header.value.contains("上次保护记录"));
    assert!(rows.iter().any(|row| row.title == "closed.example"));
    let signal = app.claude.reports[2]
        .as_ref()
        .unwrap()
        .signals
        .iter()
        .find(|signal| signal.title == guard::REPORT_SECTION)
        .unwrap();
    assert_eq!(signal.evidence, Evidence::Unknown);
    window.hide().unwrap();
}

#[test]
fn claude_summary_keeps_quality_disagreements_visible_with_many_risks() {
    use peko::claude_check::{Environment, Evidence, Group, Report, Signal};

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Claude);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut report = Report::new(Environment::Core, "fixture");
    report.signals.extend((1..=7).map(|index| {
        let mut signal = Signal::new(
            Group::Dns,
            &format!("DNS 风险 {index}"),
            "解析器地区不同",
            "DNS fixture",
            Evidence::Measured,
            "",
        );
        signal.risk = true;
        signal
    }));
    report.signals.push(Signal::new(
        Group::Quality,
        "出口 IP 质量",
        "机房或托管网络来源不一致",
        "IPQuery、IPLogs",
        Evidence::Inferred,
        "IPQuery 是、IPLogs 否",
    ));
    app.claude.reports[0] = Some(report);
    app.present_slint(&data, &mut models);

    let rows = data.get_claude_results();
    assert_eq!(rows.iter().filter(|row| row.tone == 0).count(), 5);
    assert_eq!(data.get_claude_risk(), "7");
    assert_eq!(data.get_claude_clues(), "1");
    let disagreement = rows
        .iter()
        .find(|row| row.tone == 2 && row.value.contains("来源不一致"))
        .expect("the overview includes the source disagreement");
    assert_eq!(disagreement.tone, 2);
    assert_eq!(disagreement.source, "IPQuery、IPLogs");
    assert!(disagreement.detail.contains("IPQuery 是、IPLogs 否"));

    let report = app.claude.reports[0].as_mut().unwrap();
    report.signals.extend((2..=7).map(|index| {
        Signal::new(
            Group::Quality,
            &format!("出口 IP 质量 {index}"),
            "机房或托管网络来源不一致",
            "IPQuery、IPLogs",
            Evidence::Inferred,
            "",
        )
    }));
    app.present_slint(&data, &mut models);
    let rows = data.get_claude_results();
    assert_eq!(rows.iter().filter(|row| row.tone == 0).count(), 5);
    assert!(
        rows.iter().any(|row| row.tone == 0 && row.delay_tone == 3),
        "the overview also includes risks when many sources disagree"
    );
    assert!(
        rows.iter()
            .any(|row| row.tone == 0 && row.value.contains("来源不一致"))
    );
}

#[test]
fn recursive_dns_flags_follow_the_country_without_changing_risk_or_other_signals() {
    use peko::claude_check::{Environment, Evidence, Group, Report, Signal};

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Claude);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    for (code, label, emoji) in [
        ("DE", "德国", "🇩🇪"),
        ("US", "美国", "🇺🇸"),
        ("JP", "日本", "🇯🇵"),
        ("HK", "香港", "🇨🇳"),
        ("MO", "澳门", "🇨🇳"),
        ("TW", "台湾", "🇨🇳"),
        ("", "", ""),
        ("ZZ", "", ""),
    ] {
        let mut report = Report::new(Environment::Core, "fixture");
        let mut dns = Signal::new(
            Group::Dns,
            "实际递归 DNS",
            "original observation",
            "fixture",
            Evidence::Measured,
            "country evidence",
        );
        dns.country = code.into();
        dns.ip = "2001:db8:1234:5678:abcd:ef01:2345:6789".into();
        dns.risk = true;
        report.signals.push(dns);
        let mut other = Signal::new(
            Group::Exit,
            "出口",
            "unchanged exit",
            "fixture",
            Evidence::Measured,
            "",
        );
        other.country = "DE".into();
        other.ip = "203.0.113.2".into();
        report.signals.push(other);
        app.claude.reports[0] = Some(report);
        app.present_slint(&data, &mut models);
        let rows = data.get_claude_results();
        let dns = rows
            .iter()
            .find(|row| row.title == "实际递归 DNS" && row.tone != 0)
            .unwrap();
        assert_eq!(dns.country, label, "{code}");
        assert_eq!(dns.flagged, !emoji.is_empty(), "{code}");
        assert_eq!(dns.flag, emoji, "{code}");
        assert_eq!(dns.tone, 3, "{code}");
        assert_eq!(
            dns.value,
            if label.is_empty() {
                "original observation"
            } else {
                "2001:db8:1234:5678:abcd:ef01:2345:6789"
            },
            "{code}"
        );
        let exit = rows
            .iter()
            .find(|row| row.title == "出口" && row.tone != 0)
            .unwrap();
        assert!(exit.country.is_empty());
        assert!(!exit.flagged);
        assert_eq!(exit.value, "unchanged exit");
    }
}

#[test]
fn profile_and_rule_source_popups_preserve_ids_and_filters() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Rules);
    app.busy = true;
    app.profiles.push(Profile {
        age_secret_key: None,
        builtin: false,
        id: "second".into(),
        name: "Second subscription".into(),
        source: String::new(),
        updated: 0,
        usage: None,
    });
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "rule-profile");
    let _ = window.window().take_snapshot().unwrap();
    click_popup_target(&window, "rule-profile", "option:rule-profile/1");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::RuleProfile, "second".into(), "".into())]
    );
    let event = events.borrow_mut().pop().unwrap();
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    assert!(matches!(app.queued_actions.pop_back(), Some(Action::LoadRules(id)) if id == "second"));
    click_target(&window, "rule-source");
    let _ = window.window().take_snapshot().unwrap();
    click_popup_target(&window, "rule-source", "option:rule-source/1");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::RuleFilter, "1".into(), "".into())]
    );
    let event = events.borrow_mut().pop().unwrap();
    let _ = app.ui_intent(event.0, &event.1, &event.2);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_rule_source(), "自定义");
    window.hide().unwrap();
}

#[test]
fn ip_category_status_and_region_popups_drive_report_filters() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Websites);
    app.site_show_results = true;
    let window = AppWindow::new().unwrap();
    slint::select_bundled_translation("en").unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    let category = data.get_site_category_options().row_data(1).unwrap();
    let status = data.get_site_status_options().row_data(3).unwrap();
    for (key, index, intent, value) in [
        ("site-category", 1, Intent::SiteCategory, category),
        ("site-status", 3, Intent::SiteStatus, status),
        ("site-region", 1, Intent::SiteRegion, "未识别地区".into()),
    ] {
        click_target(&window, key);
        let _ = window.window().take_snapshot().unwrap();
        click_popup_target(&window, key, &format!("option:{key}/{index}"));
        assert_eq!(
            events.borrow().as_slice(),
            &[(intent, value.clone(), "".into())]
        );
        let event = events.borrow_mut().pop().unwrap();
        let _ = app.ui_intent(event.0, &event.1, &event.2);
        app.present_slint(&data, &mut models);
        let _ = window.window().take_snapshot().unwrap();
        let selected = match intent {
            Intent::SiteCategory => data.get_site_category(),
            Intent::SiteStatus => data.get_site_status(),
            _ => data.get_site_region(),
        };
        assert_eq!(selected, value);
    }
    window.hide().unwrap();
    slint::select_bundled_translation("").unwrap();
}

#[test]
fn client_log_rows_follow_language_and_search_without_changing_source_logs() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Logs);
    app.snapshot.logs = vec!["[客户端] 配置已导入/更新".into(), "[内核] 外部原文".into()];
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_logs().row_data(0).unwrap().message,
        "[内核] 外部原文"
    );
    assert!(data.get_logs().row_data(0).unwrap().original.is_empty());
    assert_eq!(
        data.get_logs().row_data(1).unwrap().message,
        "[Client] Configuration imported or updated"
    );
    assert_eq!(
        data.get_logs().row_data(1).unwrap().original,
        "[客户端] 配置已导入/更新"
    );
    app.query = "configuration".into();
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_logs().row_count(), 1);
    assert_eq!(
        data.get_logs().row_data(0).unwrap().message,
        "[Client] Configuration imported or updated"
    );
    app.query.clear();
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_logs().row_data(1).unwrap().message,
        "[客户端] 配置已导入/更新"
    );
    assert_eq!(app.snapshot.logs[0].as_ref(), "[客户端] 配置已导入/更新");
    assert_eq!(app.snapshot.logs[1].as_ref(), "[内核] 外部原文");
    let raw =
        "[客户端] 操作失败：订阅定时下载失败，已保留原配置与运行状态：订阅下载超时: provider 原文";
    app.snapshot.logs = vec![raw.into()];
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    let row = data.get_logs().row_data(0).unwrap();
    assert_eq!(
        row.message,
        "[Client] Operation failed: Scheduled subscription download failed. Configuration and running state retained: Subscription download timed out: provider 原文"
    );
    assert_eq!(row.original, raw);
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_logs().row_data(0).unwrap().message, raw);
    assert_eq!(app.snapshot.logs[0].as_ref(), raw);
}

#[test]
fn open_client_log_detail_tracks_language_and_keeps_its_original_record() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Logs);
    let raw = "[客户端] 配置已导入/更新";
    let english = "[Client] Configuration imported or updated";
    app.snapshot.logs = vec![raw.into()];
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    click_target(&window, &format!("copy-log:{english}"));
    assert_eq!(
        events.borrow().last(),
        Some(&(Intent::Copy, english.into(), "".into()))
    );
    events.borrow_mut().clear();
    click_target(&window, &format!("log:{english}"));
    assert_eq!(
        events.borrow().last(),
        Some(&(Intent::LogDetail, raw.into(), "".into()))
    );
    let _ = app.ui_intent(Intent::LogDetail, raw, "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal_description(), english);
    assert_eq!(data.get_modal_copy(), english);
    app.snapshot.logs.clear();
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal_description(), raw);
    assert_eq!(data.get_modal_copy(), raw);
    assert_eq!(app.log_detail.as_deref(), Some(raw));
    window.hide().unwrap();
}

#[test]
fn log_row_actions_reject_a_different_record_after_language_refresh() {
    use slint::platform::{PointerEventButton, WindowEvent};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Logs);
    let raw = "[客户端] 配置已导入/更新";
    let english = "[Client] Configuration imported or updated";
    let core = "[内核] configuration remains unchanged";
    app.snapshot.logs = vec![core.into(), raw.into()];
    app.query = "configuration".into();
    let events = pointer_events(&window);
    window.show().unwrap();

    for key in [format!("log:{english}"), format!("copy-log:{english}")] {
        app.presentation_language = Language::English;
        app.present_slint(&data, &mut models);
        motion_frame(&window, 0);
        assert_eq!(data.get_logs().row_count(), 2);
        let bounds = target_bounds(&key);
        let position =
            slint::LogicalPosition::new(bounds[0] + bounds[2] / 2., bounds[1] + bounds[3] / 2.);
        window
            .window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        window.window().dispatch_event(WindowEvent::PointerPressed {
            position,
            button: PointerEventButton::Left,
        });
        app.presentation_language = Language::SimplifiedChinese;
        app.present_slint(&data, &mut models);
        motion_frame(&window, 0);
        assert_eq!(data.get_logs().row_count(), 1);
        assert_eq!(data.get_logs().row_data(0).unwrap().message, core);
        window
            .window()
            .dispatch_event(WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            });
        assert!(events.borrow().is_empty(), "stale action from {key}");
    }
    click_target(&window, &format!("log:{core}"));
    assert_eq!(
        events.borrow_mut().drain(..).collect::<Vec<_>>(),
        [(Intent::LogDetail, core.into(), "".into())]
    );

    app.query.clear();
    app.snapshot.logs = vec![raw.into()];
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    motion_frame(&window, 0);
    let bounds = target_bounds(&format!("log:{english}"));
    let position =
        slint::LogicalPosition::new(bounds[0] + bounds[2] / 2., bounds[1] + bounds[3] / 2.);
    window
        .window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    window.window().dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    motion_frame(&window, 0);
    window
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position,
            button: PointerEventButton::Left,
        });
    assert_eq!(
        events.borrow_mut().drain(..).collect::<Vec<_>>(),
        [(Intent::LogDetail, raw.into(), "".into())]
    );
    window.hide().unwrap();
}

#[test]
fn log_rows_open_full_text_copy_without_opening_and_filter_by_source_level() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Logs);
    let long = format!("[warning] DNS timeout {}", "long.example.test ".repeat(80));
    app.snapshot.logs = vec![
        "[info] error counter reset".into(),
        long.clone().into(),
        "[error] failed".into(),
    ];
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_logs().row_data(2).unwrap().level, "INFO");
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "copy-log:[error] failed");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::Copy, "[error] failed".into(), "".into())]
    );
    events.borrow_mut().clear();
    click_target(&window, &format!("log:{long}"));
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::LogDetail, long.clone().into(), "".into())]
    );
    let _ = app.ui_intent(Intent::LogDetail, &long, "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 13);
    assert_eq!(data.get_modal_description(), long.as_str());
    assert_eq!(data.get_modal_copy(), long.as_str());
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 0);
    events.borrow_mut().clear();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "log-level");
    let _ = window.window().take_snapshot().unwrap();
    click_popup_target(&window, "log-level", "option:log-level/4");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::LogLevel, "WARN".into(), "".into())]
    );
    let _ = app.ui_intent(Intent::Query, "timeout", "");
    app.list_offset = 120;
    let _ = app.ui_intent(Intent::LogLevel, "WARN", "");
    app.present_slint(&data, &mut models);
    assert_eq!(app.list_offset, 0);
    assert_eq!(data.get_logs().row_count(), 1);
    assert_eq!(data.get_logs().row_data(0).unwrap().message, long.as_str());
    events.borrow_mut().clear();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "button:导出诊断");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::ExportDiagnostics, "".into(), "".into())]
    );
    window.hide().unwrap();
}

#[test]
fn a_new_log_detail_resets_the_previous_dialog_scroll_and_shows_what_it_copies() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Logs);
    let window = AppWindow::new().unwrap();
    window.global::<peko_client_ui::Motion>().set_enabled(false);
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let short = "[info] short diagnostic fixture";
    let _ = app.ui_intent(Intent::LogDetail, short, "");
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let reference = motion_frame(&window, 0);
    let long = format!("[warning] {}", "long.example.test ".repeat(600));
    let _ = app.ui_intent(Intent::LogDetail, &long, "");
    app.present_slint(&data, &mut models);
    motion_frame(&window, 0);
    data.set_scroll_dialog(-1000.);
    motion_frame(&window, 0);
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    app.present_slint(&data, &mut models);
    motion_frame(&window, 0);
    let _ = app.ui_intent(Intent::LogDetail, short, "");
    app.present_slint(&data, &mut models);
    let reopened = motion_frame(&window, 0);
    assert_eq!(data.get_scroll_dialog(), 0.);
    assert_eq!(
        reference, reopened,
        "the short log must remain visibly identical to a fresh detail"
    );
    click_target(&window, "dialog-copy");
    assert_eq!(
        events.borrow().last(),
        Some(&(Intent::Copy, short.into(), "".into()))
    );
    window.hide().unwrap();
}

#[test]
fn list_navigation_resets_scroll_but_background_refresh_preserves_reading_position() {
    use peko_client_ui::LogItem;
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Logs);
    let window = AppWindow::new().unwrap();
    window.global::<peko_client_ui::Motion>().set_enabled(false);
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let row = LogItem {
        level: "INFO".into(),
        message: "fixture log".into(),
        ..Default::default()
    };
    let rows = std::rc::Rc::new(slint::VecModel::from(vec![row.clone(); 60]));
    data.set_logs(rows.clone().into());
    window.show().unwrap();
    motion_frame(&window, 0);
    for change in 0..3 {
        data.set_scroll_logs(-200.);
        motion_frame(&window, 0);
        assert_eq!(data.get_scroll_logs(), -200.);
        rows.set_row_data(
            0,
            LogItem {
                message: "refreshed log".into(),
                ..row.clone()
            },
        );
        motion_frame(&window, 0);
        assert_eq!(
            data.get_scroll_logs(),
            -200.,
            "polling must not jump to the top"
        );
        match change {
            0 => data.set_page_offset(60),
            1 => data.set_query("fixture".into()),
            _ => data.set_log_level("WARN".into()),
        }
        motion_frame(&window, 0);
        assert_eq!(data.get_scroll_logs(), 0.);
    }
    data.set_scroll_logs(-1000.);
    motion_frame(&window, 0);
    rows.set_vec(vec![row]);
    motion_frame(&window, 0);
    assert_eq!(
        data.get_scroll_logs(),
        0.,
        "a shorter list must remain visible"
    );
    window.hide().unwrap();
}

#[test]
fn claude_risk_pages_return_to_results_and_category_changes_reset_the_page() {
    use peko_client_ui::ReportItem;
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Claude);
    let window = AppWindow::new().unwrap();
    window.global::<peko_client_ui::Motion>().set_enabled(false);
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    data.set_claude_filter(1);
    data.set_claude_next(true);
    data.set_claude_results(
        std::rc::Rc::new(slint::VecModel::from(vec![
            ReportItem {
                title: "Fixture risk".into(),
                value: "Risk details".into(),
                detail: "Detailed diagnostic evidence".into(),
                tone: 3,
                ..Default::default()
            };
            30
        ]))
        .into(),
    );
    let events = pointer_events(&window);
    window.show().unwrap();
    motion_frame(&window, 0);
    data.set_scroll_claude(-10_000.);
    motion_frame(&window, 0);
    let start = data.get_scroll_claude();
    assert!(start < -300.);
    click_target(&window, "claude-results-next");
    assert_eq!(
        events.borrow().last(),
        Some(&(Intent::ClaudePage, "1".into(), "".into()))
    );
    let results = data.get_scroll_claude();
    assert!((start..0.).contains(&results));
    data.set_claude_result_page(1);
    motion_frame(&window, 0);
    assert_eq!(data.get_scroll_claude(), results);
    data.set_scroll_claude(-300.);
    motion_frame(&window, 0);
    data.set_claude_filter(2);
    motion_frame(&window, 0);
    assert_eq!(data.get_scroll_claude(), 0.);
    window.hide().unwrap();
}

fn motion_frame(window: &AppWindow, milliseconds: u64) -> Vec<u8> {
    // Evaluate newly retargeted properties before moving the test clock.
    slint::platform::update_timers_and_animations();
    let _ = window.window().take_snapshot().unwrap();
    ui_testing::advance(milliseconds);
    window.window().take_snapshot().unwrap().as_bytes().to_vec()
}

#[test]
fn motion_overlays_reverse_on_reopen_release_content_and_leave_no_idle_clock() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let motion = window.global::<peko_client_ui::Motion>();
    motion.set_enabled(true);
    data.set_dark(true);
    window.show().unwrap();
    let initial = motion_frame(&window, 0);
    // Saved dark appearance is already present in the first rendered frame.
    let canvas = (690 * 950 + 940) * 4;
    // `content-area` paints `Theme.content-fill` (#000000 in dark mode).
    assert_eq!(&initial[canvas..canvas + 3], &[0, 0, 0]);
    motion_frame(&window, 250);
    assert!(
        motion.get_initialized(),
        "startup must enable the motion scope"
    );
    assert!(motion.get_enabled());
    assert!(!window.window().has_active_animations());

    for _ in 0..3 {
        data.set_modal_title("确认操作".into());
        data.set_modal_description("用于验证真实弹窗的退出与重新打开。".into());
        data.set_modal(1);
        motion_frame(&window, 2);
        assert!(window.get_modal_mounted());
        motion_frame(&window, 250);
        data.set_modal(0);
        motion_frame(&window, 30);
        assert!(
            window.get_modal_mounted(),
            "closing content must survive the fade"
        );
        data.set_modal(1);
        motion_frame(&window, 250);
        assert!(
            window.get_modal_mounted(),
            "reopen must cancel the old disposal timer"
        );
        data.set_modal(0);
        motion_frame(&window, 250);
        assert!(
            !window.get_modal_mounted(),
            "closed content must be released"
        );
    }

    data.set_notice("配置已更新".into());
    data.set_notice_revision(1);
    motion_frame(&window, 2);
    motion_frame(&window, 250);
    assert!(window.get_notice_mounted());
    data.set_notice("".into());
    motion_frame(&window, 30);
    assert!(window.get_notice_mounted());
    data.set_notice("新通知".into());
    data.set_notice_revision(2);
    motion_frame(&window, 250);
    assert!(window.get_notice_mounted());
    data.set_notice("".into());
    motion_frame(&window, 250);
    assert!(!window.get_notice_mounted());
    motion_frame(&window, 1200);
    assert!(!window.window().has_active_animations());
    assert!(
        slint::platform::duration_until_next_timer_update().is_none(),
        "one-shot motion timers must stop instead of ticking forever"
    );
    window.hide().unwrap();
}

#[test]
fn motion_does_not_delay_connection_sort_arrow_or_third_click_reset() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Connections);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.global::<peko_client_ui::Motion>().set_enabled(true);
    window.show().unwrap();
    motion_frame(&window, 250);
    let before = motion_frame(&window, 0);
    for click in 0..3 {
        rapid_target(&window, "connection-sort:download-rate");
        let (intent, a, b) = events.borrow_mut().pop().unwrap();
        assert_eq!(intent, Intent::ConnectionSort);
        let _ = app.ui_intent(intent, &a, &b);
        app.present_slint(&data, &mut models);
        let immediately = motion_frame(&window, 0);
        let header = |pixels: &[u8]| {
            let bounds = target_bounds("connection-sort:download-rate");
            let left = bounds[0].round() as usize * 4;
            let right = (bounds[0] + bounds[2]).round() as usize * 4;
            pixels
                .as_chunks::<{ 950 * 4 }>()
                .0
                .iter()
                .skip(bounds[1].round() as usize)
                .take(bounds[3].round() as usize)
                .flat_map(|row| row[left..right].iter().copied())
                .collect::<Vec<_>>()
        };
        if click < 2 {
            assert_ne!(
                header(&immediately),
                header(&before),
                "the direction must render in the same frame as sorting"
            );
        }
        assert_eq!(
            data.get_connection_sort(),
            if click == 2 { "" } else { "download-rate" }
        );
    }
    motion_frame(&window, 250);
    assert!(!window.window().has_active_animations());
    window.hide().unwrap();
}

#[test]
fn copy_feedback_waits_for_matching_native_ack_and_resets_without_resizing() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Logs);
    app.snapshot.logs = vec!["[info] copy fixture".into()];
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.global::<peko_client_ui::Motion>().set_enabled(true);
    window.show().unwrap();
    motion_frame(&window, 250);
    rapid_target(&window, "copy-log:[info] copy fixture");
    let (_, value, _) = events.borrow_mut().pop().unwrap();
    let waiting = motion_frame(&window, 250);
    data.set_copy_value("another request".into());
    data.set_copy_revision(1);
    assert_eq!(
        waiting,
        motion_frame(&window, 250),
        "unrelated or failed writes must not display success"
    );
    rapid_target(&window, "copy-log:[info] copy fixture");
    let projection = peko_desktop_protocol::UiData::default();
    let mut projected = peko_desktop_protocol::models::ViewModels::default();
    projected.attach(&projection);
    app.present(&projection, &mut projected);
    let mut frame = projection.snapshot();
    frame.copy_value = value.as_str().into();
    frame.copy_revision = 2;
    peko_desktop_ui::apply(&frame, &data, &mut models);
    motion_frame(&window, 0);
    let copied = motion_frame(&window, 250);
    assert_ne!(waiting, copied);
    motion_frame(&window, 1100);
    let restored = motion_frame(&window, 250);
    assert_eq!(
        waiting, restored,
        "copy feedback must restore both the label and geometry"
    );
    assert!(!window.window().has_active_animations());
    window.hide().unwrap();
}

#[test]
fn motion_group_collapse_is_persisted_before_exit_and_navigation_drops_nodes() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Proxies);
    app.group_expansion.insert("Proxy".into(), true);
    app.snapshot.proxies = serde_json::from_value(serde_json::json!({"proxies": {
        "Proxy": {"type":"Selector", "now":"one", "all":["one"]},
        "one": {"type":"AnyTLS", "history":[{"delay":20}]}
    }}))
    .unwrap();
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.global::<peko_client_ui::Motion>().set_enabled(true);
    window.show().unwrap();
    motion_frame(&window, 250);
    for expanded in [false, true, false] {
        rapid_target(&window, "group:Proxy");
        let (intent, a, b) = events
            .borrow_mut()
            .pop()
            .expect("expansion changes immediately");
        assert_eq!(intent, Intent::ToggleGroup);
        assert!(events.borrow().is_empty());
        let _ = app.ui_intent(intent, &a, &b);
        app.present_slint(&data, &mut models);
        assert_eq!(app.proxy_group_expanded("Proxy"), expanded);
        assert_eq!(
            data.get_groups().row_data(0).unwrap().nodes.row_count(),
            usize::from(expanded)
        );
        motion_frame(&window, 30);
    }
    // Leave before the final collapse finishes: its state must not be lost.
    let _ = app.ui_intent(Intent::Navigate, "0", "");
    app.present_slint(&data, &mut models);
    motion_frame(&window, 250);
    assert_eq!(models.groups.row_count(), 0);
    assert!(!app.proxy_group_expanded("Proxy"));
    assert!(
        events.borrow().is_empty(),
        "no delayed group command after leaving"
    );
    window.hide().unwrap();
}

#[test]
fn notification_recovery_waits_for_drafts_and_clears_when_permission_is_granted() {
    let mut app = fixture(Page::Home);
    app.import_open = true;
    app.profile_name = "unfinished subscription".into();
    let denied = platform::notification::Preparation {
        allowed: false,
        offer_settings: true,
    };
    let _ = app.update(Message::NotificationPrepared(Ok(denied)));
    assert!(app.confirmation.is_none());
    assert!(app.notification_guide_pending);
    app.import_open = false;
    app.offer_notification_settings();
    assert!(matches!(
        &app.confirmation.as_ref().unwrap().pending,
        desktop_view::Pending::NotificationSettings
    ));
    assert_eq!(app.profile_name, "unfinished subscription");
    let allowed = platform::notification::Preparation {
        allowed: true,
        offer_settings: false,
    };
    let _ = app.update(Message::NotificationPrepared(Ok(allowed)));
    assert!(app.confirmation.is_none());
    assert!(!app.notification_guide_pending);
    assert!(!app.notification_checking);
    app.notification_busy = true;
    let _ = app.update(Message::NotificationPermissionDenied);
    assert!(!app.notification_busy);
    assert!(app.confirmation.is_some());
}

#[test]
fn external_tun_alert_survives_navigation_and_clears_after_proxy_state_changes() {
    let mut app = fixture(Page::Home);
    app.network_watch.proxy(Some(ProxyMode::Off));
    let revision = app.network_watch.begin().unwrap();
    let _ = app.update(Message::HostRoutes(
        revision,
        serde_json::json!({
            "scope":"current_network_namespace",
            "ipv4":{"state":"observed","kind":"tun","interface":"Meta"},
            "tun_holders":{"interfaces":{"Meta":[{"uid":0,"pid":42}]}}
        }),
    ));
    for page in [Page::Home, Page::Proxies, Page::Settings] {
        app.page = page;
        app.presentation_language = Language::SimplifiedChinese;
        let data = peko_desktop_protocol::UiData::default();
        let mut models = peko_desktop_protocol::models::ViewModels::default();
        models.attach(&data);
        app.present(&data, &mut models);
        let chinese = data.get_network_alert();
        assert!(chinese.as_str().contains("外部 TUN"));
        assert!(chinese.as_str().contains("root · PID 42"));
        app.presentation_language = Language::English;
        app.present(&data, &mut models);
        let english = data.get_network_alert();
        assert!(english.as_str().contains("Traffic uses an external TUN"));
        assert!(english.as_str().contains("root · PID 42"));
        let context = app.diagnostic_context(english.as_str());
        assert_eq!(context["error"], chinese.as_str());
        assert_eq!(context["network_alert"], chinese.as_str());
    }
    app.network_watch.proxy(Some(ProxyMode::Tun));
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);
    app.present(&data, &mut models);
    assert!(data.get_network_alert().as_str().is_empty());
}

#[test]
fn recreated_window_models_project_live_proxy_state_instead_of_saved_preferences() {
    let mut app = fixture(Page::Home);
    app.snapshot.running = true;
    app.settings.proxy_mode = ProxyMode::Off;
    for (system, tun, pac, expected) in [
        (true, false, false, 0),
        (false, true, false, 1),
        (false, false, false, 2),
        (false, false, true, 3),
        (true, true, false, 1),
        (false, true, true, 1),
    ] {
        app.snapshot.system_proxy = system;
        app.snapshot.tun = tun;
        app.snapshot.pac = pac;
        app.snapshot.retain_scope(Scope::Other);
        for _ in 0..3 {
            let data = peko_desktop_protocol::UiData::default();
            let mut models = peko_desktop_protocol::models::ViewModels::default();
            models.attach(&data);
            app.present(&data, &mut models);
            assert_eq!(data.get_proxy_mode(), expected);
            assert_eq!(data.get_proxy_system(), system);
            assert_eq!(data.get_proxy_tun(), tun);
            assert_eq!(data.get_proxy_pac(), pac);
            assert_eq!(app.snapshot.system_proxy, system);
            assert_eq!(app.snapshot.tun, tun);
            assert_eq!(app.snapshot.pac, pac);
            assert_eq!(app.settings.proxy_mode, ProxyMode::Off);
        }
    }
}

#[test]
fn reopening_a_maximized_window_does_not_force_a_normal_size_request() {
    let mut app = fixture(Page::Home);
    let normal = app.window_state.size();
    app.window_opening = true;
    let _ = app.update(Message::Window((
        runtime::window::Id::unique(),
        runtime::window::Event::Opened {
            preserve_native_state: true,
        },
    )));
    assert!(!app.window_opening);
    assert!(!app.size_pending);
    assert_eq!(app.window_state.size(), normal);
}

impl App {
    fn present_slint(
        &self,
        data: &peko_client_ui::UiData<'_>,
        models: &mut peko_client_ui::models::ViewModels,
    ) {
        let projection = peko_desktop_protocol::UiData::default();
        let mut projected = peko_desktop_protocol::models::ViewModels::default();
        projected.attach(&projection);
        self.present(&projection, &mut projected);
        peko_desktop_ui::apply(&projection.snapshot(), data, models);
    }
    fn ui_intent(&mut self, intent: peko_client_ui::Intent, a: &str, b: &str) -> Task<Message> {
        self.intent(peko_desktop_ui::intent(intent), a, b)
    }
}

#[test]
fn renderer_rejects_stale_frames_without_losing_newer_input_or_dropdown_state() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    data.set_edit_name("newer draft".into());
    data.set_rule_kind("DOMAIN-SUFFIX".into());
    let frame = peko_desktop_protocol::Frame {
        edit_name: "old draft".into(),
        rule_kind: "DOMAIN".into(),
        ..Default::default()
    };
    assert!(!peko_desktop_ui::apply_if_current(&frame, &data, &mut models, 2, 3).unwrap());
    assert_eq!(data.get_edit_name(), "newer draft");
    assert_eq!(data.get_rule_kind(), "DOMAIN-SUFFIX");
    let frame = peko_desktop_protocol::Frame {
        edit_name: "newer draft".into(),
        rule_kind: "DOMAIN-SUFFIX".into(),
        ..frame
    };
    assert!(peko_desktop_ui::apply_if_current(&frame, &data, &mut models, 3, 3).unwrap());
    assert_eq!(data.get_edit_name(), "newer draft");
}

#[test]
fn repeated_poll_failure_preserves_export_receipt_and_respects_dismissal_until_recovery() {
    let mut app = fixture(Page::Connections);
    app.updates.started = true;
    let poll = |app: &mut App, error: Option<&str>, manual: bool| {
        let mut reply = synchronized_reply(app);
        if let Some(error) = error {
            reply.notice = Err(error.into());
            reply.snapshot = None;
        }
        app.busy = true;
        app.working = manual;
        let _ = app.update(Message::Finished(Box::new(reply)));
    };
    let failure = Some("controller unavailable");
    poll(&mut app, failure, false);
    assert!(app.notice_visible && app.error);
    let now = std::time::Instant::now();
    let first = app.refresh_failure.as_ref().unwrap();
    assert!(first.waiting(now));
    assert!(!first.waiting(now + Duration::from_secs(3)));
    let _ = app.update(Message::DiagnosticsExported(Ok((
        "导出 1.json".into(),
        None,
    ))));
    let revision = app.notice_revision;
    for _ in 0..25 {
        poll(&mut app, failure, false);
    }
    assert_eq!(app.notice_revision, revision);
    let later = app.refresh_failure.as_ref().unwrap();
    let now = std::time::Instant::now();
    assert!(later.waiting(now + Duration::from_secs(10)));
    assert!(!later.waiting(now + Duration::from_secs(16)));
    assert!(app.display_notice().contains("导出 1.json"));
    app.dismiss_notice();
    poll(&mut app, failure, false);
    assert!(!app.notice_visible);
    poll(&mut app, failure, true);
    assert!(app.notice_visible);
    app.dismiss_notice();
    poll(&mut app, None, false);
    assert!(app.refresh_failure.is_none());
    poll(&mut app, failure, false);
    assert!(app.notice_visible);
    poll(&mut app, Some("different failure"), false);
    assert_eq!(app.notice, "different failure");
}

#[test]
fn log_export_intent_excludes_parallel_pickers_and_cancel_allows_retry() {
    let mut app = fixture(Page::Logs);
    app.show_critical("preserve this incident".into());
    let _ = app.ui_intent(Intent::ExportLogs, "", "");
    assert!(app.picking_file);
    let _ = app.update(Message::ReportIssue(String::new()));
    assert!(!app.diagnosing);
    let _ = app.update(Message::ExportCancelled);
    assert!(!app.picking_file && app.notice_critical);
    assert_eq!(app.raw_notice(), "preserve this incident");
    let _ = app.update(Message::ReportIssue(String::new()));
    assert!(app.picking_file && app.diagnosing);
    let _ = app.update(Message::ExportCancelled);
    assert!(!app.picking_file && !app.diagnosing);
    assert_eq!(app.raw_notice(), "preserve this incident");
}

fn synchronized_reply(app: &App) -> Reply {
    Reply {
        view_revision: app.view_revision.wrapping_add(1),
        request_diagnostics_enabled: app.connection_diagnostics.recording,
        request_diagnostics_unconfirmed: app.connection_diagnostics.unconfirmed,
        remote: true,
        profile_edit: false,
        profile_import: false,
        profile_updated: false,
        selected_node: None,
        scope: app.page.scope(),
        recovery_failed: false,
        start_requested: false,
        stop_requested: false,
        settings: app.settings.clone(),
        profiles: Some(app.profiles.clone()),
        snapshot: Some(app.snapshot.clone()),
        rule_document: None,
        rule_library: None,
        application_capture: None,
        rules_applied: false,
        notice: Ok(String::new()),
        running: app.snapshot.running,
        geo_status: app.geo_status.clone(),
        autostart: false,
        protection_changed: false,
        tray_nodes: None,
        reauth_profile: None,
    }
}

#[test]
fn core_recovery_shows_the_exit_reason_after_automatic_retries_end() {
    let mut app = fixture(Page::Home);
    app.dismiss_notice();
    let mut retrying = synchronized_reply(&app);
    retrying.running = false;
    let snapshot = retrying.snapshot.as_mut().unwrap();
    snapshot.running = false;
    snapshot.core_recovery = Some(CoreRecoveryStatus::Retrying);
    let _ = app.update(Message::Finished(Box::new(retrying)));
    assert!(!app.snapshot.running && app.core_failure.is_none());
    assert!(!app.notice_critical);

    let mut failed = synchronized_reply(&app);
    let error = "内核意外退出（7），自动恢复 3 次后仍不可用。";
    failed.snapshot.as_mut().unwrap().core_recovery =
        Some(CoreRecoveryStatus::Failed(error.into()));
    let _ = app.update(Message::Finished(Box::new(failed)));
    assert_eq!(app.core_failure.as_deref(), Some(error));
    assert!(app.notice_visible && app.notice_critical);

    let mut running = synchronized_reply(&app);
    running.running = true;
    let snapshot = running.snapshot.as_mut().unwrap();
    snapshot.running = true;
    snapshot.core_recovery = None;
    let _ = app.update(Message::Finished(Box::new(running)));
    assert!(app.snapshot.running && app.core_failure.is_none());
    assert!(!app.notice_critical);
}

#[test]
fn core_failure_is_absent_after_an_observed_normal_stop() {
    let mut app = fixture(Page::Home);
    app.dismiss_notice();
    let mut stopped = synchronized_reply(&app);
    stopped.running = false;
    stopped.snapshot.as_mut().unwrap().running = false;
    let _ = app.update(Message::Finished(Box::new(stopped)));
    assert!(!app.snapshot.running);
    assert!(app.core_failure.is_none());
    assert!(!app.notice_visible);
}

#[test]
fn confirmed_core_loss_preserves_the_failure() {
    let mut app = fixture(Page::Home);
    app.dismiss_notice();
    let mut stopped = synchronized_reply(&app);
    stopped.running = false;
    stopped.snapshot = None;
    let error = "共享后台在运行期间退出";
    stopped.notice = Err(error.into());
    let _ = app.update(Message::Finished(Box::new(stopped)));
    assert_eq!(app.core_failure.as_deref(), Some(error));
    assert!(app.notice_visible && app.notice_critical);
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn core_failure_is_absent_when_a_snapshot_read_fails() {
    let directory = tempfile::tempdir().unwrap();
    let engine = inactive_engine(directory.path());
    std::fs::write(engine.store.root.join("system-proxy.json"), b"{").unwrap();
    let engine = Arc::new(Mutex::new(engine));
    let context = commands::ViewContext {
        revision: 0,
        rule_profile: None,
        active_profile: None,
        protected: false,
        editing_rules: false,
        load_rule_library: false,
    };

    let reply = execute(
        engine.clone(),
        Action::Refresh,
        Scope::Other,
        false,
        context,
        Language::SimplifiedChinese,
    )
    .await;
    assert!(reply.snapshot.is_none());
    assert!(
        engine
            .lock()
            .await
            .log_snapshot()
            .unwrap()
            .iter()
            .any(|line| { line.contains("代理恢复记录损坏") })
    );
    assert_eq!(reply.notice, Ok(String::new()));
}

#[test]
fn english_desktop_validation_and_errors_follow_language() {
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;
    app.mixed_port = "0".into();
    let _ = app.update(Message::SavePorts);
    assert!(
        app.display_notice()
            .contains("Port must be an integer from 1 to 65535")
    );

    app.update_interval_input = "10081".into();
    let _ = app.update(Message::SaveUpdateInterval);
    assert!(
        app.display_notice()
            .contains("0 disables automatic update checks")
    );

    app.settings.dns_override = false;
    let _ = app.update(Message::FakeIpAdd);
    assert_eq!(app.fake_ip_error, "请先开启 DNS 覆盖");
    assert_eq!(
        notice::localize_notice(&app.fake_ip_error, true, app.presentation_language),
        "Enable DNS override first"
    );

    let _ = app.update(Message::ProbeCancel);
    assert_eq!(app.test_results, ["Check cancelled"]);
}

#[test]
fn english_shared_errors_are_projected_without_changing_drafts_or_evidence() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Rules);
    app.presentation_language = Language::English;
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let _ = app.ui_intent(Intent::RuleTextMode, "true", "");
    let _ = app.ui_intent(Intent::RuleRaw, "DOMAIN,,DIRECT", "");
    let _ = app.ui_intent(Intent::RuleSave, "", "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal_error(), "Rule content cannot be empty");
    let editor = app.rule_state.editor.as_ref().unwrap();
    assert_eq!(editor.raw, "DOMAIN,,DIRECT");
    assert_eq!(editor.error, "规则内容不能为空");

    let complex = "AND,((DOMAIN,a.test),(NETWORK,TCP)),REJECT";
    let _ = app.ui_intent(Intent::RuleRaw, complex, "");
    let _ = app.ui_intent(Intent::RuleTextMode, "false", "");
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_modal_error(),
        "Use the text editor for logical and other complex rules."
    );
    let editor = app.rule_state.editor.as_ref().unwrap();
    assert!(editor.text_mode);
    assert_eq!(editor.raw, complex);
    assert_eq!(editor.error, "逻辑规则等复杂类型请使用规则文本编辑。");

    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_modal_error(),
        "逻辑规则等复杂类型请使用规则文本编辑。"
    );
    app.presentation_language = Language::English;
    app.rule_state.editor = None;
    let failure = "订阅更新失败，已保留原配置与运行状态：YAML 配置格式错误: 東京；provider";
    app.show_notice(failure.into(), true);
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_notice(),
        "Subscription update failed; the previous configuration and running state were retained: Invalid YAML configuration: 東京；provider"
    );
    assert_eq!(app.notice, failure);
}

#[test]
fn profile_edit_closes_on_success_independently_of_presentation_language() {
    let mut app = fixture(Page::Profiles);
    app.presentation_language = Language::English;
    app.updates.started = true;
    let _ = app.update(Message::EditProfile("fixture".into()));
    assert!(app.profile_editor.is_some());

    let mut failure = synchronized_reply(&app);
    failure.profile_edit = true;
    failure.notice = Err("Permission denied".into());
    let _ = app.update(Message::Finished(Box::new(failure)));
    assert_eq!(
        app.profile_editor.as_ref().unwrap().error,
        "Permission denied"
    );

    let mut success = synchronized_reply(&app);
    success.profile_edit = true;
    success.notice = Ok("Subscription saved".into());
    let _ = app.update(Message::Finished(Box::new(success)));
    assert!(app.profile_editor.is_none());
}

#[test]
fn english_desktop_dialogs_show_edit_validation_and_protection_effects() {
    ui_testing::initialize(800, 450);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Profiles);
    app.presentation_language = Language::English;

    let _ = app.update(Message::EditProfile("fixture".into()));
    let _ = app.update(Message::EditName(String::new()));
    let _ = app.update(Message::SaveProfileEdit);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal_title(), "Edit subscription");
    assert_eq!(data.get_modal_accept(), "Save");
    assert_eq!(
        data.get_modal_error(),
        "The configuration name and source are required."
    );

    app.profile_editor = None;
    app.claude.guide = Some(claude_view::Guide::Protection);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal_title(), "Enable Claude protection?");
    let description = data.get_modal_description().to_string();
    for expected in [
        "automatic routing",
        "encrypted DNS",
        "DIRECT",
        "other apps",
        "restored when protection is disabled",
    ] {
        assert!(description.contains(expected), "{description}");
    }
}

#[test]
fn failed_subscription_update_keeps_measurements_and_reports_until_a_successful_retry() {
    use peko::claude_check::{Environment, Report};
    let mut app = fixture(Page::Profiles);
    app.updates.started = true;
    app.node_delays.insert("Test".into(), 42);
    app.site_results.push(Some(Ok(ip_check::CheckResult {
        state: ip_check::State::Identified,
        summary: "203.0.113.2".into(),
        country: String::new(),
        millis: Some(4),
        authentication_check_skipped: false,
        detail: String::new(),
        target_exit: None,
    })));
    app.claude.reports[0] = Some(Report::new(Environment::Core, "saved report"));
    let before = serde_json::to_value(&app.profiles).unwrap();
    let generation = app.delay_generation;
    let _ = app.ui_intent(Intent::UpdateProfile, "fixture", "");
    assert_eq!(app.node_delays.get("Test"), Some(&42));
    assert_eq!(app.site_results.len(), 1);
    assert!(app.claude.reports[0].is_some());

    let mut failed = synchronized_reply(&app);
    failed.view_revision = app.view_revision;
    failed.notice = Err(
        "订阅更新失败，已保留原配置与运行状态：订阅格式不兼容，请选择 Mihomo/Clash Meta YAML 订阅"
            .into(),
    );
    let _ = app.update(Message::Finished(Box::new(failed)));
    assert!(!app.busy && !app.working);
    assert!(app.error && app.notice.contains("保留原配置"));
    assert!(app.notice_visible && app.notice.contains("Mihomo/Clash Meta YAML"));
    assert!(app.snapshot.running && app.core_failure.is_none());
    assert_eq!(serde_json::to_value(&app.profiles).unwrap(), before);
    assert_eq!(app.node_delays.get("Test"), Some(&42));
    assert_eq!(app.delay_generation, generation);
    assert_eq!(app.site_results.len(), 1);
    assert!(app.claude.reports[0].is_some());

    let mut background = synchronized_reply(&app);
    background.notice = Ok("检查完成".into());
    let _ = app.update(Message::Finished(Box::new(background)));
    assert!(app.error && app.notice.contains("保留原配置"));
    assert!(!app.notice_critical && app.snapshot.running);
    let _ = app.ui_intent(Intent::DismissNotice, "", "");
    assert!(!app.notice_visible);

    let mut success = synchronized_reply(&app);
    success.profile_updated = true;
    success.notice = Ok("订阅已更新".into());
    let _ = app.update(Message::Finished(Box::new(success)));
    assert!(app.node_delays.is_empty() && app.site_results.is_empty());
    assert!(app.claude.reports.iter().all(Option::is_none));
    assert!(!app.error && app.snapshot.running);
}

#[test]
fn scheduled_subscription_format_failure_notifies_once_without_marking_the_core_unhealthy() {
    use peko_client_core::subscription::UpdateFailure;

    let mut app = fixture(Page::Profiles);
    app.updates.started = true;
    app.node_delays.insert("saved node".into(), 42);
    let failure = UpdateFailure {
        critical: false,
        revision: 1,
        message: "订阅格式不兼容，请选择 Mihomo/Clash Meta YAML 订阅".into(),
    };
    let mut reply = synchronized_reply(&app);
    reply.view_revision = app.view_revision;
    reply.snapshot.as_mut().unwrap().subscription_failure = Some(failure.clone());
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(app.notice_visible && app.error);
    assert_eq!(app.notice, failure.message);
    assert!(app.snapshot.running && app.core_failure.is_none());
    assert_eq!(app.node_delays.get("saved node"), Some(&42));
    let revision = app.notice_revision;

    app.dismiss_notice();
    let mut reply = synchronized_reply(&app);
    reply.view_revision = app.view_revision;
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(!app.notice_visible);
    assert_eq!(app.notice_revision, revision.wrapping_add(1));

    let mut reply = synchronized_reply(&app);
    reply.view_revision = app.view_revision;
    reply.snapshot.as_mut().unwrap().subscription_failure = Some(UpdateFailure {
        revision: 2,
        critical: true,
        ..failure
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(app.notice_visible && app.error && app.notice_critical);
}

#[test]
fn geo_download_survives_unrelated_refresh_and_only_success_clears_results() {
    let mut app = fixture(Page::Settings);
    app.geo_updating = true;
    app.node_delays.insert("Test".into(), 42);
    let mut refresh = synchronized_reply(&app);
    refresh.view_revision = app.view_revision;
    let _ = app.update(Message::Finished(Box::new(refresh)));
    assert!(app.geo_updating);

    let _ = app.update(Message::GeoFinished(Err((
        "Geo 更新失败：下载失败".into(),
        false,
    ))));
    assert!(!app.geo_updating);
    assert_eq!(app.node_delays.get("Test"), Some(&42));
    assert!(app.error && app.notice.contains("下载失败"));

    let mut refresh = synchronized_reply(&app);
    refresh.notice = Ok("检查完成".into());
    let _ = app.update(Message::Finished(Box::new(refresh)));
    assert!(app.error && app.notice.contains("下载失败"));
    assert!(!app.notice_critical && app.snapshot.running);
    let _ = app.ui_intent(Intent::DismissNotice, "", "");
    assert!(!app.notice_visible);

    app.geo_updating = true;
    let _ = app.update(Message::GeoFinished(Ok(())));
    assert!(!app.geo_updating);
    assert!(app.node_delays.is_empty());
    assert!(!app.error && !app.notice_visible);
}

#[test]
fn geo_failure_follows_the_current_language_and_keeps_external_details() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::English;
    let _ = app.update(Message::GeoFinished(Err((
        "Geo 更新失败，已恢复旧数据: 東京；provider".into(),
        false,
    ))));
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_notice(),
        "Geo update failed; previous data restored: 東京；provider"
    );
    assert!(app.error && app.snapshot.running);
    app.presentation_language = Language::SimplifiedChinese;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_notice(),
        "Geo 更新失败，已恢复旧数据: 東京；provider"
    );
}

#[test]
fn geo_update_from_another_client_clears_stale_results() {
    let mut app = fixture(Page::Settings);
    app.geo_status = "old Geo".into();
    app.node_delays.insert("Test".into(), 42);
    let mut reply = synchronized_reply(&app);
    reply.geo_status = "new Geo".into();
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(app.node_delays.is_empty());
    assert_eq!(app.geo_status, "new Geo");
}

#[test]
fn background_subscription_update_invalidates_network_results_without_overwriting_rule_drafts() {
    use peko::claude_check::{Environment, Report};
    let mut app = fixture(Page::Rules);
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let _ = app.ui_intent(Intent::RulePayload, "unsaved.test", "");
    let draft = app.rule_state.draft.clone();
    let payload = app.rule_state.editor.as_ref().unwrap().payload.clone();
    app.node_delays.insert("Test".into(), 42);
    app.claude.reports[0] = Some(Report::new(Environment::Core, "old report"));
    let generation = app.delay_generation;
    let mut reply = synchronized_reply(&app);
    reply.profiles.as_mut().unwrap()[0].updated += 60;
    assert!(
        !reply.profile_updated,
        "background refresh has no GUI action"
    );
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(app.node_delays.is_empty());
    assert!(app.claude.reports.iter().all(Option::is_none));
    assert_ne!(app.delay_generation, generation);
    assert_eq!(app.rule_state.draft, draft);
    assert_eq!(app.rule_state.editor.as_ref().unwrap().payload, payload);
}

#[test]
fn update_interval_saves_zero_and_keeps_invalid_or_failed_drafts() {
    let mut app = fixture(Page::Settings);
    app.busy = true;
    for value in ["0", " 30 ", "10080"] {
        let _ = app.ui_intent(Intent::UpdateIntervalInput, value, "");
        let _ = app.ui_intent(Intent::SaveUpdateInterval, "", "");
        assert!(matches!(
            app.queued_actions.pop_back(),
            Some(Action::UpdateInterval(minutes)) if minutes == value.trim().parse::<u32>().unwrap()
        ));
    }
    for value in ["", "-1", "1.5", "10081", "酒店里点炒饭"] {
        let _ = app.ui_intent(Intent::UpdateIntervalInput, value, "");
        let _ = app.ui_intent(Intent::SaveUpdateInterval, "", "");
        assert!(app.queued_actions.is_empty());
        assert_eq!(app.update_interval_input, value);
        assert!(app.error);
    }
    let _ = app.ui_intent(Intent::UpdateIntervalInput, "0", "");
    let mut failed = synchronized_reply(&app);
    failed.notice = Err("设置目录不可写".into());
    let _ = app.update(Message::Finished(Box::new(failed)));
    assert_eq!(app.update_interval_input, "0");
    assert_eq!(app.settings.update_check_interval_minutes, 360);
    assert!(app.notice.contains("设置目录不可写"));
}

#[test]
fn disabling_automatic_update_checks_keeps_manual_checks_available() {
    let mut app = fixture(Page::Settings);
    app.settings.update_check_interval_minutes = 0;
    let _ = app.auto_check_update();
    assert!(!app.updates.started);
    let reply = synchronized_reply(&app);
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(!app.updates.started);
    let _ = app.ui_intent(Intent::CheckUpdate, "", "");
    assert!(app.updates.checking);
    let check_id = app.updates.check_id;
    let _ = app.ui_intent(Intent::CheckUpdate, "", "");
    assert_eq!(app.updates.check_id, check_id);

    let mut enabled = fixture(Page::Settings);
    enabled.claude.protection_pending = Some(true);
    let _ = enabled.auto_check_update();
    assert!(!enabled.updates.started);
    enabled.claude.protection_pending = None;
    let _ = enabled.auto_check_update();
    assert!(enabled.updates.checking);
}

#[test]
fn automatic_update_checks_are_not_starved_by_read_only_refreshes() {
    let mut app = fixture(Page::Settings);
    app.settings.update_check_interval_minutes = 5;
    app.updates.started = true;
    app.update_schedule
        .checked(std::time::Instant::now() - Duration::from_secs(300));
    app.busy = true;
    app.working = false;

    let _ = app.auto_check_update();
    assert!(app.updates.checking);
    let check_id = app.updates.check_id;
    let _ = app.auto_check_update();
    assert_eq!(app.updates.check_id, check_id);

    let _ = app.update(Message::UpdateChecked(
        check_id,
        Err("GitHub temporarily unreachable".into()),
    ));
    assert!(
        app.updates
            .status
            .contains("GitHub temporarily unreachable")
    );
    assert!(app.notice_visible && app.notice.contains("GitHub temporarily unreachable"));
    let _ = app.auto_check_update();
    assert_eq!(app.updates.check_id, check_id);

    app.update_schedule
        .checked(std::time::Instant::now() - Duration::from_secs(300));
    let _ = app.auto_check_update();
    assert_eq!(app.updates.check_id, check_id + 1);
    let _ = app.update(Message::UpdateChecked(
        app.updates.check_id,
        Ok(update::Check::complete(None)),
    ));
    assert!(app.updates.status.contains("未发现新版本"));
    assert!(
        !app.updates
            .status
            .contains("GitHub temporarily unreachable")
    );
    assert!(!app.notice_visible);
}

#[cfg(not(target_os = "macos"))]
fn inactive_engine(directory: &std::path::Path) -> Engine {
    let resources = directory.join("resources");
    std::fs::create_dir(&resources).unwrap();
    std::fs::write(
        resources.join(if cfg!(windows) { "meow.exe" } else { "meow" }),
        b"fixture",
    )
    .unwrap();
    std::fs::write(
        resources.join("default.yaml"),
        b"proxies: []\nrules: [MATCH,DIRECT]\n",
    )
    .unwrap();
    let files = peko::assets::GEO_FILES
        .iter()
        .map(|name| {
            let path = resources.join(name);
            std::fs::write(&path, b"fixture").unwrap();
            let (sha256, size) = peko::assets::hash_file(&path).unwrap();
            peko::assets::GeoFile {
                name: (*name).into(),
                source: String::new(),
                sha256,
                size,
            }
        })
        .collect();
    let manifest = peko::assets::GeoManifest {
        version: "fixture".into(),
        updated: 0,
        installed_at: None,
        source: Default::default(),
        files,
    };
    std::fs::write(
        resources.join(peko::assets::MANIFEST),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let store = Store::at(directory.join("data")).unwrap();
    Engine::with_resources(store, resources).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn automatic_update_checks_follow_the_host_tick_and_refresh_order() {
    let directory = tempfile::tempdir().unwrap();
    let engine = inactive_engine(directory.path());
    let mut app = fixture(Page::Settings);
    app.engine = Some(Arc::new(Mutex::new(engine)));
    app.visible = true;
    app.settings.update_check_interval_minutes = 5;
    app.updates.started = true;
    app.update_schedule
        .checked(std::time::Instant::now() - Duration::from_secs(300));

    let _ = app.update(Message::Tick);
    assert!(app.busy && !app.working);
    let _ = app.auto_check_update();
    assert!(app.updates.checking);
}

#[test]
fn automatic_update_checks_wait_for_mutating_or_queued_actions() {
    let mut app = fixture(Page::Settings);
    app.settings.update_check_interval_minutes = 5;
    app.busy = true;
    app.working = true;
    let _ = app.auto_check_update();
    assert!(!app.updates.started);

    app.working = false;
    app.queued_actions.push_back(Action::UpdateInterval(10));
    let _ = app.auto_check_update();
    assert!(!app.updates.started);

    app.queued_actions.clear();
    let _ = app.auto_check_update();
    assert!(app.updates.checking);
}

#[test]
fn automatic_update_checks_coalesce_while_a_slow_check_is_running() {
    let mut app = fixture(Page::Settings);
    app.settings.update_check_interval_minutes = 1;
    let _ = app.auto_check_update();
    let check_id = app.updates.check_id;
    assert!(app.updates.checking);
    app.update_schedule
        .checked(std::time::Instant::now() - Duration::from_secs(60));
    let _ = app.auto_check_update();
    assert_eq!(app.updates.check_id, check_id);

    let _ = app.update(Message::UpdateChecked(check_id, Err("断网".into())));
    let _ = app.auto_check_update();
    assert!(app.updates.checking);
    assert_eq!(app.updates.check_id, check_id + 1);
    let _ = app.auto_check_update();
    assert_eq!(app.updates.check_id, check_id + 1);
}

#[test]
fn automatic_update_success_does_not_dismiss_a_newer_unrelated_failure() {
    let mut app = fixture(Page::Settings);
    let _ = app.auto_check_update();
    let failed = app.updates.check_id;
    let _ = app.update(Message::UpdateChecked(failed, Err("断网".into())));
    assert!(app.notice_visible && app.notice.contains("断网"));

    app.update_schedule
        .checked(std::time::Instant::now() - Duration::from_secs(360 * 60));
    let _ = app.auto_check_update();
    let retry = app.updates.check_id;
    app.show_critical("内核故障".into());
    let _ = app.update(Message::UpdateChecked(
        retry,
        Ok(update::Check::complete(None)),
    ));
    assert!(app.notice_visible && app.notice_critical);
    assert_eq!(app.notice, "内核故障");
    assert!(app.updates.status.contains("未发现新版本"));
}

#[test]
fn console_changes_refresh_profiles_and_clean_inputs_but_preserve_typed_drafts() {
    let mut app = fixture(Page::Settings);
    let mut reply = synchronized_reply(&app);
    reply.settings.mixed_port = 12345;
    reply.settings.delay_interval_minutes = 17;
    reply.settings.subscription_update_interval_minutes = 720;
    reply.settings.update_check_interval_minutes = 60;
    reply.profiles.as_mut().unwrap()[0].name = "Renamed by CLI".into();
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert_eq!(app.mixed_port, "12345");
    assert_eq!(app.interval_input, "17");
    assert_eq!(app.subscription_interval_input, "720");
    assert_eq!(app.update_interval_input, "60");
    assert_eq!(app.profiles[0].name, "Renamed by CLI");
    assert!(app.backend_remote);

    app.mixed_port = "12346".into();
    app.interval_input = "25".into();
    app.subscription_interval_input = "90".into();
    app.update_interval_input = "0".into();
    let mut reply = synchronized_reply(&app);
    reply.settings.mixed_port = 12347;
    reply.settings.delay_interval_minutes = 30;
    reply.settings.subscription_update_interval_minutes = 180;
    reply.settings.update_check_interval_minutes = 120;
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert_eq!(app.mixed_port, "12346");
    assert_eq!(app.interval_input, "25");
    assert_eq!(app.subscription_interval_input, "90");
    assert_eq!(app.update_interval_input, "0");
    assert_eq!(app.settings.mixed_port, 12347);
}

#[test]
fn protection_locks_rule_controls_and_proxy_mode_without_a_warning_or_draft_change() {
    let mut app = fixture(Page::Rules);
    app.claude.protection_pending = Some(true);
    let draft = app.rule_state.draft.clone();
    for intent in [Intent::RuleAdd, Intent::RuleApply, Intent::RuleDiscard] {
        let _ = app.ui_intent(intent, "blocked", "");
    }
    assert_eq!(app.rule_state.draft, draft);
    assert!(app.query.is_empty());
    assert!(!app.rule_state.has_editor());
    assert!(!app.notice_visible);
    app.page = Page::Home;
    let update_check = app.updates.check_id;
    let _ = app.ui_intent(Intent::CheckUpdate, "", "");
    let _ = app.ui_intent(Intent::UpdateGeo, "", "");
    let _ = app.ui_intent(Intent::InstallUpdate, "", "");
    let _ = app.ui_intent(Intent::UpdatePrereleases, "true", "");
    assert_eq!(app.updates.check_id, update_check);
    assert!(!app.updates.checking && !app.geo_updating);
    for mode in ["0", "1", "2"] {
        let _ = app.ui_intent(Intent::ProxyMode, mode, "");
    }
    for method in ["system", "tun", "pac"] {
        let _ = app.ui_intent(Intent::ProxyToggle, method, "");
    }
    app.page = Page::Settings;
    let settings = serde_json::to_value(&app.settings).unwrap();
    for intent in [
        Intent::DnsOverride,
        Intent::FakeIp,
        Intent::FakeIpAdd,
        Intent::FakeIpRemove,
        Intent::FakeIpRestoreDefaults,
        Intent::Ipv6,
        Intent::Udp,
        Intent::MixedPort,
        Intent::SavePorts,
        Intent::Mode,
        Intent::SubscriptionIntervalInput,
        Intent::SaveSubscriptionInterval,
        Intent::UpdateIntervalInput,
        Intent::SaveUpdateInterval,
    ] {
        let _ = app.ui_intent(intent, "false", "blocked.test");
    }
    assert!(!app.notice_visible);
    assert!(app.confirmation.is_none());
    assert_eq!(serde_json::to_value(&app.settings).unwrap(), settings);
    app.busy = true;
    let _ = app.ui_intent(Intent::AccentColor, "1", "");
    assert!(matches!(app.queued_actions.back(), Some(Action::Accent(_))));
    let _ = app.ui_intent(Intent::ClearLogs, "", "");
    assert!(matches!(app.queued_actions.back(), Some(Action::ClearLogs)));
    app.page = Page::Rules;
    let _ = app.ui_intent(Intent::Query, "visible during protection", "");
    assert_eq!(app.query, "visible during protection");
    assert_eq!(app.rule_state.draft, draft);
    app.claude.protection_pending = None;
    app.page = Page::Rules;
    let _ = app.ui_intent(Intent::Query, "available", "");
    assert_eq!(app.query, "available");
}

#[test]
fn a_locked_rules_page_still_accepts_the_global_exit_confirmation() {
    let mut app = fixture(Page::Rules);
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let _ = app.ui_intent(Intent::RulePayload, "unsaved.test", "");
    app.claude.protection_pending = Some(true);
    let _ = app.ui_intent(Intent::Quit, "", "");
    assert!(matches!(
        app.confirmation
            .as_ref()
            .map(|confirmation| &confirmation.pending),
        Some(desktop_view::Pending::Exit)
    ));
    assert!(!app.exiting);
    let _ = app.ui_intent(Intent::Confirm, "", "");
    assert!(app.exiting);
}

#[test]
fn protection_rejects_confirmations_that_would_save_or_delete() {
    let mut app = fixture(Page::Rules);
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let _ = app.ui_intent(Intent::RulePayload, "unsaved.test", "");
    app.page = Page::Home;
    app.claude.protection_pending = Some(true);
    let draft = app.rule_state.draft.clone();
    assert!(app.rule_state.has_editor());
    let _ = app.ui_intent(Intent::Confirm, "", "");
    assert!(app.rule_state.has_editor());
    assert_eq!(app.rule_state.draft, draft);

    app.confirmation = Some(desktop_view::Confirmation {
        title: "删除订阅？".into(),
        description: "该订阅将被删除。".into(),
        accept: "删除订阅",
        pending: desktop_view::Pending::Delete("fixture".into()),
        ready_at: None,
    });
    let profiles = app.profiles.len();
    let _ = app.ui_intent(Intent::Confirm, "", "");
    assert!(app.confirmation.is_some());
    assert_eq!(app.profiles.len(), profiles);
}

#[test]
fn a_stopped_protected_core_exposes_a_retry_without_disabling_protection() {
    use peko_client_core::protection::{Previous, Protection};
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    app.snapshot.running = false;
    app.settings.claude_protection = Some(Arc::new(Protection::new(
        "fixture".into(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));
    let settings = serde_json::to_value(&app.settings).unwrap();
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);
    assert!(data.get_protected() && data.get_retry_core());
    app.claude.protection_pending = Some(true);
    assert!(!app.ready_to_retry());
    let _ = app.ui_intent(Intent::RestartCore, "", "");
    assert!(!app.busy);
    app.claude.protection_pending = None;
    let _ = app.ui_intent(Intent::RestartCore, "", "");
    assert!(app.busy && app.working);
    assert_eq!(serde_json::to_value(&app.settings).unwrap(), settings);
    let _ = app.ui_intent(Intent::RestartCore, "", "");
    assert!(app.queued_actions.is_empty());
    app.busy = false;
    app.working = false;
    app.snapshot.running = true;
    let _ = app.ui_intent(Intent::RestartCore, "", "");
    assert!(!app.busy && app.queued_actions.is_empty());
    assert_eq!(serde_json::to_value(&app.settings).unwrap(), settings);
}

#[test]
fn every_page_projects_protection_readiness_and_discards_unconfirmed_success() {
    use peko_client_core::protection::{Previous, Protection, status};
    let mut app = fixture(Page::Home);
    app.settings.claude_protection = Some(Arc::new(Protection::new(
        "fixture".into(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));
    for page in Page::ALL {
        app.page = page;
        for (guard, expected) in [
            (Some((true, "")), status::State::Active),
            (None, status::State::Checking),
            (Some((false, "DNS 接管未就绪")), status::State::Error),
        ] {
            app.snapshot.protection_status =
                status::Status::observe(true, false, true, true, guard);
            app.snapshot.retain_scope(page.scope());
            let data = peko_desktop_protocol::UiData::default();
            let mut models = peko_desktop_protocol::models::ViewModels::default();
            app.present(&data, &mut models);
            assert_eq!(data.get_protection_health(), expected as i32);
        }
    }
    app.page = Page::Home;
    let failure = "连接已处理，但系统通知失败：notification disabled";
    app.snapshot.protection_status =
        status::Status::observe(true, false, true, true, Some((true, failure)));
    app.presentation_language = peko_client_core::config::Language::English;
    let data = peko_desktop_protocol::UiData::default();
    app.present(
        &data,
        &mut peko_desktop_protocol::models::ViewModels::default(),
    );
    assert_eq!(
        data.get_protection_message(),
        "Connection handled; system notification failed: notification disabled"
    );
    assert_eq!(app.snapshot.protection_status.message, failure);
    app.presentation_language = peko_client_core::config::Language::SimplifiedChinese;
    app.present(
        &data,
        &mut peko_desktop_protocol::models::ViewModels::default(),
    );
    assert_eq!(data.get_protection_message(), failure);
    let mut reply = synchronized_reply(&app);
    reply.snapshot = None;
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert_eq!(
        app.snapshot.protection_status.state,
        status::State::Checking
    );
    app.settings.claude_protection = None;
    let data = peko_desktop_protocol::UiData::default();
    app.present(
        &data,
        &mut peko_desktop_protocol::models::ViewModels::default(),
    );
    assert_eq!(data.get_protection_health(), status::State::Off as i32);
    app.page = Page::Home;
    for changing in [true, false] {
        app.claude.protection_pending = changing.then_some(true);
        app.present(
            &data,
            &mut peko_desktop_protocol::models::ViewModels::default(),
        );
        assert_eq!(data.get_protection_pending(), changing);
        assert_eq!(
            data.get_protection_health(),
            if changing {
                status::State::Checking
            } else {
                status::State::Off
            } as i32
        );
    }
}

#[test]
fn entering_proxies_pins_and_expands_the_actual_group_without_reopening_a_manual_collapse() {
    let mut app = fixture(Page::Home);
    let _ = app.ui_intent(Intent::Navigate, "1", "");
    assert_eq!(app.page, Page::Proxies);
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(Snapshot {
        running: true,
        mode: "rule".into(),
        active_group: None,
        proxies: serde_json::from_value(serde_json::json!({"proxies": {
            "AA Unused": {"type":"Selector", "now":"Leaf", "all":["Leaf"]},
            "ZZ Active": {"type":"Selector", "now":"Leaf", "all":["Leaf"]},
            "Leaf": {"type":"Trojan"}
        }}))
        .unwrap(),
        ..Default::default()
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(!app.proxy_rows().1.iter().any(|(group, _)| group.expanded));
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    let mut snapshot = app.snapshot.clone();
    snapshot.active_group = Some("ZZ Active".into());
    reply.snapshot = Some(snapshot);
    let _ = app.update(Message::Finished(Box::new(reply)));
    let (_, groups) = app.proxy_rows();
    assert_eq!(groups[0].0.id.as_str(), "ZZ Active");
    assert!(groups[0].0.expanded);
    assert_eq!(groups[1].0.id.as_str(), "AA Unused");
    let _ = app.ui_intent(Intent::ToggleGroup, "ZZ Active", "");
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(app.snapshot.clone());
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(!app.proxy_rows().1[0].0.expanded);
    app.query = "Unused".into();
    assert_eq!(app.proxy_rows().1[0].0.id.as_str(), "AA Unused");
    assert!(app.proxy_rows().1[0].0.expanded);
    app.snapshot.active_group = None;
    app.query.clear();
    assert_eq!(app.proxy_rows().1[0].0.id.as_str(), "AA Unused");
    assert!(!app.proxy_rows().1[0].0.expanded);
}

#[test]
fn entering_proxies_pins_and_expands_the_entire_active_chain_without_reopening_collapsed_steps() {
    let mut app = fixture(Page::Home);
    app.group_offsets.insert("Canada".into(), PAGE_SIZE);
    let _ = app.ui_intent(Intent::Navigate, "1", "");
    assert!(!app.group_offsets.contains_key("Canada"));
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(Snapshot {
        running: true,
        mode: "rule".into(),
        active_group: Some("Proxy".into()),
        route_group: Some("Proxy".into()),
        proxies: serde_json::from_value(serde_json::json!({"proxies": {
            "AA Unused": {"type":"Selector", "now":"Leaf", "all":["Leaf"]},
            "Canada": {"type":"Selector", "now":"Canada01", "all":["Canada01", "Leaf"]},
            "Canada01": {"type":"URLTest", "now":"Leaf", "all":["Leaf"]},
            "GLOBAL": {"type":"Selector", "now":"Proxy", "all":["Proxy", "AA Unused"]},
            "Proxy": {"type":"Selector", "now":"Canada", "all":["Canada", "AA Unused"]},
            "Leaf": {"type":"Trojan"}
        }}))
        .unwrap(),
        ..Default::default()
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    let (_, groups) = app.proxy_rows();
    let order: Vec<(&str, bool)> = groups
        .iter()
        .map(|(group, _)| (group.id.as_str(), group.expanded))
        .collect();
    assert_eq!(
        order,
        [
            ("Proxy", true),
            ("Canada", true),
            ("Canada01", true),
            ("AA Unused", false),
            ("GLOBAL", false),
        ]
    );
    let _ = app.ui_intent(Intent::ToggleGroup, "Canada", "");
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(app.snapshot.clone());
    let _ = app.update(Message::Finished(Box::new(reply)));
    let (_, groups) = app.proxy_rows();
    let order: Vec<(&str, bool)> = groups
        .iter()
        .map(|(group, _)| (group.id.as_str(), group.expanded))
        .collect();
    assert_eq!(
        order,
        [
            ("Proxy", true),
            ("Canada", false),
            ("Canada01", true),
            ("AA Unused", false),
            ("GLOBAL", false),
        ]
    );
    let mut global_snapshot = app.snapshot.clone();
    global_snapshot.mode = "global".into();
    global_snapshot.active_group = Some("GLOBAL".into());
    let _ = app.ui_intent(Intent::Navigate, "0", "");
    let _ = app.ui_intent(Intent::Navigate, "1", "");
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(global_snapshot);
    let _ = app.update(Message::Finished(Box::new(reply)));
    let (_, groups) = app.proxy_rows();
    let order: Vec<(&str, bool)> = groups
        .iter()
        .map(|(group, _)| (group.id.as_str(), group.expanded))
        .collect();
    assert_eq!(
        order,
        [
            ("GLOBAL", true),
            ("Proxy", true),
            ("Canada", true),
            ("Canada01", true),
            ("AA Unused", false),
        ]
    );
}

#[test]
fn switching_active_chain_collapses_only_auto_expanded_groups_and_reentering_proxies_resets() {
    let mut app = fixture(Page::Home);
    let _ = app.ui_intent(Intent::Navigate, "1", "");
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(Snapshot {
        running: true,
        mode: "rule".into(),
        active_group: Some("Proxy".into()),
        route_group: Some("Proxy".into()),
        proxies: serde_json::from_value(serde_json::json!({"proxies": {
            "Canada": {"type":"Selector", "now":"Canada01", "all":["Canada01", "ca-leaf"]},
            "Canada01": {"type":"URLTest", "now":"ca-leaf", "all":["ca-leaf"]},
            "Germany": {"type":"Selector", "now":"Germany01", "all":["Germany01", "de-leaf"]},
            "Germany01": {"type":"URLTest", "now":"de-leaf", "all":["de-leaf"]},
            "Proxy": {"type":"Selector", "now":"Germany", "all":["Germany", "Canada"]},
            "Streaming": {"type":"Selector", "now":"de-leaf", "all":["de-leaf"]},
            "ca-leaf": {"type":"Trojan"},
            "de-leaf": {"type":"Trojan"}
        }}))
        .unwrap(),
        ..Default::default()
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    let state = |app: &App| -> Vec<(String, bool)> {
        app.proxy_rows()
            .1
            .into_iter()
            .map(|(group, _)| (group.id.to_string(), group.expanded))
            .collect()
    };
    assert_eq!(
        state(&app),
        [
            ("Proxy".into(), true),
            ("Germany".into(), true),
            ("Germany01".into(), true),
            ("Canada".into(), false),
            ("Canada01".into(), false),
            ("Streaming".into(), false),
        ]
    );
    // Manually expand Streaming and manually collapse Canada (after expanding it once).
    let _ = app.ui_intent(Intent::ToggleGroup, "Streaming", "");
    let _ = app.ui_intent(Intent::ToggleGroup, "Canada", "");
    let _ = app.ui_intent(Intent::ToggleGroup, "Canada", "");
    assert_eq!(app.group_expansion.get("Streaming"), Some(&true));
    assert_eq!(app.group_expansion.get("Canada"), Some(&false));

    // A background refresh switching the route to Canada respects Canada's manual collapse,
    // closes auto-expanded Germany/Germany01, and keeps manually expanded Streaming open.
    let mut canada_snapshot = app.snapshot.clone();
    canada_snapshot
        .proxies
        .proxies
        .get_mut("Proxy")
        .unwrap()
        .now = "Canada".into();
    let mut poll = synchronized_reply(&app);
    poll.scope = Scope::Proxies;
    poll.snapshot = Some(canada_snapshot.clone());
    let _ = app.update(Message::Finished(Box::new(poll)));
    assert_eq!(
        state(&app),
        [
            ("Proxy".into(), true),
            ("Canada".into(), false),
            ("Canada01".into(), true),
            ("Germany".into(), false),
            ("Germany01".into(), false),
            ("Streaming".into(), true),
        ]
    );

    // Explicitly selecting Canada clears its manual collapse and resets its node page offset.
    app.group_offsets.insert("Canada".into(), PAGE_SIZE);
    app.group_offsets.insert("Proxy".into(), PAGE_SIZE);
    let mut selected = synchronized_reply(&app);
    selected.scope = Scope::Proxies;
    selected.selected_node = Some("Canada".into());
    selected.snapshot = Some(canada_snapshot.clone());
    let _ = app.update(Message::Finished(Box::new(selected)));
    assert!(!app.group_offsets.contains_key("Canada"));
    assert_eq!(app.group_offsets.get("Proxy"), Some(&PAGE_SIZE));
    assert_eq!(
        state(&app),
        [
            ("Proxy".into(), true),
            ("Canada".into(), true),
            ("Canada01".into(), true),
            ("Germany".into(), false),
            ("Germany01".into(), false),
            ("Streaming".into(), true),
        ]
    );

    // Manually collapse Canada again, then navigate to Subscriptions and back to Proxies:
    // manual overrides and node offsets reset so only the active chain is expanded.
    let _ = app.ui_intent(Intent::ToggleGroup, "Canada", "");
    let _ = app.ui_intent(Intent::Navigate, "2", "");
    assert!(app.group_expansion.is_empty());
    assert!(app.group_offsets.is_empty());
    let _ = app.ui_intent(Intent::Navigate, "1", "");
    let mut returned = synchronized_reply(&app);
    returned.scope = Scope::Proxies;
    returned.snapshot = Some(canada_snapshot);
    let _ = app.update(Message::Finished(Box::new(returned)));
    assert_eq!(
        state(&app),
        [
            ("Proxy".into(), true),
            ("Canada".into(), true),
            ("Canada01".into(), true),
            ("Germany".into(), false),
            ("Germany01".into(), false),
            ("Streaming".into(), false),
        ]
    );
}

#[test]
fn delayed_active_group_respects_manual_navigation_and_direct_mode() {
    let mut app = fixture(Page::Home);
    let _ = app.ui_intent(Intent::Navigate, "1", "");
    let mut reply = synchronized_reply(&app);
    reply.scope = Scope::Proxies;
    reply.snapshot = Some(Snapshot {
        running: true,
        mode: "direct".into(),
        proxies: serde_json::from_value(serde_json::json!({"proxies": {
            "Proxy": {"type":"Selector", "now":"Leaf", "all":["Leaf"]},
            "Leaf": {"type":"Trojan"}
        }}))
        .unwrap(),
        ..Default::default()
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(!app.proxy_rows().1.iter().any(|(group, _)| group.expanded));
    // Manually collapsing Proxy before rule mode arrives keeps Proxy collapsed.
    app.group_expansion.insert("Proxy".into(), false);
    let mut rule_reply = synchronized_reply(&app);
    rule_reply.scope = Scope::Proxies;
    let mut snapshot = app.snapshot.clone();
    snapshot.mode = "rule".into();
    snapshot.active_group = Some("Proxy".into());
    rule_reply.snapshot = Some(snapshot);
    let _ = app.update(Message::Finished(Box::new(rule_reply)));
    assert!(!app.proxy_rows().1[0].0.expanded);
}

#[test]
fn proxy_groups_default_to_all_and_keep_independent_node_pagination() {
    let mut app = fixture(Page::Proxies);
    let mut proxies = serde_json::Map::new();
    let names: Vec<_> = (0..125).map(|index| format!("Node {index:03}")).collect();
    for index in 0..9 {
        proxies.insert(
            format!("Group {index}"),
            serde_json::json!({"type":"Selector","now":names[0],"all":names}),
        );
    }
    app.snapshot.proxies = serde_json::from_value(serde_json::json!({"proxies":proxies})).unwrap();
    app.snapshot.active_group = Some("Group 8".into());
    let (total, groups) = app.proxy_rows();
    assert_eq!(total, 9);
    assert_eq!(groups.len(), 9);
    assert_eq!(groups[0].0.id, "Group 8");
    assert!(groups[0].0.next);
    assert_eq!(groups[0].1.len(), PAGE_SIZE / 2);
    assert!(groups[1..].iter().all(|(_, nodes)| nodes.is_empty()));
    let _ = app.ui_intent(Intent::GroupPage, "Group 8", "true");
    assert!(app.proxy_rows().1[0].0.previous);
    app.settings.proxy_groups_paginated = true;
    let (_, first_page) = app.proxy_rows();
    assert_eq!(first_page.len(), 8);
    assert_eq!(first_page.last().unwrap().0.id, "Group 6");
    app.list_offset = GROUP_PAGE_SIZE;
    let (_, last_page) = app.proxy_rows();
    assert_eq!(last_page.len(), 1);
    assert_eq!(last_page[0].0.id, "Group 7");
    app.settings.proxy_groups_paginated = false;
    assert_eq!(app.proxy_rows().1.len(), 9);
    app.query = "Group 7".into();
    assert_eq!(app.proxy_rows().1[0].0.id, "Group 7");
    app.query.clear();
    let _ = app.ui_intent(Intent::Navigate, "0", "");
    assert!(app.proxy_order.borrow().is_empty());
}

#[test]
fn group_pagination_button_dispatches_while_protected_and_tracks_saved_state() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    data.set_page(1);
    data.set_protected(true);
    track_targets(&window);
    let events = std::rc::Rc::new(RefCell::new(Vec::new()));
    let recorded = events.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| recorded.borrow_mut().push((intent, a, b)));
    window.show().unwrap();
    let mut app = fixture(Page::Proxies);
    app.busy = true;
    app.claude.protection_pending = Some(true);
    data.set_page_offset(GROUP_PAGE_SIZE as i32);
    data.set_previous(true);
    data.set_next(true);
    for (saved, requested) in [(false, "true"), (true, "false")] {
        data.set_groups_paginated(saved);
        let _ = window.window().take_snapshot().unwrap();
        click_target(&window, "group-pagination");
        assert_eq!(
            events.borrow_mut().pop(),
            Some((Intent::GroupPagination, requested.into(), "".into()))
        );
        let _ = app.ui_intent(Intent::GroupPagination, requested, "");
        assert!(matches!(
            app.queued_actions.pop_back(),
            Some(Action::GroupPagination(value)) if value != saved
        ));
    }
    for (target, expected) in [
        ("group-pagination-previous", "0"),
        ("group-pagination-next", "16"),
    ] {
        click_target(&window, target);
        assert_eq!(
            events.borrow_mut().pop(),
            Some((Intent::ListPage, expected.into(), "".into()))
        );
    }
    window.hide().unwrap();
}

#[test]
fn all_proxy_groups_are_scrollable_without_mounting_every_group() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    data.set_page(1);
    let mut models = ViewModels::default();
    models.attach(&data);
    models.set_groups(
        (0..500)
            .map(|index| {
                (
                    peko_client_ui::GroupItem {
                        id: format!("group-{index}").into(),
                        title: format!("Group {index}").into(),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            })
            .collect(),
    );
    track_targets(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    let mounted = TARGETS.with(|targets| {
        targets
            .borrow()
            .keys()
            .filter(|key| key.starts_with("group:"))
            .count()
    });
    assert!((1..100).contains(&mounted), "{mounted} mounted groups");
    assert_eq!(data.get_groups().row_count(), 500);
    data.set_scroll_proxies(-100_000.);
    let _ = window.window().take_snapshot().unwrap();
    let bounds = target_bounds("group:group-499");
    assert!(bounds[1] >= 0. && bounds[1] + bounds[3] <= 700.);
    window.hide().unwrap();
}

#[test]
fn subscription_pagination_preserves_access_to_the_last_profile_in_both_views() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let views = window.global::<peko_client_ui::PageViews>();
    let mut app = fixture(Page::Profiles);
    let template = app.profiles[0].clone();
    app.profiles = (0..240)
        .map(|index| {
            let mut profile = template.clone();
            profile.id = format!("profile-{index}");
            profile.name = format!("Profile {index}");
            profile
        })
        .collect();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);
    window.show().unwrap();
    app.present_slint(&data, &mut models);
    motion_frame(&window, 0);
    assert_eq!(data.get_profiles().row_count(), 240);
    assert!(!data.get_next());
    click_target(&window, "profiles-pagination");
    assert_eq!(
        events.borrow_mut().pop(),
        Some((Intent::ProfilePagination, "true".into(), "".into()))
    );

    app.settings.profiles_paginated = true;
    app.present_slint(&data, &mut models);
    motion_frame(&window, 0);
    assert_eq!(data.get_profiles().row_count(), PAGE_SIZE);
    assert!(data.get_next());
    click_target(&window, "profiles-pagination");
    assert_eq!(
        events.borrow_mut().pop(),
        Some((Intent::ProfilePagination, "false".into(), "".into()))
    );

    app.settings.profiles_paginated = false;
    app.list_offset = PAGE_SIZE;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_page_offset(), 0);
    assert_eq!(data.get_profiles().row_count(), 240);
    assert!(!data.get_next());
    for list_view in [false, true] {
        TARGETS.with(|targets| targets.borrow_mut().clear());
        let geometry = window.global::<UiGeometry>();
        geometry.set_revision(geometry.get_revision().wrapping_add(1));
        views.set_profiles_list(list_view);
        data.set_scroll_profiles(0.);
        motion_frame(&window, 0);
        let first = target_bounds("profile:profile-0");
        let footer = target_bounds("profiles-pagination");
        assert!(first[1] + first[3] <= footer[1], "{first:?}, {footer:?}");
        click_target(&window, "profile-use:profile-0");
        assert_eq!(
            events.borrow_mut().pop(),
            Some((Intent::ActivateProfile, "profile-0".into(), "".into()))
        );
        let mounted = TARGETS.with(|targets| {
            targets
                .borrow()
                .keys()
                .filter(|key| key.starts_with("profile:"))
                .count()
        });
        assert!((1..100).contains(&mounted), "{mounted} mounted profiles");
        data.set_scroll_profiles(-100_000.);
        motion_frame(&window, 0);
        let bounds = target_bounds("profile:profile-239");
        assert!(bounds[1] >= 0. && bounds[1] + bounds[3] <= footer[1]);
    }
    window.hide().unwrap();
}

#[test]
fn console_rule_changes_update_clean_views_without_discarding_an_open_editor() {
    let mut app = fixture(Page::Rules);
    let mut reply = synchronized_reply(&app);
    let mut rules = ProfileRules::default();
    rules.custom.push(rule_manager::CustomRule {
        id: uuid::Uuid::new_v4().to_string(),
        rule: "DOMAIN,from-cli.test,DIRECT".into(),
        enabled: true,
    });
    reply
        .settings
        .rule_profiles
        .insert("fixture".into(), Arc::new(rules));
    reply.rule_document = app.rule_state.document.clone();
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(
        app.rule_state
            .draft
            .custom
            .iter()
            .any(|rule| rule.rule.contains("from-cli.test"))
    );
    let _ = app.ui_intent(Intent::RuleAdd, "", "");
    let _ = app.ui_intent(Intent::RulePayload, "unsaved.test", "");
    let mut reply = synchronized_reply(&app);
    reply.profiles.as_mut().unwrap().clear();
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert_eq!(
        app.rule_state.editor.as_ref().unwrap().payload,
        "unsaved.test"
    );
    assert_eq!(
        app.rule_state.document.as_ref().unwrap().profile_id,
        "fixture"
    );
    assert!(app.notice.contains("草稿"));
}

#[test]
fn fake_ip_projection_follows_dns_override_and_exposes_the_exclusion_page() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Settings);
    app.settings.dns_override = false;
    app.settings.fake_ip = true;
    app.settings.fake_ip_exclusions = vec![
        "+.example.test".into(),
        "ds.example.test".into(),
        "localhost".into(),
    ];
    app.settings.fake_ip_disabled_defaults = vec!["+.tailscale.com".into()];
    app.fake_ip_editor = true;
    app.fake_ip_input = "next.example.test".into();
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    assert!(!data.get_fake_ip());
    assert!(data.get_fake_ip_editor());
    assert_eq!(data.get_fake_ip_input().to_string(), "next.example.test");
    let rows = data.get_fake_ip_exclusions();
    assert_eq!(
        rows.row_count(),
        peko::config::DEFAULT_FAKE_IP_EXCLUSIONS.len() + 1
    );
    assert_eq!(rows.row_data(0).unwrap().domain, "+.example.test");
    assert_eq!(rows.row_data(0).unwrap().source, "用户自定义");
    assert_eq!(rows.row_data(1).unwrap().domain, "ds.example.test");
    assert_eq!(rows.row_data(2).unwrap().source, "用户自定义、DNS 覆盖");
    assert_eq!(
        rows.iter()
            .find(|row| row.domain == "+.lan")
            .unwrap()
            .source,
        "DNS 覆盖"
    );
    assert!(rows.iter().all(|row| row.domain != "+.tailscale.com"));
    assert_eq!(data.get_fake_ip_removed_defaults(), 1);

    app.settings.dns_override = true;
    app.present_slint(&data, &mut models);
    assert!(data.get_fake_ip());
    app.busy = true;
    let _ = app.ui_intent(Intent::DnsOverride, "false", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::DnsOverride(false))
    ));
    app.fake_ip_editor = false;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_fake_ip_exclusions().row_count(), 0);
    app.fake_ip_editor = true;
    app.visible = false;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_fake_ip_exclusions().row_count(), 0);
}

#[test]
fn fake_ip_add_validates_the_input_before_queueing_a_save() {
    let mut app = fixture(Page::Settings);
    app.busy = true;
    app.fake_ip_input = "bad name".into();
    let _ = app.ui_intent(Intent::FakeIpAdd, "", "");
    assert!(app.fake_ip_error.contains("只能包含"));
    assert!(app.queued_actions.is_empty());

    let _ = app.ui_intent(Intent::FakeIpInput, "+.ok.test", "");
    assert!(app.fake_ip_error.is_empty());
    let _ = app.ui_intent(Intent::FakeIpAdd, "", "");
    assert!(app.fake_ip_error.is_empty());
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::FakeIpAdd(values))
            if values == vec!["+.ok.test".to_owned()]
    ));

    app.fake_ip_input.clear();
    let _ = app.ui_intent(Intent::FakeIpAdd, "", "");
    assert!(app.fake_ip_error.contains("请输入"));

    app.fake_ip_input = "+.TAILSCALE.COM".into();
    let _ = app.ui_intent(Intent::FakeIpAdd, "", "");
    assert!(app.fake_ip_error.contains("已存在"));
    assert!(app.queued_actions.is_empty());
}

#[test]
fn fake_ip_remove_and_restore_use_stable_domains_and_keep_dns_override_required() {
    let mut app = fixture(Page::Settings);
    app.busy = true;
    let _ = app.ui_intent(Intent::FakeIpRemove, "+.tailscale.com", "");
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::FakeIpRemove(domain)) if domain == "+.tailscale.com"
    ));
    let _ = app.ui_intent(Intent::FakeIpRemove, "0", "");
    assert!(app.queued_actions.is_empty());
    assert!(app.fake_ip_error.contains("未找到"));

    app.settings.fake_ip_disabled_defaults = vec!["+.tailscale.com".into()];
    let _ = app.ui_intent(Intent::FakeIpRestoreDefaults, "", "");
    assert!(app.fake_ip_error.is_empty());
    assert!(matches!(
        app.queued_actions.pop_back(),
        Some(Action::FakeIpRestoreDefaults)
    ));
    app.settings.dns_override = false;
    for (intent, domain) in [
        (Intent::FakeIpRemove, "localhost"),
        (Intent::FakeIpRestoreDefaults, ""),
    ] {
        let _ = app.ui_intent(intent, domain, "");
        assert!(app.fake_ip_error.contains("请先开启"));
        assert!(app.queued_actions.is_empty());
    }
}

#[test]
fn rule_sets_show_update_errors_and_inactive_references() {
    use peko_client_core::config::rule_sets::*;
    use peko_desktop_protocol::Intent;

    let mut app = fixture(Page::Rules);
    app.presentation_language = Language::English;
    app.profiles.push(Profile {
        id: "inactive".into(),
        name: "Inactive subscription".into(),
        ..app.profiles[0].clone()
    });
    let doc =
        rule_manager::Document::from_raw("inactive", false, "proxies: []\nrules: ['MATCH,DIRECT']")
            .unwrap();
    app.rule_state
        .load(Arc::new(doc), Arc::new(ProfileRules::default()));

    let id = RuleSetId(uuid::Uuid::new_v4());
    let mut catalog = Catalog {
        generation: 7,
        ..Catalog::default()
    };
    catalog.sets.push(RuleSet {
        id,
        label: "Set".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        revision: Some([1; 32]),
        preset: None,
    });
    catalog.status.insert(
        id,
        RuleSetStatus {
            id,
            last_success_unix: Some(1_800_000_000),
            last_error: Some("无效文本规则集".into()),
            pending_activation: true,
        },
    );
    catalog.bindings.insert(
        "inactive".into(),
        vec![Binding {
            set_id: id,
            target: "DIRECT".into(),
        }],
    );
    app.rule_library.accept(rule_library::Reply {
        catalog: Ok(catalog),
        effect: None,
        critical: false,
    });
    let _ = app.intent(Intent::RuleSetToggle, "", "");
    let _ = app.intent(Intent::RuleSetSelect, &id.0.to_string(), "");
    assert_eq!(app.rule_library.selected, Some(id));
    assert_eq!(app.rule_library.catalog.references(id), ["inactive"]);
    let status = &app.rule_library.catalog.status[&id];
    assert_eq!(status.last_success_unix, Some(1_800_000_000));
    assert!(status.last_error.is_some() && status.pending_activation);
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);
    let _ = app.intent(Intent::RuleSetName, "Draft name", "");
    let _ = app.intent(Intent::RuleSetSource, "https://example.test/rules.txt", "");
    let _ = app.intent(Intent::RuleSetFormat, "text", "");
    let _ = app.intent(Intent::RuleSetFormat, "unsupported", "");
    app.present(&data, &mut models);
    assert_eq!(data.get_rule_set_format(), "text");
    assert_eq!(data.get_rule_set_name(), "Draft name");
    assert_eq!(data.get_rule_set_source(), "https://example.test/rules.txt");
    assert_eq!(data.get_rule_set_error(), "Unknown rule set format");

    let _ = app.intent(Intent::RuleSetTarget, "invalid,target", "");
    let _ = app.intent(Intent::RuleSetBind, "", "");
    assert_eq!(app.rule_library.target, "invalid,target");
    assert_eq!(
        app.rule_library.catalog.bindings["inactive"][0].target,
        "DIRECT"
    );

    assert!(app.queued_actions.is_empty());

    app.present(&data, &mut models);
    assert_eq!(data.get_rule_set_target(), "invalid,target");
    assert_eq!(data.get_rule_set_error(), "Invalid rule set target policy");
    assert_eq!(
        data.get_rule_set_references(),
        "Inactive subscription (inactive)"
    );
    assert_eq!(data.get_rule_set_last_error(), "无效文本规则集");
    assert!(!data.get_rule_set_last_success().is_empty());
    assert!(data.get_rule_set_pending() && data.get_rule_set_selected_pending());
    assert!(!data.get_rule_set_can_remove());

    app.busy = true;
    let _ = app.intent(Intent::RuleSetTarget, "Removed policy", "");
    let _ = app.intent(Intent::RuleSetBind, "", "");
    assert!(matches!(
        app.queued_actions.pop_front().map(|action| match action {
            Action::RuleLibrary(command) => *command,
            other => panic!("unexpected action: {other:?}"),
        }),
        Some(peko_client_runtime::control::Command::RuleSetBindings {
            profile_id, bindings, expected: 7,
        }) if profile_id == "inactive" && bindings == [Binding { set_id: id, target: "Removed policy".into() }]
    ));

    let mut reply = synchronized_reply(&app);
    reply.rule_document = app.rule_state.document.clone();
    reply.rule_library = Some(rule_library::Reply {
        catalog: Ok(app.rule_library.catalog.clone()),
        effect: Some(Err("The target policy no longer exists".into())),
        critical: false,
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    app.present(&data, &mut models);
    assert_eq!(data.get_rule_set_target(), "Removed policy");
    assert_eq!(data.get_rule_set_current_target(), "DIRECT");
    assert_eq!(
        data.get_rule_set_error(),
        "The target policy no longer exists"
    );
}

#[test]
fn library_recovery_failure_uses_the_desktop_critical_notice() {
    let mut app = fixture(Page::Rules);
    let mut reply = synchronized_reply(&app);
    reply.rule_library = Some(rule_library::Reply {
        catalog: Ok(Default::default()),
        effect: Some(Err("原运行配置恢复失败，请检查内核运行状态".into())),
        critical: true,
    });
    let _ = app.update(Message::Finished(Box::new(reply)));
    assert!(app.notice_critical);
    assert!(app.notice.contains("原运行配置恢复失败"));
}

#[test]
fn rule_library_supports_dustinwin_presets_schemes_and_refresh_all_actions() {
    use peko::config::rule_sets::{
        Behavior, Catalog, Format, RuleSet, RuleSetBatchImportResult, RuleSetId,
        RuleSetRefreshAllResult, RuleSetSource,
    };
    use peko_desktop_protocol::Intent;

    let mut app = fixture(Page::Rules);
    app.rule_library.accept(rule_library::Reply {
        catalog: Ok(Catalog {
            generation: 4,
            sets: vec![RuleSet {
                id: RuleSetId(uuid::Uuid::new_v4()),
                label: "Ads".into(),
                source: RuleSetSource::Https(
                    "https://github.com/DustinWin/ruleset_geodata/releases/download/mihomo-ruleset/ads.mrs"
                        .parse()
                        .unwrap(),
                ),
                format: Format::Mrs,
                behavior: Behavior::Domain,
                preset: Some("dustinwin:ads:mrs".into()),
                revision: Some([1; 32]),
            }],
            bindings: Default::default(),
            status: Default::default(),
        }),
        effect: None,
        critical: false,
    });
    let _ = app.intent(Intent::RuleSetToggle, "", "");

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);

    let _ = app.intent(Intent::RuleSetImportMode, "preset", "");
    let _ = app.intent(Intent::RuleSetPreset, "AI 平台 (ai)", "");
    app.present(&data, &mut models);
    assert_eq!(data.get_rule_set_import_mode(), "preset");
    assert_eq!(data.get_rule_set_format(), "mrs");
    assert!(data.get_rule_set_preset_options().row_count() >= 25);

    app.busy = true;
    let _ = app.intent(Intent::RuleSetPresetImport, "", "");
    assert!(matches!(
        app.queued_actions.pop_front().map(|action| match action {
            Action::RuleLibrary(command) => *command,
            other => panic!("unexpected action: {other:?}"),
        }),
        Some(peko_client_runtime::control::Command::RuleSetImportPresets {
            keys,
            format: Format::Mrs,
            expected: 4,
        }) if keys == ["ai"]
    ));

    let _ = app.intent(Intent::RuleSetImportMode, "scheme", "");
    let _ = app.intent(Intent::RuleSetScheme, "dustinwin-light", "");
    let _ = app.intent(Intent::RuleSetSchemeProxy, "Proxy", "");
    let _ = app.intent(Intent::RuleSetSchemeApply, "", "");
    assert!(matches!(
        app.queued_actions.pop_front().map(|action| match action {
            Action::RuleLibrary(command) => *command,
            other => panic!("unexpected action: {other:?}"),
        }),
        Some(peko_client_runtime::control::Command::RuleSetApplyScheme {
            scheme_id,
            proxy_target,
            direct_target: Some(direct),
            reject_target: Some(reject),
            format: Format::Mrs,
            expected: 4,
            ..
        }) if scheme_id == "dustinwin-light" && proxy_target == "Proxy" && direct == "DIRECT" && reject == "REJECT"
    ));

    let _ = app.intent(Intent::RuleSetRefreshAll, "", "");
    assert!(matches!(
        app.queued_actions.pop_front().map(|action| match action {
            Action::RuleLibrary(command) => *command,
            other => panic!("unexpected action: {other:?}"),
        }),
        Some(peko_client_runtime::control::Command::RuleSetRefreshAll)
    ));

    app.rule_library.accept(rule_library::Reply {
        catalog: Ok(app.rule_library.catalog.clone()),
        effect: Some(Ok(rule_library::Effect::BatchImported(
            RuleSetBatchImportResult {
                imported: vec![RuleSetId(uuid::Uuid::new_v4())],
                reused: Vec::new(),
                skipped_unchanged: 2,
            },
        ))),
        critical: false,
    });
    app.present(&data, &mut models);
    assert!(data.get_rule_set_notice().contains("1"));
    assert!(data.get_rule_set_notice().contains("2"));

    app.rule_library.accept(rule_library::Reply {
        catalog: Ok(app.rule_library.catalog.clone()),
        effect: Some(Ok(rule_library::Effect::RefreshedAll(
            RuleSetRefreshAllResult {
                updated: 1,
                unchanged: 3,
                failed: Vec::new(),
            },
        ))),
        critical: false,
    });
    app.present(&data, &mut models);
    assert!(data.get_rule_set_notice().contains("1"));
    assert!(data.get_rule_set_notice().contains("3"));
}

#[test]
fn geo_source_and_fake_ip_filter_preset_intents_respect_state_and_protection() {
    use peko_client_core::config::FakeIpFilterPreset;
    use peko_client_core::geodata::GeoSource;
    use peko_desktop_protocol::Intent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.settings.dns_override = true;
    app.settings.fake_ip = true;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_geo_source(), "MetaCubeX");
    assert_eq!(data.get_geo_source_options().row_count(), 3);
    assert_eq!(data.get_fake_ip_filter_preset(), "关闭");
    assert_eq!(data.get_fake_ip_filter_preset_options().row_count(), 3);

    // Language switch updates projected labels and resolves localized values.
    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_geo_source(), "MetaCubeX");
    assert_eq!(data.get_fake_ip_filter_preset(), "Off");

    // Selecting current value is a no-op even when busy.
    app.busy = true;
    let _ = app.intent(Intent::FakeIpFilterPreset, "Off", "");
    assert!(app.queued_actions.is_empty());

    // Selecting a new Fake-IP preset queues Action::FakeIpFilterPreset.
    let _ = app.intent(Intent::FakeIpFilterPreset, "DustinWin Lite", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::FakeIpFilterPreset(
            FakeIpFilterPreset::DustinWinLite
        ))
    ));

    // Selecting current GeoSource is a no-op; switching updates notice when finished.
    app.busy = false;
    let _ = app.intent(Intent::GeoSource, "MetaCubeX", "");
    assert!(!app.geo_updating);
    let _ = app.update(Message::GeoSourceFinished(Ok(())));
    assert!(!app.error);
    assert_eq!(data.get_geo_source(), "MetaCubeX");

    // Both intents are blocked when Claude protection is active.
    app.busy = true;
    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::FakeIpFilterPreset, "DustinWin Full", "");
    let _ = app.intent(Intent::GeoSource, "DustinWin Full", "");
    assert!(app.queued_actions.is_empty());
    assert!(
        GeoSource::ALL.contains(&GeoSource::DustinWinAll)
            && FakeIpFilterPreset::ALL.contains(&FakeIpFilterPreset::DustinWin)
    );
}

#[test]
fn dns_quick_toggle_intents_project_dispatch_and_respect_protection() {
    use peko_desktop_protocol::Intent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.settings.dns_override = true;
    app.settings.dns_anti_pollution = true;
    app.settings.fake_ip_exclude_cn = true;
    app.settings.fake_ip_exclude_private = true;
    app.present_slint(&data, &mut models);
    assert!(data.get_dns_anti_pollution());
    assert!(data.get_fake_ip_exclude_cn());
    assert!(data.get_fake_ip_exclude_private());

    app.settings.dns_override = false;
    app.present_slint(&data, &mut models);
    assert!(!data.get_dns_anti_pollution());
    assert!(data.get_fake_ip_exclude_cn());
    assert!(data.get_fake_ip_exclude_private());

    app.settings.dns_override = true;
    app.busy = true;
    let _ = app.intent(Intent::DnsAntiPollution, "false", "");
    let _ = app.intent(Intent::FakeIpExcludeCn, "false", "");
    let _ = app.intent(Intent::FakeIpExcludePrivate, "false", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::DnsAntiPollution(false))
    ));
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::FakeIpExcludeCn(false))
    ));
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::FakeIpExcludePrivate(false))
    ));

    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::DnsAntiPollution, "true", "");
    let _ = app.intent(Intent::FakeIpExcludeCn, "true", "");
    let _ = app.intent(Intent::FakeIpExcludePrivate, "true", "");
    assert!(app.queued_actions.is_empty());
}

#[test]
fn dns_mode_intent_projects_default_smart_real_ip_switches_and_respects_protection() {
    use peko_client_core::config::DnsResolutionMode;
    use peko_desktop_protocol::Intent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    assert_eq!(app.settings.dns_mode, DnsResolutionMode::SmartRealIp);
    assert!(!app.settings.fake_ip);
    assert!(app.settings.dns_anti_pollution);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_dns_mode_options().row_count(), 2);
    assert_eq!(
        data.get_dns_mode(),
        DnsResolutionMode::SmartRealIp.label(Language::SimplifiedChinese)
    );
    assert_eq!(
        data.get_dns_mode_hint(),
        DnsResolutionMode::SmartRealIp.description(Language::SimplifiedChinese)
    );

    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_dns_mode(),
        DnsResolutionMode::SmartRealIp.label(Language::English)
    );

    // Selecting the current mode is a no-op.
    app.busy = true;
    let _ = app.intent(
        Intent::DnsMode,
        DnsResolutionMode::SmartRealIp.label(Language::English),
        "",
    );
    assert!(app.queued_actions.is_empty());

    // Accepts canonical slug, legacy aliases, localized label, and Chinese label.
    for value in [
        DnsResolutionMode::FakeIp.label(Language::English),
        "fake-ip",
        "hybrid-fake-ip",
        "global-fake-ip",
    ] {
        let _ = app.intent(Intent::DnsMode, value, "");
        assert!(matches!(
            app.queued_actions.pop_front(),
            Some(Action::DnsMode(DnsResolutionMode::FakeIp))
        ));
    }

    // Selecting FakeIp updates projection and hint.
    app.settings.set_dns_mode(DnsResolutionMode::FakeIp);
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_dns_mode(),
        DnsResolutionMode::FakeIp.label(Language::English)
    );
    assert_eq!(
        data.get_dns_mode_hint(),
        DnsResolutionMode::FakeIp.description(Language::English)
    );

    // Blocked while Claude protection is active.
    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::DnsMode, "smart-real-ip", "");
    assert!(app.queued_actions.is_empty());
}

#[test]
fn application_proxy_mode_intent_switches_off_whitelist_blacklist_rules_and_respects_protection() {
    use peko_client_core::desktop_application_rules::ApplicationProxyMode;
    use peko_desktop_protocol::Intent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::ApplicationProxy);
    assert_eq!(
        app.settings.desktop_application_proxy_mode,
        ApplicationProxyMode::Rules
    );
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_proxy_mode(), "rules");
    assert_eq!(data.get_application_proxy_mode_options().row_count(), 4);
    assert_eq!(data.get_application_proxy_mode_values().row_count(), 4);

    // Selecting current mode is a no-op.
    app.busy = true;
    let _ = app.intent(Intent::ApplicationProxyMode, "rules", "");
    assert!(app.queued_actions.is_empty());

    for (raw, expected) in [
        ("off", ApplicationProxyMode::Off),
        ("whitelist", ApplicationProxyMode::Whitelist),
        ("blacklist", ApplicationProxyMode::Blacklist),
        (
            ApplicationProxyMode::Off.label(Language::SimplifiedChinese),
            ApplicationProxyMode::Off,
        ),
    ] {
        let _ = app.intent(Intent::ApplicationProxyMode, raw, "");
        assert!(matches!(
            app.queued_actions.pop_front(),
            Some(Action::ApplicationProxyMode(mode)) if mode == expected
        ));
    }

    // Blocked while Claude protection is active.
    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::ApplicationProxyMode, "whitelist", "");
    assert!(app.queued_actions.is_empty());
}

#[test]
fn auto_switch_policy_intent_projects_options_and_respects_protection() {
    use peko_client_core::config::AutoSwitchPolicy;
    use peko_desktop_protocol::Intent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.present_slint(&data, &mut models);

    assert_eq!(data.get_auto_switch_policy_options().row_count(), 4);
    assert_eq!(data.get_auto_switch_policy(), "均衡（推荐）");
    assert!(!data.get_auto_switch_policy_hint().is_empty());

    // Selecting current policy is a no-op even when busy.
    app.busy = true;
    let _ = app.intent(Intent::AutoSwitchPolicy, "均衡（推荐）", "");
    assert!(app.queued_actions.is_empty());

    // Selecting another policy queues Action::AutoSwitchPolicy.
    let _ = app.intent(Intent::AutoSwitchPolicy, "稳健（少切换）", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::AutoSwitchPolicy(AutoSwitchPolicy::Conservative))
    ));

    // Language switch updates projected labels and resolves English values.
    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_auto_switch_policy(), "Balanced (Recommended)");
    let _ = app.intent(Intent::AutoSwitchPolicy, "Sensitive (Hedged)", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::AutoSwitchPolicy(AutoSwitchPolicy::Sensitive))
    ));

    // Blocked when Claude protection is active.
    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::AutoSwitchPolicy, "Classic (Probe only)", "");
    assert!(app.queued_actions.is_empty());
}

#[test]
fn core_log_level_intent_defaults_to_warn_and_respects_protection() {
    use peko_client_core::config::LogLevel;
    use peko_desktop_protocol::Intent;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.present_slint(&data, &mut models);

    assert_eq!(data.get_core_log_level_options().row_count(), 5);
    assert_eq!(data.get_core_log_level(), "警告 (WARN)");
    assert!(!data.get_core_log_level_hint().is_empty());

    // Selecting current log level is a no-op even when busy.
    app.busy = true;
    let _ = app.intent(Intent::CoreLogLevel, "警告 (WARN)", "");
    assert!(app.queued_actions.is_empty());

    // Selecting another log level queues Action::LogLevel.
    let _ = app.intent(Intent::CoreLogLevel, "调试 (DEBUG)", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::LogLevel(LogLevel::Debug))
    ));

    // Language switch updates projected labels and resolves English values.
    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_core_log_level(), "Warning (WARN)");
    let _ = app.intent(Intent::CoreLogLevel, "Silent (SILENT)", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::LogLevel(LogLevel::Silent))
    ));

    // Blocked when Claude protection is active.
    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::CoreLogLevel, "Error (ERROR)", "");
    assert!(app.queued_actions.is_empty());
}

#[test]
fn group_auto_switch_policy_projects_only_on_auto_groups_and_dispatches_overrides() {
    use peko::api::{Proxies, Proxy};
    use peko_client_core::config::AutoSwitchPolicy;
    use peko_desktop_protocol::Intent;

    let _surface = ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Proxies);
    app.snapshot.running = true;
    app.snapshot.mode = "rule".into();
    app.snapshot.proxies = Proxies {
        proxies: BTreeMap::from([
            (
                "AutoTest".into(),
                Proxy {
                    kind: "Auto".into(),
                    now: "node-a".into(),
                    all: vec!["node-a".into()],
                    ..Default::default()
                },
            ),
            (
                "Backup".into(),
                Proxy {
                    kind: "Fallback".into(),
                    now: "node-a".into(),
                    all: vec!["node-a".into()],
                    ..Default::default()
                },
            ),
            (
                "LB".into(),
                Proxy {
                    kind: "LoadBalance".into(),
                    now: "".into(),
                    all: vec!["node-a".into()],
                    ..Default::default()
                },
            ),
            (
                "Latency".into(),
                Proxy {
                    kind: "URLTest".into(),
                    now: "node-a".into(),
                    all: vec!["node-a".into()],
                    ..Default::default()
                },
            ),
            (
                "Manual".into(),
                Proxy {
                    kind: "Selector".into(),
                    now: "node-a".into(),
                    all: vec!["node-a".into()],
                    ..Default::default()
                },
            ),
        ]),
    };
    app.settings
        .set_group_auto_switch_policy("AutoTest", Some(AutoSwitchPolicy::Sensitive));
    app.present_slint(&data, &mut models);

    assert_eq!(data.get_group_auto_switch_policy_options().row_count(), 5);
    assert_eq!(
        data.get_group_auto_switch_policy_ids()
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>(),
        ["", "balanced", "conservative", "sensitive", "classic"]
    );
    assert_eq!(
        data.get_group_auto_switch_policy_options()
            .row_data(0)
            .unwrap(),
        "跟随全局（均衡）"
    );

    let groups = data.get_groups();
    let row = |id: &str| groups.iter().find(|group| group.id.as_str() == id).unwrap();
    assert!(row("AutoTest").switch_policy_available);
    assert_eq!(row("AutoTest").switch_policy, "sensitive");
    assert_eq!(row("AutoTest").switch_policy_label, "灵敏");
    assert!(row("Latency").switch_policy_available);
    assert_eq!(row("Latency").switch_policy, "");
    assert_eq!(row("Latency").switch_policy_label, "跟随全局");
    assert!(row("Backup").switch_policy_available);
    assert!(!row("LB").switch_policy_available);
    assert!(!row("Manual").switch_policy_available);

    // Selecting current effective policy is a no-op; empty or inherit resets an override.
    app.busy = true;
    let _ = app.intent(Intent::GroupAutoSwitchPolicy, "Latency", "");
    assert!(app.queued_actions.is_empty());
    let _ = app.intent(Intent::GroupAutoSwitchPolicy, "Latency", "conservative");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::GroupAutoSwitchPolicy(ref group, Some(AutoSwitchPolicy::Conservative))) if group == "Latency"
    ));
    let _ = app.intent(Intent::GroupAutoSwitchPolicy, "AutoTest", "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::GroupAutoSwitchPolicy(ref group, None)) if group == "AutoTest"
    ));

    // Render ProxiesPage headlessly and click an automatic group's strategy popup.
    let events = pointer_events(&window);
    data.set_ready(true);
    window.show().unwrap();
    motion_frame(&window, 300);

    TARGETS.with(|targets| {
        let targets = targets.borrow();
        assert!(targets.contains_key("group-switch-policy:AutoTest"));
        assert!(targets.contains_key("group-switch-policy:Latency"));
        assert!(targets.contains_key("group-switch-policy:Backup"));
        assert!(!targets.contains_key("group-switch-policy:LB"));
        assert!(!targets.contains_key("group-switch-policy:Manual"));
        let popup = targets["popup:group-switch-policy:Latency"];
        assert!(popup[0] >= 0.0 && popup[0] + popup[2] <= 950.0);
    });

    click_target(&window, "group-switch-policy:Latency");
    motion_frame(&window, 300);
    click_popup_target(
        &window,
        "group-switch-policy:Latency",
        "option:group-switch-policy:Latency/2",
    );
    assert_eq!(
        events.borrow().as_slice(),
        &[(
            peko_client_ui::Intent::GroupAutoSwitchPolicy,
            "Latency".into(),
            "conservative".into()
        )]
    );
    window.hide().unwrap();

    // Blocked when Claude protection is active.
    app.settings.claude_protection =
        Some(Arc::new(peko::claude_check::protection::Protection::new(
            app.settings.active_profile.clone().unwrap(),
            "node".into(),
            peko::claude_check::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
    let _ = app.intent(Intent::GroupAutoSwitchPolicy, "Latency", "classic");
    assert!(app.queued_actions.is_empty());
}

#[test]
fn local_backup_scope_is_visible_before_apply() {
    use peko_client_runtime::{config::backup::RestoreScope, engine::RestorePreview};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    let settings = serde_json::to_value(&app.settings).unwrap();
    app.present_slint(&data, &mut models);
    assert!(!data.get_backup_portable());

    let _ = app.ui_intent(Intent::BackupScope, "portable", "");
    app.present_slint(&data, &mut models);
    assert!(data.get_backup_portable());

    let ticket = uuid::Uuid::new_v4();
    let preview = || {
        backup::Reply::Previewed(
            RestoreScope::PortableSettingsAndProfiles,
            Ok(RestorePreview {
                ticket,
                base_revision: 17,
                profiles_to_add: 2,
                profiles_to_update: 1,
                renamed: vec!["Sample (2)".into()],
                warnings: vec!["归档未包含本地提供者文件或订阅扩展".into()],
            }),
        )
    };
    let _ = app.update(Message::BackupDone(preview()));
    app.present_slint(&data, &mut models);
    let text = data.get_modal_description();
    assert!(text.contains("Subscriptions and portable settings"));
    assert!(text.contains("Subscriptions to add 2"));
    assert!(text.contains("to update 1"));
    assert!(text.contains("Sample (2)"));
    assert!(text.contains("The archive does not include local provider files"));
    assert!(app.queued_actions.is_empty());
    let _ = app.update(Message::CancelConfirm);
    let _ = app.update(Message::Confirm);
    assert!(app.queued_actions.is_empty());
    assert_eq!(serde_json::to_value(&app.settings).unwrap(), settings);

    let _ = app.update(Message::BackupDone(preview()));
    app.busy = true;
    let _ = app.update(Message::Confirm);
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::RestoreBackup { ticket: applied, expected: 17 }) if applied == ticket
    ));
    assert!(app.confirmation.is_none());

    let mut stale = synchronized_reply(&app);
    stale.notice = Err("恢复预览已失效，请重新打开备份".into());
    let _ = app.update(Message::Finished(Box::new(stale)));
    app.present_slint(&data, &mut models);
    assert!(app.confirmation.is_none());
    assert!(
        data.get_notice()
            .contains("The restore preview has expired. Open the backup again")
    );
}

#[test]
fn remote_backup_keeps_last_receipt_and_downloads_only_to_preview() {
    use peko_client_runtime::{
        control::Command,
        engine::{
            RestorePreview,
            backup_remote::{BackupDestination, BackupReceipt},
        },
    };
    use peko_desktop_protocol::{
        BackupRemoteAction, BackupRemoteRequest, BackupRemoteTarget, BackupSnippetService,
    };

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.settings.language = LanguagePreference::English;
    app.presentation_language = Language::English;
    let settings_before = serde_json::to_value(&app.settings).unwrap();
    let receipt = BackupReceipt {
        destination: BackupDestination::GithubGist,
        object_id: "test123".into(),
    };
    let _ = app.update(Message::BackupDone(backup::Reply::RemoteUploaded(Ok(
        receipt,
    ))));
    let _ = app.update(Message::BackupDone(backup::Reply::RemoteUploaded(Err(
        "Could not complete the remote backup request".into(),
    ))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_backup_remote_service(), "github");
    assert_eq!(data.get_backup_remote_id(), "test123");

    let request = BackupRemoteRequest {
        action: BackupRemoteAction::Preview,
        target: BackupRemoteTarget::Snippet {
            service: BackupSnippetService::Gitee,
            object_id: " manual456 ".into(),
            token: "test-only-token".into(),
            passphrase: "test-only-passphrase".into(),
        },
    };
    let scope = RestoreScope::PortableSettingsAndProfiles;
    let operation = backup::remote_command(request, scope, Language::English).unwrap();
    assert!(matches!(
        operation,
        Command::BackupRemotePreview { receipt, scope: received, .. }
            if matches!(receipt.destination, BackupDestination::GiteeSnippet)
                && receipt.object_id == "manual456" && received == scope
    ));

    let ticket = uuid::Uuid::new_v4();
    let _ = app.update(Message::BackupDone(backup::Reply::Previewed(
        scope,
        Ok(RestorePreview {
            ticket,
            base_revision: 18,
            profiles_to_add: 1,
            profiles_to_update: 0,
            renamed: Vec::new(),
            warnings: Vec::new(),
        }),
    )));
    app.present_slint(&data, &mut models);
    assert!(
        data.get_modal_description()
            .contains("Subscriptions and portable settings")
    );
    assert!(app.queued_actions.is_empty());
    let _ = app.update(Message::CancelConfirm);
    let _ = app.update(Message::Confirm);
    assert!(app.queued_actions.is_empty());
    assert_eq!(
        serde_json::to_value(&app.settings).unwrap(),
        settings_before
    );
    assert!(!format!("{:?}", app.backup_receipt).contains("test-only"));
}

#[test]
fn pac_settings_shows_effective_revision() {
    use peko::engine::{PacEffective, PacSource, PacStatus};
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Tests);
    app.presentation_language = Language::English;

    let mut status = PacStatus {
        source: PacSource::subscription("https://example.test/rules.txt", true).unwrap(),
        effective: PacEffective::Cached,
        revision: Some("a".repeat(64)),
        rules: 4,
        exceptions: 1,
        last_success_unix: Some(1_700_000_000),
        last_error: Some("PAC 订阅下载失败".into()),
        ..PacStatus::default()
    };
    app.pac_settings
        .accept(pac_settings::Reply::fixture(status.clone()));
    let _ = app.ui_intent(Intent::PacUrl, "https://example.test/draft.txt", "");
    app.pac_settings
        .accept(pac_settings::Reply::fixture(status.clone()));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_pac_revision(), "a".repeat(64).as_str());
    assert_eq!(data.get_pac_url(), "https://example.test/draft.txt");
    assert!(
        data.get_pac_source()
            .starts_with("https://example.test/rules.txt")
    );
    assert_eq!(data.get_pac_effective(), "Cached");
    assert_eq!(data.get_pac_counts(), "Rules: 4 · Exceptions: 1");
    assert_eq!(data.get_pac_last_success(), "2023-11-14 22:13 UTC");
    assert_eq!(
        data.get_pac_last_error(),
        "PAC subscription download failed"
    );

    status.effective = PacEffective::Partial;
    status.revision = None;
    app.pac_settings
        .accept(pac_settings::Reply::fixture(status));
    app.present_slint(&data, &mut models);
    assert!(data.get_pac_revision().is_empty());
    assert!(data.get_pac_counts().is_empty());
}

#[test]
fn cross_sub_lb_editor_delete_protection_and_group_health_render_cleanly() {
    use peko_client_core::api::{GroupFailoverInfo, GroupHealthSnapshot, GroupMemberHealthInfo};
    use peko_client_core::config::load_balance_groups::CrossSubLoadBalanceGroup;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Profiles);

    let sub_a = uuid::Uuid::from_u128(101).to_string();
    let sub_b = uuid::Uuid::from_u128(102).to_string();
    app.profiles = vec![
        Profile {
            id: sub_a.clone(),
            name: "机场 A".into(),
            source: "https://example.invalid/a.yaml".into(),
            updated: 1_700_000_000,
            usage: None,
            builtin: false,
            age_secret_key: None,
        },
        Profile {
            id: sub_b.clone(),
            name: "主配置 B".into(),
            source: "https://example.invalid/b.yaml".into(),
            updated: 1_700_000_000,
            usage: None,
            builtin: false,
            age_secret_key: None,
        },
    ];
    app.settings.active_profile = Some(sub_b.clone());
    app.settings.load_balance_groups.insert(
        sub_b.clone(),
        vec![CrossSubLoadBalanceGroup {
            id: uuid::Uuid::from_u128(202),
            name: "香港均衡".into(),
            sources: vec![sub_a.clone(), sub_b.clone()],
            include_filter: "香港|HK".into(),
            exclude_filter: "到期".into(),
            ..Default::default()
        }],
    );

    // Deleting a referenced subscription surfaces affected groups and navigates on confirm.
    let _ = app.confirm_delete(sub_a);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 1);
    assert!(data.get_modal_description().contains("香港均衡"));
    let _ = app.update(Message::Confirm);
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 20);
    assert_eq!(data.get_lb_group_name(), "香港均衡");
    assert_eq!(data.get_lb_include(), "香港|HK");
    assert_eq!(data.get_lb_exclude(), "到期");

    // Closing editor and opening group health diagnostics populates per-source members.
    let _ = app.ui_intent(Intent::LbAction, "close", "");
    let _ = app.ui_intent(Intent::GroupHealthOpen, "香港均衡", "");
    let session = app.group_health.as_ref().unwrap().session;
    let _ = app.update(Message::LoadBalanceReply(Box::new(
        load_balance::LbReply::HealthLoaded(
            session,
            Ok(Some(GroupHealthSnapshot {
                group: "香港均衡".into(),
                strategy: "round-robin".into(),
                health_policy_enabled: true,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                expected_status: "204".into(),
                interval_secs: 30,
                timeout_ms: 5000,
                lazy: true,
                matched_count: 2,
                healthy_count: 1,
                probing_count: 0,
                evicted_count: 1,
                group_status: "available".into(),
                members: vec![
                    GroupMemberHealthInfo {
                        source: "sub-a".into(),
                        source_label: Some("机场 A".into()),
                        name: "香港 01".into(),
                        proxy_type: "Shadowsocks".into(),
                        udp: true,
                        status: "healthy".into(),
                        consecutive_successes: 3,
                        consecutive_failures: 0,
                        last_delay_ms: Some(42),
                        last_error: None,
                        last_checked_at: Some("2026-12-09T10:00:00Z".into()),
                        reason: None,
                    },
                    GroupMemberHealthInfo {
                        source: "sub-b".into(),
                        source_label: Some("主配置 B".into()),
                        name: "香港 01".into(),
                        proxy_type: "Trojan".into(),
                        udp: false,
                        status: "evicted".into(),
                        consecutive_successes: 0,
                        consecutive_failures: 2,
                        last_delay_ms: None,
                        last_error: Some("connection refused".into()),
                        last_checked_at: Some("2026-12-09T10:00:01Z".into()),
                        reason: Some("consecutive-failures".into()),
                    },
                ],
                last_failover: Some(GroupFailoverInfo {
                    at: Some("2026-12-09T10:00:00Z".into()),
                    from_source: "sub-b".into(),
                    from_name: "香港 01".into(),
                    to_source: "sub-a".into(),
                    to_name: "香港 01".into(),
                    reason: "connection refused".into(),
                    succeeded: true,
                }),
            })),
        ),
    )));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_modal(), 21);
    assert_eq!(data.get_health_group_status(), "可用");
    assert!(data.get_health_failover_summary().contains("香港 01"));
    assert_eq!(data.get_health_members().row_count(), 2);
}

#[test]
fn auto_group_exposes_diagnostics_button_and_auto_quality_dialog() {
    use peko_client_core::api::{AutoMemberQuality, AutoQuality, Proxies, Proxy};
    use std::collections::BTreeMap;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Proxies);
    app.presentation_language = Language::SimplifiedChinese;
    app.snapshot.proxies = Proxies {
        proxies: BTreeMap::from([
            (
                "AutoBest".into(),
                Proxy {
                    kind: "Auto".into(),
                    now: "HK-01".into(),
                    test_url: "https://www.gstatic.com/generate_204".into(),
                    expected_status: "204".into(),
                    all: vec!["HK-01".into(), "SG-01".into()],
                    auto_quality: Some(AutoQuality {
                        last_switch_reason: Some("circuit_open".into()),
                        last_switch_at: Some(1_700_000_000),
                        members: BTreeMap::from([
                            (
                                "HK-01".into(),
                                AutoMemberQuality {
                                    circuit_state: "healthy".into(),
                                    effective_cost_ms: Some(42.0),
                                    rtt_ewma_ms: Some(38.0),
                                    jitter_ms: 3.0,
                                    ttfb_ewma_ms: Some(44.0),
                                    fail_rate: 0.0,
                                    throughput_kbps: Some(850.0),
                                },
                            ),
                            (
                                "SG-01".into(),
                                AutoMemberQuality {
                                    circuit_state: "open".into(),
                                    effective_cost_ms: None,
                                    rtt_ewma_ms: Some(90.0),
                                    jitter_ms: 15.0,
                                    ttfb_ewma_ms: None,
                                    fail_rate: 0.5,
                                    throughput_kbps: None,
                                },
                            ),
                        ]),
                    }),
                    ..Default::default()
                },
            ),
            (
                "HK-01".into(),
                Proxy {
                    kind: "AnyTLS".into(),
                    udp: true,
                    ..Default::default()
                },
            ),
            (
                "SG-01".into(),
                Proxy {
                    kind: "Trojan".into(),
                    udp: false,
                    ..Default::default()
                },
            ),
        ]),
    };

    let (_, groups) = app.proxy_rows();
    assert_eq!(groups.len(), 1);
    assert!(groups[0].0.health_available);

    let _ = app.ui_intent(Intent::GroupHealthOpen, "AutoBest", "");
    app.present_slint(&data, &mut models);

    assert_eq!(data.get_modal(), 21);
    assert_eq!(data.get_health_group_name(), "AutoBest");
    assert_eq!(data.get_health_group_status(), "可用");
    assert!(data.get_health_group_strategy().contains("HK-01"));
    assert!(data.get_health_failover_summary().contains("故障熔断切换"));
    assert_eq!(data.get_health_members().row_count(), 2);
}

#[test]
fn application_proxy_page_supports_global_scope_running_picker_and_named_groups() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko::engine::RunningProcess;
    use peko_client_core::desktop_application_rules::GLOBAL_PROFILE_ID;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Home);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    // Navigate directly to standalone Page::ApplicationProxy (index 10)
    let _ = app.ui_intent(Intent::Navigate, "10", "");
    assert_eq!(app.page, Page::ApplicationProxy);
    let mut doc = desktop_application_document(Status::NoRules);
    doc.rules.clear();
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);

    // Standalone page is NOT a modal (modal == 0) and lists Global scope first
    assert_eq!(data.get_modal(), 0);
    assert_eq!(
        data.get_application_rules_profile_ids()
            .row_data(0)
            .as_deref(),
        Some(GLOBAL_PROFILE_ID)
    );

    // Switch to global scope
    let _ = app.ui_intent(Intent::ApplicationRulesProfile, GLOBAL_PROFILE_ID, "");
    let mut global_doc = doc.clone();
    global_doc.profile = GLOBAL_PROFILE_ID.into();
    let _ = app.update(Message::ApplicationRulesLoaded(
        2,
        Ok(Some(global_doc.clone())),
    ));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_profile(), GLOBAL_PROFILE_ID);

    // Open running processes picker and add a versioned app + a plain app
    let _ = app.ui_intent(Intent::ApplicationRulesPickerToggle, "", "");
    let _ = app.update(Message::RunningProcessesLoaded(
        1,
        Ok(vec![
            RunningProcess {
                name: "Discord.exe".into(),
                path: r"C:\Apps\Discord\app-1.0.9163\Discord.exe".into(),
                suggested_match_dir: Some(r"C:\Apps\Discord".into()),
            },
            RunningProcess {
                name: "Code.exe".into(),
                path: r"C:\Apps\VSCode\Code.exe".into(),
                suggested_match_dir: None,
            },
        ]),
    ));
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_picker_open());
    assert_eq!(
        data.get_application_rules_running_processes().row_count(),
        2
    );

    let _ = app.ui_intent(
        Intent::ApplicationRulesPickerAdd,
        r"C:\Apps\Discord\app-1.0.9163\Discord.exe",
        "",
    );
    let _ = app.ui_intent(
        Intent::ApplicationRulesPickerAdd,
        r"C:\Apps\VSCode\Code.exe",
        "",
    );
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 2);
    let discord = data.get_application_rules_rows().row_data(0).unwrap();
    // Auto-selected DirectoryImage with suggested_match_dir
    assert_eq!(discord.match_mode, 1);
    assert_eq!(discord.match_directory.as_str(), r"C:\Apps\Discord");

    // Assign both rules to named group "AI 工具" and verify target sync across group
    let _ = app.ui_intent(Intent::ApplicationRulesGroupName, "AI 工具", "");
    let _ = app.ui_intent(
        Intent::ApplicationRulesGroupAssign,
        r"C:\Apps\Discord\app-1.0.9163\Discord.exe",
        "AI 工具",
    );
    let _ = app.ui_intent(
        Intent::ApplicationRulesGroupAssign,
        r"C:\Apps\VSCode\Code.exe",
        "AI 工具",
    );
    let ctx = data.get_application_rules_target_context().to_string();
    // Index 1 is Direct in targets
    let _ = app.ui_intent(
        Intent::ApplicationRulesTarget,
        r"C:\Apps\Discord\app-1.0.9163\Discord.exe",
        &format!("{ctx}:1"),
    );
    app.present_slint(&data, &mut models);
    let r0 = data.get_application_rules_rows().row_data(0).unwrap();
    let r1 = data.get_application_rules_rows().row_data(1).unwrap();
    assert_eq!(r0.group_name.as_str(), "AI 工具");
    assert_eq!(r1.group_name.as_str(), "AI 工具");
    assert_eq!(r0.target_label, r1.target_label);
    assert!(data.get_application_rules_dirty());
    assert!(data.get_application_rules_can_save());
}

#[test]
fn connection_route_app_navigates_to_application_proxy_and_adds_process_rule() {
    use peko::control::DesktopApplicationRulesStatus as Status;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Connections);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    let _ = app.ui_intent(Intent::ConnectionRouteApp, "curl.exe", "");
    assert_eq!(app.page, Page::ApplicationProxy);
    let mut doc = desktop_application_document(Status::NoRules);
    doc.rules.clear();
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    app.present_slint(&data, &mut models);

    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    let added = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(added.name.as_str(), "curl.exe");
    assert_eq!(added.match_mode, 2); // ProcessName
}

#[test]
fn desktop_application_picker_add_defaults_windows_apps_to_process_name() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko::engine::RunningProcess;

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::ApplicationProxy);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let mut doc = desktop_application_document(Status::NoRules);
    doc.rules.clear();
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    let _ = app.ui_intent(Intent::ApplicationRulesPickerToggle, "", "");
    let winapps_path = r"C:\Program Files\WindowsApps\Example.App_1.0.0.0_x64__hash\App.exe";
    let _ = app.update(Message::RunningProcessesLoaded(
        1,
        Ok(vec![RunningProcess {
            name: "App.exe".into(),
            path: winapps_path.into(),
            suggested_match_dir: None,
        }]),
    ));
    let _ = app.ui_intent(Intent::ApplicationRulesPickerAdd, winapps_path, "");
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    let row = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row.name.as_str(), "App.exe");
    assert_eq!(row.match_mode, 2);
}

#[test]
fn application_proxy_page_preserves_data_on_escape_delete_backspace_and_cancel_confirm() {
    use peko::control::CaptureStatus;
    use peko_client_core::application_scope::{Scope, ScopeMode};
    use slint::platform::{Key, WindowEvent};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let models = RefCell::new(ViewModels::default());
    models.borrow().attach(&data);
    let mut fixture = fixture(Page::Home);
    fixture.snapshot.tun = true;
    fixture.snapshot.mode = "rule".into();
    let app = std::rc::Rc::new(RefCell::new(fixture));
    let handler = app.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| {
            let _ = handler.borrow_mut().ui_intent(intent, &a, &b);
        });
    let present = || app.borrow().present_slint(&data, &mut models.borrow_mut());
    let dispatch_key = |key: Key| {
        window
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
        window
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
        present();
    };

    let _ = app.borrow_mut().ui_intent(Intent::Navigate, "10", "");
    assert_eq!(app.borrow().page, Page::ApplicationProxy);
    let doc = desktop_applied_rules_document("r1");
    let _ = app
        .borrow_mut()
        .update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    present();
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);

    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    assert!(!data.get_application_rules_profile_label().is_empty());

    // Escape, Delete, Backspace, and stray CancelConfirm before focusing search keep page data intact.
    dispatch_key(Key::Escape);
    dispatch_key(Key::Delete);
    dispatch_key(Key::Backspace);
    let _ = app.borrow_mut().ui_intent(Intent::CancelConfirm, "", "");
    present();
    assert!(app.borrow().application_rules.editor.is_some());
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    assert!(!data.get_application_rules_profile_label().is_empty());
    assert!(data.get_application_rules_query().is_empty());

    // Focus the search field and repeat Delete, Backspace, Escape.
    click_target(&window, "field:page-search");
    motion_frame(&window, 100);
    dispatch_key(Key::Delete);
    dispatch_key(Key::Backspace);
    dispatch_key(Key::Escape);
    assert!(app.borrow().application_rules.editor.is_some());
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    assert!(!data.get_application_rules_profile_label().is_empty());
    assert!(data.get_application_rules_query().is_empty());

    // Focus via focus-id revision and check Delete/Backspace again.
    data.set_focus_target("page-search".into());
    data.set_focus_revision(data.get_focus_revision().wrapping_add(1));
    motion_frame(&window, 100);
    dispatch_key(Key::Delete);
    dispatch_key(Key::Backspace);
    assert!(app.borrow().application_rules.editor.is_some());
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    // Escape closes the running-processes picker without dropping page rules.
    let _ = app
        .borrow_mut()
        .ui_intent(Intent::ApplicationRulesPickerToggle, "", "");
    present();
    assert!(data.get_application_rules_picker_open());
    dispatch_key(Key::Escape);
    assert!(!data.get_application_rules_picker_open());
    assert!(app.borrow().application_rules.editor.is_some());
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    // Opening capture modal from Page::ApplicationProxy and pressing Escape closes only the modal.
    let _ = app
        .borrow_mut()
        .ui_intent(Intent::ApplicationCaptureOpen, "", "");
    let _ = app.borrow_mut().update(Message::ApplicationCaptureLoaded(
        1,
        Ok(Some(capture_state(
            CaptureStatus::Stopped,
            vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude],
            None,
            Scope {
                mode: ScopeMode::All,
                app_ids: Default::default(),
            },
            None,
            1,
            true,
        ))),
    ));
    present();
    assert_eq!(data.get_modal(), 19);
    assert!(app.borrow().application_capture.editor.is_some());
    dispatch_key(Key::Escape);
    assert_eq!(data.get_modal(), 0);
    assert!(app.borrow().application_capture.editor.is_none());
    assert!(app.borrow().application_rules.editor.is_some());
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    // Control and function-key PUA characters in search queries are stripped.
    let _ = app.borrow_mut().ui_intent(
        Intent::ApplicationRulesSearch,
        "\u{007f}\u{0008}\u{f728}",
        "",
    );
    present();
    assert!(data.get_application_rules_query().is_empty());
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    window.hide().unwrap();
}

#[test]
fn application_proxy_page_reloads_rules_after_window_close_and_reopen() {
    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Home);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();
    #[cfg(target_os = "macos")]
    {
        app.mac_reopen_ready = true;
    }
    #[cfg(not(target_os = "macos"))]
    {
        app.tray_startup = Some(tray::Startup::new(
            Duration::from_millis(1),
            app.presentation_language,
        ));
    }

    let _ = app.ui_intent(Intent::Navigate, "10", "");
    let doc = desktop_applied_rules_document("r1");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    // Closing the window to Tray/Dock clears the editor without exiting.
    let id = runtime::window::Id::unique();
    let _ = app.update(Message::Window((
        id,
        runtime::window::Event::CloseRequested,
    )));
    assert!(!app.exiting);
    assert!(app.application_rules.editor.is_none());

    // Reopening via ShowWindow(Some(id)) recreates the editor and restores rows once loaded.
    let _ = app.update(Message::ShowWindow(Some(id)));
    assert!(app.application_rules.editor.is_some());
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    // Also verify ShowWindow(None) and Window Focused recovery when editor is absent.
    let _ = app.finish_application_rules(application_rules_view::Leave::Close);
    assert!(app.application_rules.editor.is_none());
    let _ = app.update(Message::ShowWindow(None));
    assert!(app.application_rules.editor.is_some());
    let _ = app.update(Message::ApplicationRulesLoaded(3, Ok(Some(doc.clone()))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 1);

    let _ = app.finish_application_rules(application_rules_view::Leave::Close);
    assert!(app.application_rules.editor.is_none());
    let _ = app.update(Message::Window((id, runtime::window::Event::Focused)));
    assert!(app.application_rules.editor.is_some());
    let _ = app.update(Message::ApplicationRulesLoaded(4, Ok(Some(doc))));
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_application_rules_rows().row_count(), 1);
    window.hide().unwrap();
}

#[test]
fn proxies_page_maps_synthesized_sub_prefix_and_filters_by_subscription() {
    use peko::api::{Proxies, Proxy};
    use sha2::{Digest, Sha256};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    let mut app = fixture(Page::Proxies);
    let sec_id = "sub-backup-id".to_owned();
    app.profiles.push(peko::config::Profile {
        id: sec_id.clone(),
        name: "备用机场".into(),
        source: "https://backup.example/sub".into(),
        updated: 0,
        usage: None,
        builtin: false,
        age_secret_key: None,
    });
    let hash = peko_client_core::file_hash::hex(Sha256::digest(sec_id.as_bytes()));
    let synth_group = format!("peko-sub-{}-Proxy", &hash[..8]);
    app.snapshot.proxies = Proxies {
        proxies: BTreeMap::from([
            (
                "MainProxy".into(),
                Proxy {
                    kind: "Selector".into(),
                    now: "HK-1".into(),
                    all: vec!["HK-1".into()],
                    ..Default::default()
                },
            ),
            (
                synth_group.clone().into(),
                Proxy {
                    kind: "Selector".into(),
                    now: "JP-1".into(),
                    all: vec!["JP-1".into()],
                    ..Default::default()
                },
            ),
        ]),
    };

    app.present_slint(&data, &mut models);
    assert!(data.get_proxy_sub_filter_options().row_count() >= 3);
    let (_, all_groups) = app.proxy_rows();
    assert_eq!(all_groups.len(), 2);
    let synth_row = all_groups
        .iter()
        .find(|(g, _)| g.id.as_str() == synth_group)
        .unwrap();
    assert_eq!(synth_row.0.title.as_str(), "[备用机场] Proxy");

    // Filter to only secondary subscription
    let _ = app.ui_intent(Intent::ProxySubFilter, &sec_id, "");
    let (_, filtered) = app.proxy_rows();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].0.id.as_str(), synth_group);
}

#[test]
fn auto_managed_groups_do_not_dispatch_select_node_and_active_route_is_marked() {
    use peko::api::{Proxies, Proxy};
    use peko_client_ui::{GroupItem, NodeItem, NodePair};

    let _surface = ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Proxies);
    app.snapshot.running = true;
    app.snapshot.mode = "rule".into();
    app.snapshot.active_group = Some("Proxy".into());
    app.snapshot.proxies = Proxies {
        proxies: BTreeMap::from([
            (
                "Proxy".into(),
                Proxy {
                    kind: "Selector".into(),
                    now: "Auto".into(),
                    all: vec!["Auto".into(), "shared-node".into()],
                    ..Default::default()
                },
            ),
            (
                "Auto".into(),
                Proxy {
                    kind: "URLTest".into(),
                    now: "shared-node".into(),
                    all: vec!["shared-node".into()],
                    ..Default::default()
                },
            ),
            (
                "AI".into(),
                Proxy {
                    kind: "LoadBalance".into(),
                    now: "".into(),
                    all: vec!["shared-node".into()],
                    ..Default::default()
                },
            ),
            (
                "Streaming".into(),
                Proxy {
                    kind: "Selector".into(),
                    now: "shared-node".into(),
                    all: vec!["shared-node".into()],
                    ..Default::default()
                },
            ),
        ]),
    };

    let (_, groups) = app.proxy_rows();
    let by_id = |id: &str| {
        groups
            .iter()
            .find(|(g, _)| g.id.as_str() == id)
            .map(|(g, _)| (g.active_route, g.auto_managed))
            .unwrap()
    };
    assert_eq!(by_id("Proxy"), (true, false));
    assert_eq!(by_id("Auto"), (true, true));
    assert_eq!(by_id("AI"), (false, true));
    assert_eq!(by_id("Streaming"), (false, false));

    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    models.set_groups(vec![(
        GroupItem {
            id: "AI".into(),
            title: "AI".into(),
            expanded: true,
            auto_managed: true,
            active_route: false,
            ..Default::default()
        },
        vec![NodePair {
            left: NodeItem {
                group: "AI".into(),
                name: "lb-node".into(),
                kind: "AnyTLS".into(),
                valid: true,
                ..Default::default()
            },
            ..Default::default()
        }],
    )]);
    let events = std::rc::Rc::new(RefCell::new(Vec::new()));
    let recorded = events.clone();
    track_targets(&window);
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, a, b| recorded.borrow_mut().push((intent, a, b)));
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target_at(&window, "node:lb-node", 0.15, 0.2);
    assert!(
        events.borrow().is_empty(),
        "auto-managed groups must not dispatch select-node when a card is clicked"
    );
    click_target(&window, "node-delay:lb-node");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::NodeDelay, "lb-node".into(), "".into())]
    );
    window.hide().unwrap();
}

fn sample_doctor_report(language: Language) -> peko_client_core::doctor::DoctorReport {
    use peko_client_core::doctor::{
        ActionKind, Category, CheckResult, DoctorReport, EvidenceEntry, FixTier, Remediation,
        Status,
    };
    let checks = vec![
        CheckResult::pass(
            "install.resources",
            Category::Install,
            "内置资源目录",
            "资源目录完整可用",
            3,
        ),
        CheckResult::issue(
            "network.proxy_drift",
            Category::Network,
            "系统代理一致性",
            Status::Warn,
            "系统代理端口与 mixed-port 不一致",
            "proxy_port_mismatch",
            9,
        )
        .with_evidence(vec![EvidenceEntry::new("expected_port", "7890")])
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("network.repair_system_proxy".into()),
            action: ActionKind::Fix,
            action_target: None,
            summary: "重新同步系统代理以对齐当前混合端口".into(),
            steps: vec!["执行一键修复".into()],
            command: Some("peko-cli doctor --fix-id network.repair_system_proxy".into()),
            blocked_reason: None,
        }),
        CheckResult::issue(
            "privilege.tun_env",
            Category::Privilege,
            "TUN 权限准备",
            Status::Fail,
            "需要系统管理员权限配置 TUN",
            "tun_privilege_required",
            14,
        )
        .with_remediation(Remediation {
            tier: FixTier::PrivilegedGuided,
            fix_id: Some("privilege.tun_env".into()),
            action: ActionKind::PrivilegedFix,
            action_target: None,
            summary: "申请系统管理员权限并设置 TUN 环境".into(),
            steps: vec!["确认授权弹窗".into()],
            command: Some("peko-cli doctor --fix-id privilege.tun_env --allow-privileged".into()),
            blocked_reason: None,
        }),
    ];
    DoctorReport::from_checks(checks, false, 26, language)
}

#[test]
fn doctor_page_projects_filters_toggles_and_sidebar_issue_badge() {
    let mut app = fixture(Page::Home);
    let _ = app.ui_intent(Intent::Navigate, "11", "");
    assert_eq!(app.page, Page::Doctor);

    let report = sample_doctor_report(Language::SimplifiedChinese);
    let generation = app.doctor.generation.wrapping_add(1);
    app.doctor.generation = generation;
    app.doctor.busy = true;
    let _ = app.update(Message::DoctorLoaded(generation, Ok(report)));

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);

    assert_eq!(data.get_page(), 11);
    assert!(!data.get_doctor_busy());
    assert!(data.get_doctor_has_report());
    assert_eq!(data.get_doctor_issue_count(), "2");
    assert_eq!(data.get_doctor_safe_fix_count(), 1);
    assert_eq!(data.get_doctor_checks().row_count(), 3);
    assert!(data.get_doctor_categories().row_count() >= 4);

    let first = data.get_doctor_checks().row_data(0).unwrap();
    assert!(!first.is_issue && !first.expanded);
    let second = data.get_doctor_checks().row_data(1).unwrap();
    assert!(second.is_issue && second.expanded && second.can_act);
    assert_eq!(second.action_kind, 1);

    let _ = app.ui_intent(Intent::DoctorOnlyIssues, "true", "");
    app.present(&data, &mut models);
    assert_eq!(data.get_doctor_checks().row_count(), 2);

    let _ = app.ui_intent(Intent::DoctorCategory, "network", "");
    app.present(&data, &mut models);
    assert_eq!(data.get_doctor_checks().row_count(), 1);
    assert_eq!(
        data.get_doctor_checks().row_data(0).unwrap().id,
        "network.proxy_drift"
    );

    let _ = app.ui_intent(Intent::DoctorToggleItem, "network.proxy_drift", "");
    app.present(&data, &mut models);
    assert!(!data.get_doctor_checks().row_data(0).unwrap().expanded);
}

#[test]
fn doctor_respects_claude_protection_while_allowing_readonly_and_dry_run_checks() {
    use peko_client_core::protection::{Previous, Protection};
    let mut app = fixture(Page::Doctor);
    app.doctor.report = Some(sample_doctor_report(Language::SimplifiedChinese));
    app.doctor.report_language = Some(Language::SimplifiedChinese);
    app.settings.claude_protection = Some(Arc::new(Protection::new(
        "fixture".into(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);
    assert_eq!(data.get_doctor_checks().row_count(), 3);
    assert!(!data.get_doctor_checks().row_data(1).unwrap().can_act);
    assert!(!data.get_doctor_checks().row_data(2).unwrap().can_act);

    let _ = app.ui_intent(Intent::DoctorOnlyIssues, "true", "");
    assert!(app.doctor.only_issues);
    let _ = app.ui_intent(Intent::DoctorCategory, "privilege", "");
    assert_eq!(
        app.doctor.category,
        Some(peko_client_core::doctor::Category::Privilege)
    );

    // Mutation fixes are ignored while protected and do not set fixing or open confirmation.
    let _ = app.ui_intent(Intent::DoctorFixAll, "", "");
    let _ = app.ui_intent(Intent::DoctorFixOne, "privilege.tun_env", "privileged");
    assert!(!app.doctor.fixing);
    assert!(app.confirmation.is_none());

    // Read-only dry-run preview remains reachable (sets engine-unavailable error without an engine).
    let _ = app.ui_intent(Intent::DoctorFixPreview, "", "");
    assert!(app.doctor.error.is_some());
}

#[test]
fn doctor_privileged_fix_requires_confirmation_before_dispatching() {
    let mut app = fixture(Page::Doctor);
    app.doctor.report = Some(sample_doctor_report(Language::SimplifiedChinese));
    app.doctor.report_language = Some(Language::SimplifiedChinese);

    let _ = app.ui_intent(Intent::DoctorFixOne, "privilege.tun_env", "privileged");
    let confirmation = app
        .confirmation
        .as_ref()
        .expect("privileged fix must open a confirmation modal first");
    assert!(matches!(
        confirmation.pending,
        desktop_view::Pending::DoctorPrivilegedFix(ref id) if id == "privilege.tun_env"
    ));

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);
    assert_eq!(data.get_modal(), 1);
    assert!(!data.get_modal_danger());

    // Confirming consumes the pending modal and attempts privileged execution (which records engine unavailable on headless fixture).
    let _ = app.ui_intent(Intent::Confirm, "", "");
    assert!(app.confirmation.is_none());
    assert!(app.doctor.error.is_some());
}

#[test]
fn doctor_fix_result_updates_report_and_sanitized_diagnose_context() {
    use peko_client_core::doctor::{
        Category, CheckResult, DoctorReport, FixItemResult, FixItemStatus, FixReport, FixTier,
    };
    let mut app = fixture(Page::Doctor);
    app.doctor.report = Some(sample_doctor_report(Language::SimplifiedChinese));

    let resolved = DoctorReport::from_checks(
        vec![CheckResult::pass(
            "network.proxy_drift",
            Category::Network,
            "系统代理一致性",
            "端口一致",
            4,
        )],
        false,
        12,
        Language::SimplifiedChinese,
    );
    let fix_report = FixReport::new(
        false,
        false,
        15,
        vec![FixItemResult {
            check_id: "network.proxy_drift".into(),
            fix_id: "network.repair_system_proxy".into(),
            tier: FixTier::SafeAuto,
            status: FixItemStatus::Applied,
            summary: "系统代理已重同步".into(),
            detail: None,
            command: None,
            elapsed_ms: 15,
        }],
        resolved,
    );
    let generation = app.doctor.generation.wrapping_add(1);
    app.doctor.generation = generation;
    app.doctor.fixing = true;
    let _ = app.update(Message::DoctorFixDone(generation, Ok(fix_report)));

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);

    assert!(!data.get_doctor_fixing());
    assert!(data.get_doctor_fix_visible());
    assert_eq!(data.get_doctor_issue_count(), "");
    assert_eq!(data.get_doctor_fix_items().row_count(), 1);

    let context = app.diagnostic_context("doctor");
    assert_eq!(context["doctor_summary"]["schema"], 1);
    assert_eq!(context["doctor_summary"]["counts"]["pass"], 1);

    let _ = app.ui_intent(Intent::DoctorDismissFix, "", "");
    app.present(&data, &mut models);
    assert!(!data.get_doctor_fix_visible());
}

#[test]
fn diagnostic_notice_quick_doctor_button_and_network_tool_jump_work() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    app.show_notice("端口冲突测试".into(), true);

    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    app.present_slint(&data, &mut models);
    let events = pointer_events(&window);
    window.show().unwrap();
    let _ = window.window().take_snapshot().unwrap();
    click_target(&window, "diagnostic-doctor");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::DoctorOpen, "".into(), "".into())]
    );
    window.hide().unwrap();

    let _ = app.ui_intent(Intent::DoctorOpen, "", "");
    assert_eq!(app.page, Page::Doctor);
    assert!(!app.notice_visible);

    let _ = app.ui_intent(Intent::DoctorJump, "network-tool", "1");
    assert_eq!(app.page, Page::Tests);
    assert_eq!(app.network_tool, network_tools::Tool::Dns.index());
}

#[test]
fn core_loading_startup_and_recovery_lifecycle() {
    let mut app = App::initial_state(Err(anyhow::anyhow!("initializing")), None);
    app.prepare_initialization(None);
    assert!(app.core_starting());
    assert!(!app.core_reloading());

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);
    assert!(data.get_core_starting());
    assert!(!data.get_core_reloading());

    let _ = app.update(Message::CoreReady(Err("初始化失败".into())));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());
    assert!(app.ready_to_retry());

    let _ = app.update(Message::RestartCore);
    assert!(app.core_starting());
    assert!(!app.core_reloading());
    app.present(&data, &mut models);
    assert!(data.get_core_starting());
    assert!(!data.get_core_reloading());

    let _ = app.update(Message::CoreReady(Err("再次失败".into())));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());

    let mut retrying = synchronized_reply(&app);
    retrying.running = false;
    retrying.snapshot.as_mut().unwrap().running = false;
    retrying.snapshot.as_mut().unwrap().core_recovery = Some(CoreRecoveryStatus::Retrying);
    let _ = app.update(Message::Finished(Box::new(retrying)));
    assert!(app.core_starting());
    assert!(!app.core_reloading());

    let mut failed = synchronized_reply(&app);
    failed.running = false;
    failed.snapshot.as_mut().unwrap().running = false;
    failed.snapshot.as_mut().unwrap().core_recovery =
        Some(CoreRecoveryStatus::Failed("启动超时".into()));
    let _ = app.update(Message::Finished(Box::new(failed)));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());

    let mut running = synchronized_reply(&app);
    running.running = true;
    running.snapshot.as_mut().unwrap().running = true;
    running.snapshot.as_mut().unwrap().core_recovery = None;
    let _ = app.update(Message::Finished(Box::new(running)));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());

    app.core_activity = CoreActivity::Starting;
    app.snapshot.running = false;
    assert!(app.core_starting());
    app.exiting = true;
    assert!(!app.core_starting());
    assert!(!app.core_reloading());
}

#[test]
fn core_loading_reload_sources_and_non_reloading_actions() {
    use peko::control::Command;
    use peko_client_core::config::{
        FakeIpFilterPreset, SubscriptionGroupConflictPolicy, ThemeMode,
        rule_sets::{Behavior, Format, RuleSetId, RuleSetImport},
    };

    let mut app = fixture(Page::Home);
    assert!(!app.core_starting());
    assert!(!app.core_reloading());

    let rules = Arc::new(ProfileRules::default());
    let reloading_actions = [
        Action::SavePorts(7897),
        Action::Activate("other".into()),
        Action::ClaudeProtection(true),
        Action::RestoreBackup {
            ticket: uuid::Uuid::nil(),
            expected: 1,
        },
        Action::SaveRules("fixture".into(), (*rules).clone(), rules.clone()),
        Action::DeleteProfile("fixture".into()),
        Action::DnsOverride(true),
        Action::DnsMode(peko_client_core::config::DnsResolutionMode::FakeIp),
        Action::ApplicationProxyMode(
            peko_client_core::desktop_application_rules::ApplicationProxyMode::Whitelist,
        ),
        Action::FakeIp(true),
        Action::FakeIpAdd(vec!["example.test".into()]),
        Action::FakeIpRemove("example.test".into()),
        Action::FakeIpRestoreDefaults,
        Action::FakeIpFilterPreset(FakeIpFilterPreset::DustinWinLite),
        Action::Ipv6(true),
        Action::Udp(true),
        Action::SubscriptionGroupConflict(SubscriptionGroupConflictPolicy::PreferUpdated),
        Action::RuleLibrary(Box::new(Command::RuleSetBindings {
            profile_id: "fixture".into(),
            bindings: vec![],
            expected: 0,
        })),
        Action::RuleLibrary(Box::new(Command::RuleSetApplyScheme {
            scheme_id: "scheme".into(),
            profile_id: "fixture".into(),
            proxy_target: "Proxy".into(),
            direct_target: None,
            reject_target: None,
            format: Format::Yaml,
            expected: 0,
        })),
        Action::RuleLibrary(Box::new(Command::RuleSetImport {
            draft: RuleSetImport {
                id: Some(RuleSetId(uuid::Uuid::nil())),
                label: "set-1".into(),
                source: peko_client_core::config::rule_sets::RuleSetSource::LocalSnapshot,
                format: Format::Yaml,
                behavior: Behavior::Domain,
                preset: None,
            },
            file: None,
            expected: 0,
        })),
        Action::RuleLibrary(Box::new(Command::RuleSetRefresh {
            id: RuleSetId(uuid::Uuid::nil()),
        })),
        Action::RuleLibrary(Box::new(Command::RuleSetRefreshAll)),
        Action::RuleLibrary(Box::new(Command::RuleSetRemove {
            id: RuleSetId(uuid::Uuid::nil()),
            expected: 0,
        })),
    ];
    for action in &reloading_actions {
        assert!(
            app.action_reloads_core(action),
            "expected reload state for {action:?}"
        );
    }

    let non_reloading_actions = [
        Action::Refresh,
        Action::Start,
        Action::Appearance(ThemeMode::Dark),
        Action::Mode("rule".into()),
        Action::ProxyMode(ProxyMode::System),
        Action::ToggleProxy(commands::ProxyMethod::System),
        Action::Select("Proxy".into(), "DIRECT".into()),
        Action::Close("conn-1".into()),
        Action::CloseAll,
        Action::ClearLogs,
        Action::LoadRules("fixture".into()),
        Action::SaveRules("inactive".into(), (*rules).clone(), rules.clone()),
        Action::DeleteProfile("inactive".into()),
        Action::RuleLibrary(Box::new(Command::RuleSetList)),
        Action::RuleLibrary(Box::new(Command::RuleSetPreview {
            id: RuleSetId(uuid::Uuid::nil()),
            include_revision: false,
        })),
        Action::RuleLibrary(Box::new(Command::RuleSetBindings {
            profile_id: "inactive".into(),
            bindings: vec![],
            expected: 0,
        })),
        Action::RuleLibrary(Box::new(Command::RuleSetImport {
            draft: RuleSetImport {
                id: None,
                label: "new-set".into(),
                source: peko_client_core::config::rule_sets::RuleSetSource::LocalSnapshot,
                format: Format::Yaml,
                behavior: Behavior::Domain,
                preset: None,
            },
            file: None,
            expected: 0,
        })),
    ];
    for action in &non_reloading_actions {
        assert!(
            !app.action_reloads_core(action),
            "did not expect reload state for {action:?}"
        );
    }

    // Stopped cores never report core_reloading for config mutations.
    app.snapshot.running = false;
    assert!(!app.action_reloads_core(&Action::SavePorts(7897)));
    app.snapshot.running = true;

    for toggle in [
        (|a: &mut App, on: bool| a.yaml_reloading = on) as fn(&mut App, bool),
        |a, on| a.subscription_reloads_core = on,
        |a, on| a.profile_extension_reloading = on,
        |a, on| a.load_balance_reloading = on,
        |a, on| {
            a.doctor.fixing_core = if on {
                CoreActivity::Reloading
            } else {
                CoreActivity::Idle
            };
        },
    ] {
        toggle(&mut app, true);
        assert!(app.core_reloading());
        assert!(!app.core_starting());
        toggle(&mut app, false);
        assert!(!app.core_reloading());
    }

    // Doctor restart_core distinguishes stopped startup from running reload.
    app.snapshot.running = false;
    app.doctor.fixing_core = CoreActivity::Starting;
    assert!(app.core_starting());
    assert!(!app.core_reloading());
    app.doctor.fixing_core = CoreActivity::Idle;

    // Exiting suppresses both loading indicators.
    app.snapshot.running = true;
    app.yaml_reloading = true;
    app.exiting = true;
    assert!(!app.core_starting());
    assert!(!app.core_reloading());
}

#[cfg(not(target_os = "macos"))]
#[test]
fn core_loading_dispatch_sets_and_clears_start_and_reload_activities() {
    let directory = tempfile::tempdir().unwrap();
    let engine = inactive_engine(directory.path());
    let mut app = fixture(Page::Home);
    app.engine = Some(Arc::new(Mutex::new(engine)));
    app.snapshot.running = false;

    let _ = app.dispatch(Action::Start);
    assert!(app.core_starting());
    assert!(!app.core_reloading());

    let mut started = synchronized_reply(&app);
    started.running = true;
    started.snapshot.as_mut().unwrap().running = true;
    let _ = app.update(Message::Finished(Box::new(started)));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());

    let _ = app.dispatch(Action::SavePorts(7897));
    assert!(!app.core_starting());
    assert!(app.core_reloading());

    let reloaded = synchronized_reply(&app);
    let _ = app.update(Message::Finished(Box::new(reloaded)));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());

    let _ = app.dispatch(Action::Mode("global".into()));
    assert!(!app.core_starting());
    assert!(!app.core_reloading());
    let done = synchronized_reply(&app);
    let _ = app.update(Message::Finished(Box::new(done)));

    let _ = app.dispatch(Action::Refresh);
    assert!(!app.core_starting());
    assert!(!app.core_reloading());
}

#[test]
fn core_loading_home_and_status_light_render_distinct_visuals() {
    fn crop_bounds(frame: &[u8], bounds: [f32; 4]) -> Vec<u8> {
        let x0 = (bounds[0].floor().max(0.0) as usize).min(950);
        let y0 = (bounds[1].floor().max(0.0) as usize).min(700);
        let x1 = ((bounds[0] + bounds[2]).ceil().max(0.0) as usize).min(950);
        let y1 = ((bounds[1] + bounds[3]).ceil().max(0.0) as usize).min(700);
        let mut out = Vec::with_capacity((x1 - x0) * (y1 - y0) * 4);
        for y in y0..y1 {
            let start = (y * 950 + x0) * 4;
            let end = (y * 950 + x1) * 4;
            out.extend_from_slice(&frame[start..end]);
        }
        out
    }

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    app.snapshot.system_proxy = true;

    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    track_targets(&window);
    window.global::<peko_client_ui::Motion>().set_enabled(true);

    app.present_slint(&data, &mut models);
    window.show().unwrap();
    let idle_frame = motion_frame(&window, 300);
    let status_bounds = target_bounds("core-status");
    let content_bounds = target_bounds("content");
    assert!(!window.window().has_active_animations());

    // Starting state: distinct top-left indicator, Home badge/button, and live animation.
    app.snapshot.running = false;
    app.snapshot.system_proxy = false;
    app.core_activity = CoreActivity::Starting;
    app.present_slint(&data, &mut models);
    assert!(data.get_core_starting() && !data.get_core_reloading());
    let starting_t0 = motion_frame(&window, 20);
    assert!(window.window().has_active_animations());
    let starting_t1 = motion_frame(&window, 220);
    assert_ne!(
        crop_bounds(&starting_t0, status_bounds),
        crop_bounds(&starting_t1, status_bounds),
        "starting indicator must animate on the top-left core status icon"
    );
    assert_ne!(
        crop_bounds(&starting_t0, content_bounds),
        crop_bounds(&starting_t1, content_bounds),
        "starting indicator must animate on the Home page controls"
    );

    // Reloading state: distinct top-left indicator, Home badge/button, and live animation.
    app.snapshot.running = true;
    app.snapshot.system_proxy = true;
    app.core_activity = CoreActivity::Reloading;
    app.present_slint(&data, &mut models);
    assert!(!data.get_core_starting() && data.get_core_reloading());
    let reloading_t0 = motion_frame(&window, 20);
    assert!(window.window().has_active_animations());
    let reloading_t1 = motion_frame(&window, 220);
    assert_ne!(
        crop_bounds(&reloading_t0, status_bounds),
        crop_bounds(&reloading_t1, status_bounds),
        "reloading indicator must animate on the top-left core status icon"
    );
    assert_ne!(
        crop_bounds(&reloading_t0, content_bounds),
        crop_bounds(&reloading_t1, content_bounds),
        "reloading indicator must animate on the Home page controls"
    );

    // Top-left indicator and Home page visuals must all be distinct across idle / starting / reloading.
    assert_ne!(
        crop_bounds(&idle_frame, status_bounds),
        crop_bounds(&starting_t0, status_bounds)
    );
    assert_ne!(
        crop_bounds(&idle_frame, status_bounds),
        crop_bounds(&reloading_t0, status_bounds)
    );
    assert_ne!(
        crop_bounds(&starting_t0, status_bounds),
        crop_bounds(&reloading_t0, status_bounds)
    );
    assert_ne!(
        crop_bounds(&idle_frame, content_bounds),
        crop_bounds(&starting_t0, content_bounds)
    );
    assert_ne!(
        crop_bounds(&idle_frame, content_bounds),
        crop_bounds(&reloading_t0, content_bounds)
    );
    assert_ne!(
        crop_bounds(&starting_t0, content_bounds),
        crop_bounds(&reloading_t0, content_bounds)
    );

    // Returning to idle unmounts all animation-tick clocks cleanly.
    app.core_activity = CoreActivity::Idle;
    app.present_slint(&data, &mut models);
    let _ = motion_frame(&window, 400);
    assert!(
        !window.window().has_active_animations(),
        "returning to idle must leave zero active loading animations"
    );
    window.hide().unwrap();
}

#[test]
fn vpn_master_switch_decouples_from_proxy_toggles_and_preserves_saved_state() {
    use peko_desktop_shell::tray;

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    app.settings
        .set_proxy_selection(peko_client_core::model::ProxySelection {
            system_proxy: true,
            tun: true,
            pac: false,
        });
    app.snapshot.running = true;
    app.snapshot.system_proxy = false;
    app.snapshot.tun = false;
    app.snapshot.pac = false;

    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);

    let crop_power = |frame: &[u8], bounds: [f32; 4]| -> Vec<u8> {
        let x0 = (bounds[0].floor().max(0.0) as usize).min(950);
        let y0 = (bounds[1].floor().max(0.0) as usize).min(700);
        let x1 = ((bounds[0] + bounds[2]).ceil().max(0.0) as usize).min(950);
        let y1 = ((bounds[1] + bounds[3]).ceil().max(0.0) as usize).min(700);
        let mut out = Vec::with_capacity((x1 - x0) * (y1 - y0) * 4);
        for y in y0..y1 {
            let start = (y * 950 + x0) * 4;
            let end = (y * 950 + x1) * 4;
            out.extend_from_slice(&frame[start..end]);
        }
        out
    };

    // Running with all three proxy toggles off keeps VPN active and home-power stops VPN.
    app.present_slint(&data, &mut models);
    data.set_ready(true);
    window.show().unwrap();
    let running_frame = motion_frame(&window, 250);
    assert!(data.get_ready() && data.get_running());
    assert!(!data.get_proxy_system() && !data.get_proxy_tun() && !data.get_proxy_pac());
    let power_bounds = target_bounds("home-power");
    assert!(
        (power_bounds[2] - power_bounds[3]).abs() <= 1.0 && power_bounds[2] >= 44.0,
        "home-power must be an icon-only circular button: {power_bounds:?}"
    );
    let running_crop = crop_power(&running_frame, power_bounds);

    events.borrow_mut().clear();
    click_target(&window, "home-power");
    {
        let recorded = events.borrow();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].0, Intent::StopCore);
    }

    // Stopping via the VPN switch queues Action::Stop and never sets core_failure / retry_core.
    app.busy = true;
    let _ = app.ui_intent(Intent::StopCore, "", "");
    assert!(matches!(app.queued_actions.back(), Some(Action::Stop)));
    let mut stopped_snapshot = app.snapshot.clone();
    stopped_snapshot.running = false;
    let mut stop_reply = synchronized_reply(&app);
    stop_reply.view_revision = app.view_revision;
    stop_reply.running = false;
    stop_reply.snapshot = Some(stopped_snapshot);
    stop_reply.stop_requested = true;
    stop_reply.notice = Ok("VPN stopped".into());
    let _ = app.update(Message::Finished(Box::new(stop_reply)));
    assert!(app.core_stopped_by_user);
    assert!(!app.ready_to_retry());
    assert!(!app.snapshot.running);

    // When stopped, UI keeps saved proxy preferences projected with muted disabled highlight,
    // while clicking home-power now dispatches Intent::StartCore.
    app.present_slint(&data, &mut models);
    data.set_ready(true);
    assert!(!data.get_running());
    assert!(!data.get_retry_core());
    assert!(data.get_proxy_system() && data.get_proxy_tun() && !data.get_proxy_pac());

    let stopped_frame = motion_frame(&window, 250);
    let stopped_bounds = target_bounds("home-power");
    assert!(
        (stopped_bounds[2] - power_bounds[2]).abs() <= 1.0
            && (stopped_bounds[3] - power_bounds[3]).abs() <= 1.0,
        "stopped home-power bounds must match running bounds: {stopped_bounds:?} vs {power_bounds:?}"
    );
    let stopped_crop = crop_power(&stopped_frame, power_bounds);

    events.borrow_mut().clear();
    click_target(&window, "home-power");
    {
        let recorded = events.borrow();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].0, Intent::StartCore);
    }

    // Starting, reloading, and retry states keep identical circular bounds, distinct icons, and zero idle animation leaks.
    data.set_core_starting(true);
    let starting_frame = motion_frame(&window, 250);
    let starting_bounds = target_bounds("home-power");
    assert!(
        (starting_bounds[2] - power_bounds[2]).abs() <= 1.0
            && (starting_bounds[3] - power_bounds[3]).abs() <= 1.0,
        "starting home-power bounds must stay constant: {starting_bounds:?} vs {power_bounds:?}"
    );
    let starting_crop = crop_power(&starting_frame, power_bounds);

    data.set_core_starting(false);
    data.set_core_reloading(true);
    let reloading_frame = motion_frame(&window, 250);
    let reloading_bounds = target_bounds("home-power");
    assert!(
        (reloading_bounds[2] - power_bounds[2]).abs() <= 1.0
            && (reloading_bounds[3] - power_bounds[3]).abs() <= 1.0,
        "reloading home-power bounds must stay constant: {reloading_bounds:?} vs {power_bounds:?}"
    );
    let reloading_crop = crop_power(&reloading_frame, power_bounds);

    data.set_core_reloading(false);
    data.set_retry_core(true);
    let retry_frame = motion_frame(&window, 250);
    let retry_bounds = target_bounds("home-power");
    assert!(
        (retry_bounds[2] - power_bounds[2]).abs() <= 1.0
            && (retry_bounds[3] - power_bounds[3]).abs() <= 1.0,
        "retry home-power bounds must stay constant: {retry_bounds:?} vs {power_bounds:?}"
    );
    let retry_crop = crop_power(&retry_frame, power_bounds);

    data.set_retry_core(false);
    motion_frame(&window, 250);
    assert!(!window.window().has_active_animations());
    assert!(slint::platform::duration_until_next_timer_update().is_none());

    let state_crops = [
        ("running", &running_crop),
        ("stopped", &stopped_crop),
        ("starting", &starting_crop),
        ("reloading", &reloading_crop),
        ("retry", &retry_crop),
    ];
    for (i, (name_a, crop_a)) in state_crops.iter().enumerate() {
        for (name_b, crop_b) in state_crops.iter().skip(i + 1) {
            assert_ne!(
                crop_a, crop_b,
                "home-power icon states {name_a} and {name_b} must be visually distinct"
            );
        }
    }

    app.busy = true;
    let _ = app.ui_intent(Intent::StartCore, "", "");
    assert!(matches!(app.queued_actions.back(), Some(Action::Start)));
    assert!(!app.core_stopped_by_user);

    // Tray ToggleVpn mirrors Start/Stop state cleanly.
    app.queued_actions.clear();
    app.snapshot.running = false;
    let _ = app.update(Message::Tray(tray::Command::ToggleVpn));
    assert!(matches!(app.queued_actions.back(), Some(Action::Start)));
    app.snapshot.running = true;
    let _ = app.update(Message::Tray(tray::Command::ToggleVpn));
    assert!(matches!(app.queued_actions.back(), Some(Action::Stop)));

    window.hide().unwrap();
}

#[test]
fn sidebar_status_cat_renders_and_animates_all_live_states_without_idle_leak() {
    fn crop_bounds(frame: &[u8], bounds: [f32; 4]) -> Vec<u8> {
        let x0 = (bounds[0].floor().max(0.0) as usize).min(950);
        let y0 = (bounds[1].floor().max(0.0) as usize).min(700);
        let x1 = ((bounds[0] + bounds[2]).ceil().max(0.0) as usize).min(950);
        let y1 = ((bounds[1] + bounds[3]).ceil().max(0.0) as usize).min(700);
        let mut out = Vec::with_capacity((x1 - x0) * (y1 - y0) * 4);
        for y in y0..y1 {
            let start = (y * 950 + x0) * 4;
            let end = (y * 950 + x1) * 4;
            out.extend_from_slice(&frame[start..end]);
        }
        out
    }

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);
    let motion = window.global::<peko_client_ui::Motion>();
    motion.set_enabled(true);

    app.present_slint(&data, &mut models);
    window.show().unwrap();
    motion_frame(&window, 250);

    // Default headless Motion keeps mascot_active off so idle tests have zero live timers/animations.
    assert!(motion.get_initialized());
    assert!(!motion.get_mascot_active());
    assert!(!window.window().has_active_animations());
    assert!(slint::platform::duration_until_next_timer_update().is_none());

    let status_bounds = target_bounds("core-status");
    assert!(
        status_bounds[0] < 100.0 && status_bounds[1] < 60.0,
        "core-status cat should live in the top-left sidebar brand area: {status_bounds:?}"
    );
    data.set_page(9);
    click_target(&window, "core-status");
    assert_eq!(
        events.borrow().as_slice(),
        &[(Intent::Navigate, "0".into(), "".into())],
        "clicking sidebar core-status cat must navigate to Home instead of being swallowed by WindowMoveArea"
    );

    // Enabling live mascot animation drives each status expression across timer ticks.
    let mut capture_state =
        |network_alert: &str, configure: &dyn Fn(&mut App)| -> (Vec<u8>, Vec<u8>) {
            configure(&mut app);
            app.present_slint(&data, &mut models);
            data.set_network_alert(network_alert.into());
            motion.set_mascot_active(false);
            let _ = motion_frame(&window, 0);
            motion.set_mascot_active(true);
            let f0 = motion_frame(&window, 0);
            let _ = motion_frame(&window, 360);
            let _ = motion_frame(&window, 360);
            let f3 = motion_frame(&window, 360);
            (
                crop_bounds(&f0, status_bounds),
                crop_bounds(&f3, status_bounds),
            )
        };

    let (idle0, idle3) = capture_state("", &|app| {
        app.snapshot.running = false;
        app.settings
            .set_proxy_selection(peko_client_core::model::ProxySelection::off());
        app.settings.claude_protection = None;
    });
    assert_ne!(idle0, idle3, "Idle sleeping cat must animate breath/bubble");

    let (local0, local3) = capture_state("", &|app| {
        app.snapshot.running = true;
        app.snapshot.system_proxy = false;
        app.snapshot.tun = false;
        app.snapshot.pac = false;
    });
    assert_ne!(
        local0, local3,
        "Proxy (local port) cat must animate perk/glance"
    );

    let (proxy0, proxy3) = capture_state("", &|app| {
        app.snapshot.system_proxy = true;
    });
    assert_ne!(proxy0, proxy3, "Proxy (system) cat must animate");

    let (tun0, tun3) = capture_state("", &|app| {
        app.snapshot.system_proxy = false;
        app.snapshot.tun = true;
    });
    assert_ne!(tun0, tun3, "Tun cat must animate ledge packet bead");

    let (guard0, guard3) = capture_state("", &|app| {
        app.snapshot.tun = false;
        app.settings.claude_protection =
            Some(Arc::new(peko_client_core::protection::Protection::new(
                "fixture".into(),
                "node".into(),
                peko_client_core::protection::Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: vec![],
                },
            )));
    });
    assert_ne!(guard0, guard3, "Guard cat must animate shield halo/eyes");

    let (err0, err3) = capture_state("dns probe failed", &|app| {
        app.settings.claude_protection = None;
    });
    assert_ne!(err0, err3, "Error tilted cat must shake across frames");

    let rest_frames = [
        ("idle", &idle0),
        ("local", &local0),
        ("proxy", &proxy0),
        ("tun", &tun0),
        ("guard", &guard0),
        ("error", &err0),
    ];
    for (i, (name_a, frame_a)) in rest_frames.iter().enumerate() {
        for (name_b, frame_b) in rest_frames.iter().skip(i + 1) {
            assert_ne!(
                frame_a, frame_b,
                "status cats {name_a} and {name_b} must be visually distinct"
            );
        }
    }

    // Reduced-motion freezes the live mascot cleanly.
    motion.set_reduced_motion(true);
    let r0 = crop_bounds(&motion_frame(&window, 0), status_bounds);
    let r1 = crop_bounds(&motion_frame(&window, 360), status_bounds);
    assert_eq!(r0, r1, "reduced-motion must pause ambient cat animation");
    window.hide().unwrap();
}

#[test]
fn traffic_page_supports_dimensions_presets_filters_detail_drawer_and_protection() {
    use peko_client_core::api::{
        TrafficGroupBy, TrafficLedgerReport, TrafficLedgerRow, TrafficScope,
    };
    use peko_client_runtime::control::TrafficLedgerEnvelope;

    let mut app = fixture(Page::Home);
    // Home speed card navigates to Page::Traffic (index 12).
    let _ = app.ui_intent(Intent::Navigate, "12", "");
    assert_eq!(app.page, Page::Traffic);
    assert!(!app.settings.traffic_stats_enabled);

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    app.present(&data, &mut models);
    assert!(!data.get_traffic_enabled());
    assert_eq!(data.get_traffic_rows().row_count(), 0);

    // Populate enabled state with multi-dimension rows.
    let mut labels = std::collections::BTreeMap::new();
    labels.insert("sub-a".to_owned(), "MainSub".to_owned());
    let sub_a_hash = {
        use sha2::Digest;
        peko_client_core::file_hash::hex(sha2::Sha256::digest(b"sub-a"))
    };
    app.settings.traffic_stats_enabled = true;
    app.traffic.envelope = Some(TrafficLedgerEnvelope {
        enabled: true,
        record_hosts: true,
        record_apps: true,
        running: true,
        core_v2: true,
        db_size_bytes: 4096,
        profile_labels: labels,
        report: Some(TrafficLedgerReport {
            enabled: true,
            from: "2026-12-07".into(),
            to: "2026-12-13".into(),
            by: Some(TrafficGroupBy::App),
            group_by: vec![
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
            ],
            upload: 2048,
            download: 8192,
            requests: 15,
            proxy_upload: 1536,
            proxy_download: 7168,
            direct_upload: 512,
            direct_download: 1024,
            db_size_bytes: 4096,
            others: None,
            rows: vec![
                TrafficLedgerRow {
                    app: "chrome.exe".into(),
                    group: "Proxy → Auto".into(),
                    policy: format!("peko-sub-{}-Tokyo 01", &sub_a_hash[..8]),
                    source: "sub-a".into(),
                    download: 7168,
                    upload: 1536,
                    requests: 11,
                    ..Default::default()
                },
                TrafficLedgerRow {
                    app: "curl.exe".into(),
                    group: "DIRECT".into(),
                    policy: "DIRECT".into(),
                    source: "".into(),
                    download: 1024,
                    upload: 512,
                    requests: 4,
                    ..Default::default()
                },
            ],
        }),
    });

    app.present(&data, &mut models);
    assert!(data.get_traffic_enabled());
    assert_eq!(data.get_traffic_rows().row_count(), 2);

    // Open detail drawer (modal == 24) and close with Escape/CancelConfirm.
    let first_id = data
        .get_traffic_rows()
        .row_data(0)
        .expect("first traffic row")
        .row_id
        .to_string();
    let _ = app.ui_intent(Intent::TrafficOpenDetail, &first_id, "");
    app.present(&data, &mut models);
    assert_eq!(data.get_modal(), 24);
    assert_eq!(data.get_traffic_detail_app(), "chrome.exe");
    assert_eq!(data.get_traffic_detail_policy(), "Tokyo 01");
    let _ = app.ui_intent(Intent::CancelConfirm, "", "");
    app.present(&data, &mut models);
    assert_eq!(data.get_modal(), 0);

    // Search, sort, preset, filter chip add/remove.
    let _ = app.ui_intent(Intent::TrafficSetSearch, "curl", "");
    app.present(&data, &mut models);
    assert_eq!(data.get_traffic_rows().row_count(), 1);
    let _ = app.ui_intent(Intent::TrafficSetSearch, "", "");
    let _ = app.ui_intent(Intent::TrafficAddFilter, "app", "chrome.exe");
    let _ = app.ui_intent(Intent::TrafficSetScope, "1", "");
    assert_eq!(app.traffic.scope, TrafficScope::Proxy);
    let _ = app.ui_intent(Intent::TrafficApplyPreset, "2", "");
    assert_eq!(
        app.traffic.dimensions,
        vec![TrafficGroupBy::Policy, TrafficGroupBy::Source]
    );
    app.present(&data, &mut models);
    assert_eq!(data.get_traffic_chips().row_count(), 1);
    let _ = app.ui_intent(Intent::TrafficRemoveFilter, "app", "");
    assert!(!app.traffic.has_active_filters());

    // Protection blocks mutations while allowing read-only traffic browsing.
    app.settings.claude_protection = Some(Arc::new(peko_client_core::protection::Protection::new(
        "fixture".into(),
        "node".into(),
        peko_client_core::protection::Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));
    let _ = app.ui_intent(Intent::TrafficToggleEnabled, "false", "");
    assert!(app.settings.traffic_stats_enabled);
    assert!(!app.working);
    let _ = app.ui_intent(Intent::TrafficClearRequest, "", "");
    assert!(app.confirmation.is_none());
    let _ = app.update(Message::TrafficClearRequest);
    assert!(app.confirmation.is_none());
    assert!(app.notice_visible);
    app.notice_visible = false;
    let _ = app.ui_intent(Intent::TrafficToggleSettings, "", "");
    assert!(app.traffic.settings_open);
    let _ = app.ui_intent(Intent::TrafficApplyPreset, "0", "");
    assert_eq!(
        app.traffic.dimensions,
        vec![
            TrafficGroupBy::App,
            TrafficGroupBy::Group,
            TrafficGroupBy::Policy
        ]
    );
}

#[test]
fn home_hero_cards_are_symmetric_and_present_node_and_subscription_telemetry() {
    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Home);
    app.snapshot.running = true;
    app.snapshot.active_node = Some("🇩🇪 德国 01".into());
    app.snapshot.active_route = Some(vec!["Proxy".into(), "自动选择".into(), "🇩🇪 德国 01".into()]);
    app.node_delays.insert("🇩🇪 德国 01".into(), 68);
    app.profiles = vec![Profile {
        id: "main".into(),
        name: "我的订阅".into(),
        source: "https://example.invalid/sub".into(),
        updated: 1_760_524_200,
        usage: Some("upload=0; download=2576980378; total=107374182400; expire=1798675200".into()),
        builtin: false,
        age_secret_key: None,
    }];
    app.settings.active_profile = Some("main".into());
    app.settings.subscription_update_interval_minutes = 60;

    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);
    track_targets(&window);
    app.present_slint(&data, &mut models);
    data.set_ready(true);
    window.show().unwrap();
    motion_frame(&window, 0);

    let left = target_bounds("home-hero-left");
    let right = target_bounds("home-hero-right");
    assert!(
        (left[2] - right[2]).abs() <= 1.0 && (left[3] - right[3]).abs() <= 1.0,
        "left={left:?} right={right:?}"
    );
    let bar = target_bounds("proxy-method-bar");
    let mode = target_bounds("button:规则");
    let bar_center = bar[1] + bar[3] / 2.0;
    let mode_center = mode[1] + mode[3] / 2.0;
    assert!(
        (bar_center - mode_center).abs() <= 1.0
            && mode[1] >= bar[1] - 1.0
            && mode[1] + mode[3] <= bar[1] + bar[3] + 1.0,
        "footer controls should stay on one row: mode={mode:?} bar={bar:?}"
    );

    assert_eq!(data.get_home_node_delay().as_str(), "68 ms");
    assert_eq!(data.get_home_node_delay_tone(), 1);
    assert_eq!(data.get_home_node_route().as_str(), "Proxy → 自动选择");
    assert_eq!(data.get_home_profile_usage().as_str(), "已用 2.4/100 GiB");
    assert!(
        data.get_home_profile_detail().starts_with("到期 "),
        "{}",
        data.get_home_profile_detail()
    );
    assert_eq!(data.get_home_profile_update_interval(), 60);
    assert_ne!(data.get_home_profile_updated().as_str(), "—");

    events.borrow_mut().clear();
    click_target(&window, "home-profile-link");
    click_target(&window, "home-telemetry:delay");
    click_target(&window, "home-telemetry:subscription");
    click_target(&window, "home-telemetry:updated");
    let recorded = events.borrow();
    assert_eq!(recorded.len(), 4, "{recorded:?}");
    assert_eq!(recorded[0], (Intent::Navigate, "2".into(), "".into()));
    assert_eq!(recorded[1], (Intent::Navigate, "1".into(), "".into()));
    assert_eq!(recorded[2], (Intent::Navigate, "2".into(), "".into()));
    assert_eq!(recorded[3], (Intent::Navigate, "2".into(), "".into()));

    app.snapshot.running = false;
    app.present_slint(&data, &mut models);
    assert_eq!(data.get_home_node_delay().as_str(), "—");
    assert_eq!(data.get_home_node_delay_tone(), 4);
    assert_eq!(data.get_home_node_route().as_str(), "");
    window.hide().unwrap();
}

#[test]
fn settings_browser_extension_section_presents_guide_and_dispatches_intents() {
    use peko::platform::browser_host::{
        DEFAULT_EXTENSION_ID, EXTENSION_REPO_URL, InstallReport, NATIVE_HOST_NAME, OpenedBrowser,
        SetupOutcome,
    };

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Settings);
    app.presentation_language = Language::SimplifiedChinese;
    app.settings.tray_speed = true;
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);
    track_targets(&window);

    app.present_slint(&data, &mut models);
    data.set_ready(true);
    window.show().unwrap();
    motion_frame(&window, 0);

    // Browser extension controls were moved out of Settings; macOS exposes tray hide-icon toggle.
    TARGETS.with(|targets| {
        let map = targets.borrow();
        assert!(!map.contains_key("settings-browser-ext-install"));
        assert_eq!(
            map.contains_key("settings-tray-speed-hide-icon"),
            cfg!(target_os = "macos")
        );
    });

    // Migrate verification onto Page::Plugins (Installed tab fallback bridge card).
    app.page = Page::Plugins;
    app.plugins.tab = "installed".into();
    app.present_slint(&data, &mut models);
    TARGETS.with(|targets| targets.borrow_mut().clear());
    window
        .global::<UiGeometry>()
        .set_revision(window.global::<UiGeometry>().get_revision().wrapping_add(1));
    motion_frame(&window, 0);

    click_target(&window, "plugins-browser-bridge-install");
    {
        let recorded = events.borrow();
        assert_eq!(
            recorded.last(),
            Some(&(Intent::BrowserExtensionInstall, "".into(), "".into()))
        );
    }

    let _ = app.update(Message::BrowserExtensionDone(Box::new(
        browser_extension::Reply::prepared_fixture(SetupOutcome {
            install_report: InstallReport {
                host_name: NATIVE_HOST_NAME,
                executable: r"C:\Program Files\Peko\peko-cli.exe".into(),
                manifest_path: r"C:\Users\Test\AppData\Roaming\Peko\browser\org.peko.browser.json"
                    .into(),
                extension_ids: vec![DEFAULT_EXTENSION_ID.into()],
                registered_targets: vec![
                    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\org.peko.browser".into(),
                ],
            },
            opened_browser: Some(OpenedBrowser {
                browser_name: "Google Chrome",
                extensions_url: "chrome://extensions/",
            }),
            browser_error: None,
        }),
    )));
    app.present_slint(&data, &mut models);
    assert!(data.get_browser_ext_installed());
    assert!(data.get_browser_ext_guide_open());
    assert!(!data.get_browser_ext_busy());
    assert!(!data.get_browser_ext_error());
    assert_eq!(data.get_browser_ext_repo_url().as_str(), EXTENSION_REPO_URL);
    assert!(data.get_browser_ext_feedback().contains("Google Chrome"));
    assert!(
        data.get_browser_ext_feedback()
            .contains("chrome://extensions/")
    );

    data.set_scroll_plugins(-180.0);
    TARGETS.with(|targets| targets.borrow_mut().clear());
    window
        .global::<UiGeometry>()
        .set_revision(window.global::<UiGeometry>().get_revision().wrapping_add(1));
    motion_frame(&window, 0);
    events.borrow_mut().clear();
    click_target(&window, "plugins-browser-bridge-copy-repo");
    click_target(&window, "plugins-browser-bridge-open-repo");
    click_target(&window, "plugins-browser-bridge-uninstall");
    let recorded = events.borrow();
    assert_eq!(recorded.len(), 3, "{recorded:?}");
    assert_eq!(
        recorded[0],
        (Intent::Copy, EXTENSION_REPO_URL.into(), "".into())
    );
    assert_eq!(
        recorded[1],
        (Intent::BrowserExtensionOpenRepo, "".into(), "".into())
    );
    assert_eq!(
        recorded[2],
        (Intent::BrowserExtensionUninstall, "".into(), "".into())
    );
    window.hide().unwrap();
}

#[test]
fn desktop_application_rules_target_select_switches_subscription_categories_for_long_names() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::config::multi_subscription::SecondaryProfile;
    use peko_client_core::desktop_application_rules::{MatchMode, Rule, targets_with_context};

    ui_testing::initialize(950, 700);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut app = fixture(Page::Settings);
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    let sec_id = "sub-sec-long".to_owned();
    let long_node_name = "Ultra-Long-Multi-Region-IPLC-Premium-Endpoint-01-Complete-Display";
    app.profiles.push(peko::config::Profile {
        age_secret_key: None,
        id: sec_id.clone(),
        name: "备用机场".into(),
        source: "https://backup.example/sub".into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    let sec_raw = format!(
        "proxies:\n  - {{ name: \"{long_node_name}\", type: socks5, server: 198.51.100.9, port: 1080 }}\nrules:\n  - MATCH,{long_node_name}\n"
    );
    let mut doc = desktop_application_document(Status::Applied);
    doc.targets = targets_with_context(
        "proxies: []\nrules: ['MATCH,DIRECT']\n",
        &[],
        &[SecondaryProfile {
            id: &sec_id,
            name: "备用机场",
            raw: &sec_raw,
        }],
    )
    .unwrap();
    let long_target_idx = doc
        .targets
        .iter()
        .position(|t| t.profile_id == sec_id && t.name == long_node_name)
        .unwrap();
    doc.rules.push(Rule {
        image_path: "IME".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: doc.targets[0].clone(),
        reject_missing: true,
        group: None,
        route_mode: Default::default(),
        custom_rules: Vec::new(),
    });

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    app.present_slint(&data, &mut models);

    let actions = std::rc::Rc::new(RefCell::new(Vec::new()));
    let captured = actions.clone();
    window
        .global::<UiActions>()
        .on_dispatch(move |intent, path, target| {
            captured.borrow_mut().push((intent, path, target));
        });
    track_targets(&window);
    window.show().unwrap();
    motion_frame(&window, 300);

    let select = "desktop-application-rules-target:0";
    click_target(&window, select);
    motion_frame(&window, 300);

    let category_key = format!("category:{select}/sub:{sec_id}");
    click_popup_target(&window, select, &category_key);
    motion_frame(&window, 200);

    let option_key = format!("option:{select}/{long_target_idx}");
    click_popup_target(&window, select, &option_key);
    let (intent, path, target) = actions.borrow_mut().pop().unwrap();
    assert_eq!(intent, Intent::ApplicationRulesTarget);
    assert_eq!(path, "IME");
    let _ = app.ui_intent(intent, &path, &target);
    app.present_slint(&data, &mut models);

    let row = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row.target_index, long_target_idx as i32);
    assert!(row.target_label.as_str().contains(long_node_name));
    assert!(row.target_category > 0);
    window.hide().unwrap();
}

#[test]
fn desktop_application_rules_route_mode_syncs_groups_resets_non_proxy_and_reverts() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::{
        application_rules::{RouteMode, TargetKind, groups::Label as GroupLabel},
        desktop_application_rules::Rule,
    };

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Settings);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut doc = desktop_application_document(Status::Applied);
    doc.targets = peko_client_core::desktop_application_rules::targets(
        "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\nrules: ['MATCH,Proxy']\n",
    )
    .unwrap();
    let direct_idx = doc
        .targets
        .iter()
        .position(|t| t.kind == TargetKind::Direct)
        .unwrap();
    let proxy_idx = doc
        .targets
        .iter()
        .position(|t| t.kind == TargetKind::Group && t.name == "Proxy")
        .unwrap();
    let group = GroupLabel {
        id: "g-sync".into(),
        name: "Sync Group".into(),
    };
    let mut rule_a = Rule::exact(
        r"C:\Fixture\alpha.exe",
        doc.targets[proxy_idx].clone(),
        true,
    );
    rule_a.group = Some(group.clone());
    let mut rule_b = Rule::exact(r"C:\Fixture\beta.exe", doc.targets[proxy_idx].clone(), true);
    rule_b.group = Some(group);
    let rule_c = Rule::exact(
        r"C:\Fixture\direct.exe",
        doc.targets[direct_idx].clone(),
        true,
    );
    doc.rules = vec![rule_a, rule_b, rule_c];

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    app.present_slint(&data, &mut models);

    assert!(!data.get_application_rules_default_show_route_mode());
    assert_eq!(data.get_application_rules_route_modes().row_count(), 2);
    let rows = data.get_application_rules_rows();
    assert!(rows.row_data(0).unwrap().show_route_mode);
    assert!(rows.row_data(1).unwrap().show_route_mode);
    assert!(!rows.row_data(2).unwrap().show_route_mode);

    let ctx = data.get_application_rules_target_context().to_string();
    let _ = app.ui_intent(
        Intent::ApplicationRulesDefaultTarget,
        &format!("{ctx}:{proxy_idx}"),
        "",
    );
    let _ = app.ui_intent(Intent::ApplicationRulesDefaultRouteMode, "1", "");
    let _ = app.ui_intent(
        Intent::ApplicationRulesRouteMode,
        r"C:\Fixture\alpha.exe",
        "1",
    );
    app.present_slint(&data, &mut models);

    assert!(data.get_application_rules_default_show_route_mode());
    assert_eq!(data.get_application_rules_default_route_mode(), 1);
    assert!(data.get_application_rules_can_save());
    let rows = data.get_application_rules_rows();
    assert_eq!(rows.row_data(0).unwrap().route_mode, 1);
    assert_eq!(rows.row_data(1).unwrap().route_mode, 1);

    // Switching default target back to Direct resets default_route_mode to FollowRules.
    let _ = app.ui_intent(
        Intent::ApplicationRulesDefaultTarget,
        &format!("{ctx}:{direct_idx}"),
        "",
    );
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_default_show_route_mode());
    assert_eq!(
        data.get_application_rules_default_route_mode(),
        RouteMode::FollowRules.index() as i32
    );

    // Switching grouped member target to Direct syncs FollowRules to group.
    let _ = app.ui_intent(
        Intent::ApplicationRulesTarget,
        r"C:\Fixture\alpha.exe",
        &format!("{ctx}:{direct_idx}"),
    );
    app.present_slint(&data, &mut models);
    let rows = data.get_application_rules_rows();
    assert!(!rows.row_data(0).unwrap().show_route_mode);
    assert_eq!(rows.row_data(0).unwrap().route_mode, 0);
    assert_eq!(rows.row_data(1).unwrap().route_mode, 0);

    // Revert discards draft changes including route_mode.
    let _ = app.ui_intent(Intent::ApplicationRulesRevert, "", "");
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_dirty());
    let rows = data.get_application_rules_rows();
    assert!(rows.row_data(0).unwrap().show_route_mode);
    assert_eq!(rows.row_data(0).unwrap().route_mode, 0);
}

#[test]
fn desktop_application_rules_custom_rules_add_validate_limit_and_remove() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::{
        application_rules::{Target, TargetKind},
        desktop_application_rules::{
            APP_CUSTOM_RULE_KINDS, APP_CUSTOM_RULE_LIMIT, AppCustomRule, Rule,
        },
    };

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Settings);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let mut doc = desktop_application_document(Status::Applied);
    doc.rules.push(Rule::exact(
        r"C:\Fixture\app.exe",
        doc.targets[1].clone(),
        true,
    ));

    let _ = app.ui_intent(Intent::ApplicationRulesOpen, "", "");
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    app.present_slint(&data, &mut models);

    assert_eq!(
        data.get_application_rules_custom_rule_kinds().row_count(),
        APP_CUSTOM_RULE_KINDS.len()
    );

    // Invalid value triggers error and adds nothing.
    let _ = app.ui_intent(Intent::ApplicationRulesCustomRuleKind, "0", "");
    let _ = app.ui_intent(Intent::ApplicationRulesCustomRuleValue, "bad,domain", "");
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleAdd,
        r"C:\Fixture\app.exe",
        "",
    );
    app.present_slint(&data, &mut models);
    assert!(!data.get_application_rules_error().is_empty());
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .custom_rule_count,
        0
    );

    // Valid value adds custom rule, clears input, and enables save.
    let ctx = data.get_application_rules_target_context().to_string();
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleValue,
        "play.googleapis.com",
        "",
    );
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleTarget,
        &format!("{ctx}:1"),
        "",
    );
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleAdd,
        r"C:\Fixture\app.exe",
        "",
    );
    app.present_slint(&data, &mut models);
    assert!(data.get_application_rules_error().is_empty());
    assert!(data.get_application_rules_custom_rule_value().is_empty());
    assert!(data.get_application_rules_can_save());
    let row = data.get_application_rules_rows().row_data(0).unwrap();
    assert_eq!(row.custom_rule_count, 1);
    let cr = row.custom_rules.row_data(0).unwrap();
    assert_eq!(cr.kind.as_str(), "DOMAIN");
    assert_eq!(cr.value.as_str(), "play.googleapis.com");
    assert!(!cr.target_missing);

    // Remove deletes the custom rule.
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleRemove,
        r"C:\Fixture\app.exe",
        "0",
    );
    app.present_slint(&data, &mut models);
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .custom_rule_count,
        0
    );

    // Reaching APP_CUSTOM_RULE_LIMIT blocks adding another rule and shows limit error.
    let mut full_doc = desktop_application_document(Status::Applied);
    let mut full_rule = Rule::exact(r"C:\Fixture\full.exe", full_doc.targets[1].clone(), true);
    for idx in 0..APP_CUSTOM_RULE_LIMIT {
        full_rule.custom_rules.push(AppCustomRule {
            kind: "DOMAIN".into(),
            value: format!("host-{idx}.example.com"),
            target: Target {
                kind: TargetKind::Direct,
                ..Default::default()
            },
            reject_missing: true,
        });
    }
    full_doc.rules.push(full_rule);
    let _ = app.ui_intent(Intent::ApplicationRulesRefresh, "", "");
    app.present_slint(&data, &mut models);
    let req: u64 = data
        .get_application_rules_target_context()
        .to_string()
        .parse()
        .unwrap();
    let _ = app.update(Message::ApplicationRulesLoaded(req, Ok(Some(full_doc))));
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleValue,
        "extra.example.com",
        "",
    );
    let _ = app.ui_intent(
        Intent::ApplicationRulesCustomRuleAdd,
        r"C:\Fixture\full.exe",
        "",
    );
    app.present_slint(&data, &mut models);
    assert!(
        data.get_application_rules_error()
            .contains(&APP_CUSTOM_RULE_LIMIT.to_string())
    );
    assert_eq!(
        data.get_application_rules_rows()
            .row_data(0)
            .unwrap()
            .custom_rule_count,
        APP_CUSTOM_RULE_LIMIT as i32
    );
}

#[test]
fn traffic_detail_route_mode_host_quick_actions_and_follow_guard() {
    use peko::control::{
        DesktopApplicationRulesDocument as Document, DesktopApplicationRulesStatus as Status,
    };
    use peko_client_core::{
        application_rules::{RouteMode, Target, TargetKind},
        desktop_application_rules::{AppCustomRule, MatchMode, Rule},
    };

    ui_testing::initialize(950, 700);
    let mut app = fixture(Page::Traffic);
    app.settings.traffic_stats_enabled = true;
    app.traffic.envelope = Some(peko_client_runtime::control::TrafficLedgerEnvelope {
        enabled: true,
        record_hosts: true,
        record_apps: true,
        running: true,
        core_v2: true,
        db_size_bytes: 2 * 1024 * 1024,
        profile_labels: [("fixture".into(), "Fixture".into())].into_iter().collect(),
        report: Some(peko_client_core::api::TrafficLedgerReport {
            enabled: true,
            from: "2026-12-07".into(),
            to: "2026-12-13".into(),
            by: Some(peko_client_core::api::TrafficGroupBy::App),
            group_by: vec![peko_client_core::api::TrafficGroupBy::App],
            upload: 200,
            download: 1_000,
            requests: 4,
            proxy_upload: 200,
            proxy_download: 1_000,
            direct_upload: 0,
            direct_download: 0,
            db_size_bytes: 2 * 1024 * 1024,
            others: None,
            rows: vec![peko_client_core::api::TrafficLedgerRow {
                app: "chrome.exe".into(),
                host: "play.googleapis.com".into(),
                group: "Proxy".into(),
                policy: "HK-01".into(),
                source: "fixture".into(),
                download: 1_000,
                upload: 200,
                requests: 4,
                ..Default::default()
            }],
        }),
    });

    let data = peko_desktop_protocol::UiData::default();
    app.present_traffic(&data);
    let row_id = data
        .get_traffic_rows()
        .row_data(0)
        .unwrap()
        .row_id
        .to_string();
    let _ = app.open_traffic_detail(&row_id);
    let generation = app.traffic.detail.as_ref().unwrap().generation;

    let targets = peko_client_core::desktop_application_rules::targets(
        "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\nrules: ['MATCH,Proxy']\n",
    )
    .unwrap();
    let proxy_idx = targets
        .iter()
        .position(|t| t.kind == TargetKind::Group && t.name == "Proxy")
        .unwrap();
    let follow_idx = targets
        .iter()
        .position(|t| t.kind == TargetKind::Follow)
        .unwrap();

    let mut rule = Rule {
        image_path: "chrome.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: targets[proxy_idx].clone(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::FollowRules,
        custom_rules: Vec::new(),
    };
    let doc = Document {
        profile: "fixture".into(),
        source_digest: "src-1".into(),
        rules_revision: "r1".into(),
        applied_rules_revision: Some("r1".into()),
        rules: vec![rule.clone()],
        default_target: Target::default(),
        default_reject_missing: true,
        default_route_mode: RouteMode::FollowRules,
        targets: targets.clone(),
        status: Status::Applied,
        loopback_ingress_supported: false,
        routing_pipeline_order: Default::default(),
        pinned_site_rules_count: 0,
        global_site_rules_count: 0,
        app_site_rules_count: 0,
        proxy_mode: Default::default(),
    };
    app.accept_traffic_detail_rule(generation, Ok(Some(doc.clone())));
    app.present_traffic_detail(&data, Language::SimplifiedChinese);

    assert!(data.get_traffic_detail_rule_show_route_mode());
    assert_eq!(data.get_traffic_detail_rule_route_mode(), 0);
    assert!(!data.get_traffic_detail_rule_can_save());

    // Changing route_mode alone enables can_save_detail_rule.
    let _ = app.ui_intent(Intent::TrafficDetailRuleRouteMode, "1", "");
    app.present_traffic_detail(&data, Language::SimplifiedChinese);
    assert_eq!(data.get_traffic_detail_rule_route_mode(), 1);
    assert!(data.get_traffic_detail_rule_can_save());

    // Switching target to Follow clears route_mode and hides route_mode selector.
    let ctx = data.get_traffic_detail_rule_context().to_string();
    let _ = app.ui_intent(
        Intent::TrafficDetailRuleTarget,
        &format!("{ctx}:{follow_idx}"),
        "",
    );
    app.present_traffic_detail(&data, Language::SimplifiedChinese);
    assert!(!data.get_traffic_detail_rule_show_route_mode());
    assert_eq!(data.get_traffic_detail_rule_route_mode(), 0);

    // Pure rule change preserves rule when custom_rules is non-empty even on Follow.
    rule.custom_rules.push(AppCustomRule {
        kind: "DOMAIN".into(),
        value: "keep.example.com".into(),
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
    });
    let mut doc_with_custom = doc.clone();
    doc_with_custom.rules = vec![rule];
    let keep_change = traffic::build_detail_rule_save_change(
        &doc_with_custom,
        "chrome.exe",
        targets[follow_idx].clone(),
        RouteMode::FollowRules,
        Language::SimplifiedChinese,
    )
    .unwrap();
    assert!(keep_change.close_connections);
    assert_eq!(keep_change.rules.len(), 1);
    assert_eq!(keep_change.rules[0].target.kind, TargetKind::Follow);
    assert_eq!(keep_change.rules[0].custom_rules.len(), 1);

    // Quick host rule builders handle Domain, IPv4 (/32), IPv6 (/128) and case-insensitive upsert.
    let domain_change = traffic::build_detail_host_rule_change(
        &doc,
        "chrome.exe",
        "Play.Googleapis.Com",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        Language::SimplifiedChinese,
    )
    .unwrap();
    assert!(domain_change.close_connections);
    assert_eq!(domain_change.rules[0].custom_rules.len(), 1);
    assert_eq!(domain_change.rules[0].custom_rules[0].kind, "DOMAIN");
    assert_eq!(
        domain_change.rules[0].custom_rules[0].value,
        "Play.Googleapis.Com"
    );
    assert_eq!(
        domain_change.rules[0].custom_rules[0].target.kind,
        TargetKind::Direct
    );

    let mut upsert_doc = doc.clone();
    upsert_doc.rules = domain_change.rules;
    let upserted = traffic::build_detail_host_rule_change(
        &upsert_doc,
        "chrome.exe",
        "play.googleapis.com",
        Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        Language::SimplifiedChinese,
    )
    .unwrap();
    assert_eq!(upserted.rules[0].custom_rules.len(), 1);
    assert_eq!(
        upserted.rules[0].custom_rules[0].target.kind,
        TargetKind::Reject
    );

    let v4_change = traffic::build_detail_host_rule_change(
        &doc,
        "chrome.exe",
        "1.1.1.1",
        Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        Language::SimplifiedChinese,
    )
    .unwrap();
    assert_eq!(v4_change.rules[0].custom_rules[0].kind, "IP-CIDR");
    assert_eq!(v4_change.rules[0].custom_rules[0].value, "1.1.1.1/32");

    let v6_change = traffic::build_detail_host_rule_change(
        &doc,
        "chrome.exe",
        "2606:4700:4700::1111",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        Language::SimplifiedChinese,
    )
    .unwrap();
    assert_eq!(v6_change.rules[0].custom_rules[0].kind, "IP-CIDR6");
    assert_eq!(
        v6_change.rules[0].custom_rules[0].value,
        "2606:4700:4700::1111/128"
    );

    // Claude protection blocks TrafficDetailRuleRouteMode and TrafficDetailHostRule.
    app.accept_traffic_detail_rule(generation, Ok(Some(doc)));
    app.settings.claude_protection = Some(Arc::new(peko_client_core::protection::Protection::new(
        "fixture".into(),
        "node".into(),
        peko_client_core::protection::Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));
    let _ = app.ui_intent(Intent::TrafficDetailRuleRouteMode, "1", "");
    let _ = app.ui_intent(
        Intent::TrafficDetailHostRule,
        "blocked.example.com",
        "direct",
    );
    app.present_traffic_detail(&data, Language::SimplifiedChinese);
    assert!(!data.get_traffic_detail_rule_writable());
    assert_eq!(data.get_traffic_detail_rule_route_mode(), 0);
}

#[test]
fn connections_display_and_search_by_app_name() {
    let mut app = fixture(Page::Connections);
    app.snapshot.connections = serde_json::from_value(serde_json::json!({
        "connections": [
            {
                "id": "c-cursor",
                "metadata": {
                    "host": "api2.cursor.sh",
                    "process": "/Applications/Cursor.app/Contents/MacOS/Cursor",
                    "network": "tcp"
                },
                "rule": "Match",
                "chains": ["Proxy"]
            },
            {
                "id": "c-chrome",
                "metadata": {
                    "host": "www.google.com",
                    "process": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    "network": "tcp"
                },
                "rule": "Match",
                "chains": ["Proxy"]
            }
        ]
    }))
    .unwrap();

    let (total, rows) = app.connection_rows();
    assert_eq!(total, 2);
    assert_eq!(rows[0].app_name.as_str(), "Cursor");
    assert_eq!(rows[1].app_name.as_str(), "chrome.exe");

    let _ = app.ui_intent(Intent::Query, "Cursor", "");
    let (filtered_total, filtered_rows) = app.connection_rows();
    assert_eq!(filtered_total, 1);
    assert_eq!(filtered_rows[0].id.as_str(), "c-cursor");
}

#[test]
fn diagnostics_hub_sidebar_and_tools_tabs_switch_pages() {
    ui_testing::initialize(950, 700);
    let app = fixture(Page::Doctor);
    let window = AppWindow::new().unwrap();
    let data = window.global::<UiData>();
    let mut models = ViewModels::default();
    models.attach(&data);
    let events = pointer_events(&window);
    track_targets(&window);

    app.present_slint(&data, &mut models);
    data.set_ready(true);
    window.show().unwrap();
    motion_frame(&window, 0);

    for (w, h, scale) in [(950u32, 700u32, 1.0f32), (800, 450, 1.5)] {
        window.window().set_size(slint::PhysicalSize::new(w, h));
        window
            .global::<peko_client_ui::Theme>()
            .set_text_scale(scale);
        TARGETS.with(|targets| targets.borrow_mut().clear());
        window
            .global::<UiGeometry>()
            .set_revision(window.global::<UiGeometry>().get_revision().wrapping_add(1));
        motion_frame(&window, 0);

        assert!(
            TARGETS.with(|t| t.borrow().contains_key("nav:诊断工具")),
            "missing grouped Diagnostics sidebar item at {w}x{h} scale={scale}"
        );
        for tab in ["tools-tab:11", "tools-tab:6", "tools-tab:7", "tools-tab:8"] {
            let bounds = target_bounds(tab);
            assert!(
                bounds[0] >= 0.0 && bounds[0] + bounds[2] <= w as f32 + 2.0,
                "{tab} overflowed at {w}x{h} scale={scale}: {bounds:?}"
            );
            assert!(
                bounds[1] >= 0.0 && bounds[1] + bounds[3] <= h as f32,
                "{tab} clipped vertically at {w}x{h} scale={scale}: {bounds:?}"
            );
        }
    }

    window.window().set_size(slint::PhysicalSize::new(950, 700));
    window.global::<peko_client_ui::Theme>().set_text_scale(1.0);
    TARGETS.with(|targets| targets.borrow_mut().clear());
    window
        .global::<UiGeometry>()
        .set_revision(window.global::<UiGeometry>().get_revision().wrapping_add(1));
    motion_frame(&window, 0);
    events.borrow_mut().clear();

    click_target(&window, "tools-tab:6");
    click_target(&window, "tools-tab:7");
    click_target(&window, "tools-tab:8");
    let recorded = events.borrow();
    assert_eq!(
        recorded.as_slice(),
        &[
            (Intent::Navigate, "6".into(), "".into()),
            (Intent::Navigate, "7".into(), "".into()),
            (Intent::Navigate, "8".into(), "".into()),
        ]
    );
    window.hide().unwrap();
}

#[test]
fn routing_pipeline_presentation_reflects_all_orders_and_actual_rule_counts() {
    use peko_client_core::{
        application_rules::{Target, TargetKind},
        desktop_application_rules::{AppCustomRule, MatchMode, Rule},
        rule_manager::{BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope},
    };
    use std::sync::Arc;

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);

    let mut app = fixture(Page::ApplicationProxy);
    app.settings.active_profile = Some("fixture".into());
    app.settings.global_override_enabled = true;
    app.application_rules.override_prepend_rules_count = 3;
    app.settings.browser_site_rules = vec![
        BrowserSiteRule {
            id: "s-pinned".into(),
            rule: "DOMAIN,pin.example,DIRECT".into(),
            enabled: true,
            target: Some(Target::default()),
            scope: SiteRuleScope::Pinned,
        },
        BrowserSiteRule {
            id: "s-global-1".into(),
            rule: "DOMAIN,g1.example,DIRECT".into(),
            enabled: true,
            target: Some(Target::default()),
            scope: SiteRuleScope::Global,
        },
        BrowserSiteRule {
            id: "s-global-2".into(),
            rule: "DOMAIN,g2.example,DIRECT".into(),
            enabled: true,
            target: Some(Target::default()),
            scope: SiteRuleScope::Global,
        },
        BrowserSiteRule {
            id: "s-global-disabled".into(),
            rule: "DOMAIN,off.example,DIRECT".into(),
            enabled: false,
            target: Some(Target::default()),
            scope: SiteRuleScope::Global,
        },
        BrowserSiteRule {
            id: "s-app".into(),
            rule: "DOMAIN,app.example,DIRECT".into(),
            enabled: true,
            target: Some(Target::default()),
            scope: SiteRuleScope::App {
                app: "chrome.exe".into(),
            },
        },
    ];
    let mut rule = Rule::exact(
        r"C:\Apps\chrome.exe",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    rule.match_mode = MatchMode::ProcessName;
    rule.custom_rules = vec![
        AppCustomRule {
            kind: "DOMAIN-SUFFIX".into(),
            value: "example.com".into(),
            target: Target::default(),
            reject_missing: true,
        },
        AppCustomRule {
            kind: "RULE-SET".into(),
            value: "streaming".into(),
            target: Target::default(),
            reject_missing: true,
        },
    ];
    app.settings
        .desktop_application_rules
        .insert("fixture".into(), Arc::new(vec![rule]));

    let expected_pinned = "置顶覆写块（1 条启用）";
    let expected_app_site = "应用内网站块（3 条启用）";
    let expected_global_site = "全局网站与覆写块（5 条启用）";
    let expected_app_default = "应用分流块（1 条生效）";
    let expected_subscription = "订阅规则块";

    for (order, expected_prefixes) in [
        (
            RoutingPipelineOrder::Default,
            [
                expected_pinned,
                expected_app_site,
                expected_global_site,
                expected_app_default,
                expected_subscription,
            ],
        ),
        (
            RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
            [
                expected_pinned,
                expected_app_site,
                expected_app_default,
                expected_global_site,
                expected_subscription,
            ],
        ),
        (
            RoutingPipelineOrder::GlobalSiteBeforeAppSite,
            [
                expected_pinned,
                expected_global_site,
                expected_app_site,
                expected_app_default,
                expected_subscription,
            ],
        ),
    ] {
        app.settings.routing_pipeline_order = order;
        app.present(&data, &mut models);

        assert_eq!(data.get_routing_pipeline_order().as_str(), order.as_str());
        assert_eq!(data.get_routing_pipeline_order_options().row_count(), 3);
        assert_eq!(data.get_routing_pipeline_order_values().row_count(), 3);
        assert_eq!(data.get_routing_pipeline_blocks().row_count(), 5);
        for (idx, expected_prefix) in expected_prefixes.iter().enumerate() {
            let rendered = data.get_routing_pipeline_blocks().row_data(idx).unwrap();
            assert!(
                rendered.contains(expected_prefix),
                "order={order:?} block[{idx}] mismatch: {rendered}"
            );
            if *expected_prefix == expected_app_default {
                assert!(
                    rendered.contains("强制出口在此截断后续块")
                        && rendered.contains("遵循规则仅改写底部订阅代理出口"),
                    "AppDefault block missing routing semantics note: {rendered}"
                );
            }
        }
    }

    // Disabling global_override_enabled excludes override prepend-rules from GlobalSite count.
    app.settings.global_override_enabled = false;
    app.present(&data, &mut models);
    let global_block = data.get_routing_pipeline_blocks().row_data(1).unwrap();
    assert!(
        global_block.contains("全局网站与覆写块（2 条启用）"),
        "expected only 2 global site rules when override disabled, got: {global_block}"
    );
}

#[test]
fn routing_pipeline_order_intent_dispatches_action_and_respects_claude_protection() {
    use peko_client_core::rule_manager::RoutingPipelineOrder;
    use peko_desktop_protocol::Intent;

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);

    let mut app = fixture(Page::ApplicationProxy);
    app.present(&data, &mut models);
    app.busy = true;

    // Selecting current value is a no-op.
    let _ = app.intent(Intent::RoutingPipelineOrder, "default", "");
    assert!(app.queued_actions.is_empty());

    // Selecting each non-current value queues Action::RoutingPipelineOrder.
    let _ = app.intent(
        Intent::RoutingPipelineOrder,
        "app_default_before_global_site",
        "",
    );
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::RoutingPipelineOrder(
            RoutingPipelineOrder::AppDefaultBeforeGlobalSite
        ))
    ));

    let label_global_first =
        messages::routing_pipeline_order_global_site_first(Language::SimplifiedChinese);
    let _ = app.intent(Intent::RoutingPipelineOrder, label_global_first, "");
    assert!(matches!(
        app.queued_actions.pop_front(),
        Some(Action::RoutingPipelineOrder(
            RoutingPipelineOrder::GlobalSiteBeforeAppSite
        ))
    ));

    // Claude protection blocks switching pipeline order both in intent and command layers.
    app.busy = false;
    app.settings.claude_protection = Some(std::sync::Arc::new(
        peko_client_core::protection::Protection::new(
            "fixture".into(),
            "node".into(),
            peko_client_core::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        ),
    ));
    let _ = app.intent(
        Intent::RoutingPipelineOrder,
        "app_default_before_global_site",
        "",
    );
    assert!(app.queued_actions.is_empty());
    assert!(
        !Action::RoutingPipelineOrder(RoutingPipelineOrder::Default).allowed_during_protection()
    );
}

#[test]
fn application_rules_and_traffic_hints_reflect_loopback_ingress_support() {
    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);

    let mut app = fixture(Page::ApplicationProxy);
    app.settings.active_profile = Some("fixture".into());
    app.snapshot.running = true;
    app.snapshot.tun = true;
    app.snapshot.system_proxy = true;
    app.snapshot.mode = "rule".into();

    let _ = app.open_application_rules_page();
    let mut doc = desktop_applied_rules_document("r1");
    doc.loopback_ingress_supported = false;
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc.clone()))));
    app.present(&data, &mut models);

    assert!(
        data.get_application_rules_combined_hint()
            .contains("系统代理/PAC")
            && data
                .get_application_rules_combined_hint()
                .contains("尚未纳入应用分流")
    );
    assert!(
        data.get_routing_pipeline_ingress_summary()
            .contains("仅对 TUN 入站生效")
    );

    let _ = app.refresh_application_rules();
    doc.loopback_ingress_supported = true;
    let _ = app.update(Message::ApplicationRulesLoaded(2, Ok(Some(doc.clone()))));
    app.present(&data, &mut models);

    assert!(
        data.get_application_rules_combined_hint()
            .contains("统一纳入应用分流")
    );
    assert!(
        data.get_routing_pipeline_ingress_summary()
            .contains("统一纳入应用分流")
    );

    // Traffic detail panel also respects loopback_ingress_supported.
    app.page = Page::Traffic;
    app.settings.traffic_stats_enabled = true;
    app.traffic.envelope = Some(peko_client_runtime::control::TrafficLedgerEnvelope {
        enabled: true,
        record_hosts: true,
        record_apps: true,
        running: true,
        core_v2: true,
        db_size_bytes: 2 * 1024 * 1024,
        profile_labels: [("fixture".into(), "Fixture".into())].into_iter().collect(),
        report: Some(peko_client_core::api::TrafficLedgerReport {
            enabled: true,
            from: "2026-12-07".into(),
            to: "2026-12-13".into(),
            by: Some(peko_client_core::api::TrafficGroupBy::App),
            group_by: vec![peko_client_core::api::TrafficGroupBy::App],
            upload: 200,
            download: 1_000,
            requests: 4,
            proxy_upload: 200,
            proxy_download: 1_000,
            direct_upload: 0,
            direct_download: 0,
            db_size_bytes: 2 * 1024 * 1024,
            others: None,
            rows: vec![peko_client_core::api::TrafficLedgerRow {
                app: "chrome.exe".into(),
                host: "play.googleapis.com".into(),
                group: "Proxy".into(),
                policy: "HK-01".into(),
                source: "fixture".into(),
                download: 1_000,
                upload: 200,
                requests: 4,
                ..Default::default()
            }],
        }),
    });
    app.present_traffic(&data);
    let row_id = data
        .get_traffic_rows()
        .row_data(0)
        .unwrap()
        .row_id
        .to_string();
    let _ = app.open_traffic_detail(&row_id);
    let generation = app.traffic.detail.as_ref().unwrap().generation;
    doc.loopback_ingress_supported = true;
    app.accept_traffic_detail_rule(generation, Ok(Some(doc)));
    app.present_traffic_detail(&data, Language::SimplifiedChinese);

    assert_eq!(data.get_traffic_detail_rule_hint_tone(), 1);
    assert!(
        data.get_traffic_detail_rule_hint()
            .contains("统一纳入应用分流")
    );
}

#[test]
fn application_rules_delay_resolution_shared_cache_and_guards() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::{
        application_rules::{Target, TargetKind},
        desktop_application_rules::{AppCustomRule, GLOBAL_PROFILE_ID, Rule},
    };
    use sha2::{Digest, Sha256};

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);

    let mut app = fixture(Page::ApplicationProxy);
    let main_profile = Profile {
        id: "main".into(),
        name: "Main".into(),
        source: "https://example.invalid/main.yaml".into(),
        updated: 1_700_000_000,
        usage: None,
        builtin: false,
        age_secret_key: None,
    };
    let sec_profile = Profile {
        id: "sec".into(),
        name: "Secondary".into(),
        source: "https://example.invalid/sec.yaml".into(),
        updated: 1_700_000_000,
        usage: None,
        builtin: false,
        age_secret_key: None,
    };
    app.profiles = vec![main_profile, sec_profile];
    app.settings.active_profile = Some("main".into());
    app.snapshot.running = true;
    app.snapshot.tun = true;
    app.snapshot.mode = "rule".into();

    let sec_hash = peko_client_core::file_hash::hex(Sha256::digest(b"sec"));
    let sec_node = format!("peko-sub-{}-SecNode", &sec_hash[..8]);
    let sec_dup = format!("peko-sub-{}-1-SecDup", &sec_hash[..8]);
    let sec_rematch = format!("peko-sub-{}-entry", &sec_hash[..8]);
    app.snapshot.proxies = serde_json::from_value(serde_json::json!({
        "proxies": {
            "Proxy": { "type": "Selector", "now": "HK-01", "all": ["HK-01", "DIRECT"] },
            "HK-01": { "type": "Shadowsocks" },
            "LB-Pool": { "type": "LoadBalance", "all": ["HK-01"] },
            sec_node.clone(): { "type": "VMess" },
            sec_dup.clone(): { "type": "Trojan" },
            sec_rematch.clone(): { "type": "Rematch" },
            "DIRECT": { "type": "Direct" },
            "REJECT": { "type": "Reject" }
        }
    }))
    .unwrap();
    app.node_delays.insert("Proxy".into(), 42);
    app.node_delays.insert("HK-01".into(), 18);
    app.node_delays.insert("LB-Pool".into(), 65);
    app.node_delays.insert(sec_node.clone(), 120);

    // Page::ApplicationProxy keeps proxies across retain_scope; Settings discards them.
    assert_eq!(Page::ApplicationProxy.scope(), Scope::Proxies);
    app.snapshot.retain_scope(Page::ApplicationProxy.scope());
    assert!(app.snapshot.proxies.proxies.contains_key("HK-01"));
    let saved_proxies = app.snapshot.proxies.clone();
    app.snapshot.retain_scope(Page::Settings.scope());
    assert!(app.snapshot.proxies.proxies.is_empty());
    app.snapshot.proxies = saved_proxies;

    // Build global scope document covering active, LB, synthesized secondary, missing secondary, and non-testable targets.
    let target_active_group = Target {
        kind: TargetKind::Group,
        profile_id: String::new(),
        name: "Proxy".into(),
        ..Default::default()
    };
    let target_active_node = Target {
        kind: TargetKind::Node,
        profile_id: "main".into(),
        name: "HK-01".into(),
        ..Default::default()
    };
    let target_lb = Target {
        kind: TargetKind::LoadBalanceGroup,
        profile_id: String::new(),
        name: "LB-Pool".into(),
        ..Default::default()
    };
    let target_sec_node = Target {
        kind: TargetKind::Node,
        profile_id: "sec".into(),
        name: "SecNode".into(),
        ..Default::default()
    };
    let target_sec_dup = Target {
        kind: TargetKind::Node,
        profile_id: "sec".into(),
        name: "SecDup".into(),
        ..Default::default()
    };
    let target_sec_missing = Target {
        kind: TargetKind::Node,
        profile_id: "sec".into(),
        name: "MissingSec".into(),
        ..Default::default()
    };
    let target_sec_profile = Target {
        kind: TargetKind::Profile,
        profile_id: "sec".into(),
        name: "Secondary".into(),
        ..Default::default()
    };
    let target_follow = Target {
        kind: TargetKind::Follow,
        ..Default::default()
    };
    let target_direct = Target {
        kind: TargetKind::Direct,
        ..Default::default()
    };
    let target_reject = Target {
        kind: TargetKind::Reject,
        ..Default::default()
    };

    let mut rule_active = Rule::exact(r"C:\Fixture\a.exe", target_active_node.clone(), true);
    rule_active.custom_rules.push(AppCustomRule {
        kind: "DOMAIN".into(),
        value: "sec.example".into(),
        target: target_sec_node.clone(),
        reject_missing: false,
    });
    let rule_lb = Rule::exact(r"C:\Fixture\b.exe", target_lb.clone(), true);
    let rule_sec_missing = Rule::exact(r"C:\Fixture\c.exe", target_sec_missing.clone(), true);
    let rule_sec_dup = Rule::exact(r"C:\Fixture\d.exe", target_sec_dup.clone(), true);
    let rule_profile = Rule::exact(r"C:\Fixture\e.exe", target_sec_profile.clone(), true);
    let mut doc = desktop_application_document(Status::Applied);
    doc.profile = GLOBAL_PROFILE_ID.into();
    doc.default_target = target_active_group.clone();
    doc.targets = vec![
        target_follow.clone(),
        target_direct.clone(),
        target_reject.clone(),
        target_lb.clone(),
        target_active_group.clone(),
        target_active_node.clone(),
        target_sec_profile.clone(),
        target_sec_node.clone(),
        target_sec_dup.clone(),
        target_sec_missing.clone(),
    ];
    doc.rules = vec![
        rule_active,
        rule_lb,
        rule_sec_missing,
        rule_sec_dup,
        rule_profile,
    ];

    app.settings
        .desktop_application_rules
        .insert(GLOBAL_PROFILE_ID.into(), Vec::new().into());
    let _ = app.open_application_rules_page();
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));
    app.present(&data, &mut models);

    assert!(data.get_application_rules_can_test());
    assert!(!data.get_application_rules_testing());
    assert!(data.get_application_rules_default_target_testable());
    assert_eq!(
        data.get_application_rules_default_target_proxy_name(),
        "Proxy"
    );
    assert_eq!(data.get_application_rules_default_target_delay(), "42 ms");
    assert_eq!(data.get_application_rules_default_target_delay_tone(), 1);

    let row0 = data.get_application_rules_rows().row_data(0).unwrap();
    assert!(row0.target_testable);
    assert_eq!(row0.target_proxy_name, "HK-01");
    assert_eq!(row0.target_delay, "18 ms");
    let cr0 = row0.custom_rules.row_data(0).unwrap();
    assert!(cr0.target_testable);
    assert_eq!(cr0.target_proxy_name, sec_node.as_str());
    assert_eq!(cr0.target_delay, "120 ms");

    let row1 = data.get_application_rules_rows().row_data(1).unwrap();
    assert!(row1.target_testable);
    assert_eq!(row1.target_proxy_name, "LB-Pool");
    assert_eq!(row1.target_delay, "65 ms");

    let row2 = data.get_application_rules_rows().row_data(2).unwrap();
    assert!(!row2.target_testable);
    let row3 = data.get_application_rules_rows().row_data(3).unwrap();
    assert!(row3.target_testable);
    assert_eq!(row3.target_proxy_name, sec_dup.as_str());
    let row4 = data.get_application_rules_rows().row_data(4).unwrap();
    assert!(!row4.target_testable);

    assert_eq!(
        app.friendly_proxy_display_name(&sec_node, Language::SimplifiedChinese),
        "[Secondary] SecNode"
    );
    assert_eq!(
        app.friendly_proxy_display_name(&sec_dup, Language::SimplifiedChinese),
        "[Secondary] SecDup"
    );

    // Non-testable built-in targets.
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_follow, GLOBAL_PROFILE_ID),
        None
    );
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_direct, GLOBAL_PROFILE_ID),
        None
    );
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_reject, GLOBAL_PROFILE_ID),
        None
    );

    // Inactive subscription scope must NOT collide with active subscription's Proxy or LB-Pool.
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_active_group, "sec"),
        None
    );
    assert_eq!(app.resolve_runtime_proxy_name(&target_lb, "sec"), None);

    // Scope collectors deduplicate and match TargetSelect category keys.
    let (all_names, _) = app.collect_application_rules_delay_targets("all");
    assert_eq!(
        all_names,
        vec![
            "LB-Pool".to_owned(),
            "Proxy".to_owned(),
            "HK-01".to_owned(),
            sec_node.clone(),
            sec_dup.clone(),
        ]
    );
    assert_eq!(
        app.collect_application_rules_delay_targets("lb").0,
        vec!["LB-Pool".to_owned()]
    );
    // Under GLOBAL_PROFILE_ID, empty profile_id belongs to "current" while explicit "main"
    // belongs to "sub:main", matching build_target_categories.
    assert_eq!(
        app.collect_application_rules_delay_targets("current").0,
        vec!["Proxy".to_owned()]
    );
    assert_eq!(
        app.collect_application_rules_delay_targets("sub:main").0,
        vec!["HK-01".to_owned()]
    );
    assert_eq!(
        app.collect_application_rules_delay_targets("sub:sec").0,
        vec![sec_node, sec_dup]
    );
    assert!(
        app.collect_application_rules_delay_targets("unknown")
            .0
            .is_empty()
    );

    // Stopped core must never mark targets testable even if snapshot.proxies is stale.
    app.snapshot.running = false;
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_active_group, GLOBAL_PROFILE_ID),
        None
    );
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_lb, GLOBAL_PROFILE_ID),
        None
    );
    assert_eq!(
        app.resolve_runtime_proxy_name(&target_sec_node, GLOBAL_PROFILE_ID),
        None
    );
    app.snapshot.running = true;
}

#[test]
fn application_rules_batch_delay_lifecycle_and_protection_guards() {
    use peko::control::DesktopApplicationRulesStatus as Status;
    use peko_client_core::{
        application_rules::{Target, TargetKind},
        desktop_application_rules::GLOBAL_PROFILE_ID,
        protection::{Previous, Protection},
    };

    let data = peko_desktop_protocol::UiData::default();
    let mut models = peko_desktop_protocol::models::ViewModels::default();
    models.attach(&data);

    let mut app = fixture(Page::ApplicationProxy);
    app.settings.active_profile = Some("main".into());
    app.snapshot.running = true;
    app.snapshot.proxies = serde_json::from_value(serde_json::json!({
        "proxies": {
            "Proxy": { "type": "Selector", "now": "HK-01", "all": ["HK-01"] },
            "HK-01": { "type": "Shadowsocks" }
        }
    }))
    .unwrap();
    let mut doc = desktop_application_document(Status::Applied);
    doc.profile = GLOBAL_PROFILE_ID.into();
    doc.targets = vec![
        Target {
            kind: TargetKind::Follow,
            ..Default::default()
        },
        Target {
            kind: TargetKind::Group,
            profile_id: "main".into(),
            name: "Proxy".into(),
            ..Default::default()
        },
        Target {
            kind: TargetKind::Node,
            profile_id: "main".into(),
            name: "HK-01".into(),
            ..Default::default()
        },
    ];
    app.settings
        .desktop_application_rules
        .insert(GLOBAL_PROFILE_ID.into(), Vec::new().into());
    let _ = app.open_application_rules_page();
    let _ = app.update(Message::ApplicationRulesLoaded(1, Ok(Some(doc))));

    // Intent::ApplicationRulesTestNodes stays allowed during Claude protection,
    // and rejects empty-target notices cleanly without error.
    app.settings.claude_protection = Some(Arc::new(Protection::new(
        "fixture".into(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    )));
    // Intent::ApplicationRulesTestNodes stays allowed during Claude protection.
    // Non-error notices are intentionally silent: present_notice clears `error` when
    // `!notice_visible` without showing a banner or overwriting `notice`.
    app.error = true;
    app.notice_visible = false;
    let _ = app.ui_intent(Intent::ApplicationRulesTestNodes, "lb", "");
    assert!(!app.error);
    assert!(!app.notice_visible);

    // Guards: refused while stopped, working, protection_pending, or exiting (error stays set).
    app.snapshot.running = false;
    app.error = true;
    app.notice_visible = false;
    let _ = app.ui_intent(Intent::ApplicationRulesTestNodes, "lb", "");
    assert!(app.error && !app.notice_visible);
    app.snapshot.running = true;
    app.working = true;
    app.error = true;
    let _ = app.ui_intent(Intent::ApplicationRulesTestNodes, "lb", "");
    assert!(app.error && !app.notice_visible);
    app.working = false;
    app.claude.protection_pending = Some(true);
    app.error = true;
    let _ = app.ui_intent(Intent::ApplicationRulesTestNodes, "lb", "");
    assert!(app.error && !app.notice_visible);
    app.claude.protection_pending = None;
    app.exiting = true;
    app.error = true;
    let _ = app.ui_intent(Intent::ApplicationRulesTestNodes, "lb", "");
    assert!(app.error && !app.notice_visible);
    app.exiting = false;
    app.error = false;
    app.settings.claude_protection = None;

    // Simulate active batch streaming, stale generation filtering, and zero-reachable completion
    // (must NOT trigger recover_unreachable).
    let generation = app.delay_generation;
    let (handle, _reg) = AbortHandle::new_pair();
    app.target_batch_aborters
        .insert("app-rules:all".into(), handle);
    app.testing_target_batches.insert(
        "app-rules:all".into(),
        ["Proxy".to_owned(), "HK-01".to_owned()]
            .into_iter()
            .collect(),
    );
    assert!(app.is_node_testing_direct("HK-01"));
    app.present(&data, &mut models);
    assert!(data.get_application_rules_testing());
    let current_cat = data
        .get_application_rules_target_groups()
        .row_data(1)
        .unwrap();
    assert!(current_cat.testable);
    assert!(current_cat.testing);

    // Stale generation progress is ignored.
    let _ = app.update(Message::ApplicationRulesDelayProgress(
        generation.wrapping_add(1),
        "app-rules:all".into(),
        "HK-01".into(),
        12,
    ));
    assert!(!app.node_delays.contains_key("HK-01"));

    // Matching generation streams result into shared cache.
    let _ = app.update(Message::ApplicationRulesDelayProgress(
        generation,
        "app-rules:all".into(),
        "HK-01".into(),
        0,
    ));
    assert_eq!(app.node_delays.get("HK-01"), Some(&0));

    // All-zero completion updates delays, keeps non-error outcome silent, does not start recovery.
    app.error = true;
    app.notice_visible = false;
    let _ = app.update(Message::ApplicationRulesDelayDone(
        generation,
        "app-rules:all".into(),
        "应用代理节点".into(),
        Ok(BTreeMap::from([("Proxy".into(), 0), ("HK-01".into(), 0)])),
    ));
    assert!(!app.testing_target_batches.contains_key("app-rules:all"));
    assert!(!app.target_batch_aborters.contains_key("app-rules:all"));
    assert_eq!(app.node_delays.get("Proxy"), Some(&0));
    assert_eq!(app.node_delays.get("HK-01"), Some(&0));
    assert!(app.recovery_aborter.is_none());
    assert!(!app.error);
    assert!(!app.notice_visible);

    // Error completion sets error = true and shows the failure banner.
    let (handle, _reg) = AbortHandle::new_pair();
    app.target_batch_aborters
        .insert("app-rules:current".into(), handle);
    app.testing_target_batches
        .insert("app-rules:current".into(), BTreeSet::new());
    let _ = app.update(Message::ApplicationRulesDelayDone(
        generation,
        "app-rules:current".into(),
        "当前订阅".into(),
        Err("boom".into()),
    ));
    assert!(app.error);
    assert!(app.notice_visible);
    assert!(app.notice.contains("boom"));

    // Manual delay cancellation clears active batches and aborters.
    let (handle, _reg) = AbortHandle::new_pair();
    app.target_batch_aborters
        .insert("app-rules:all".into(), handle);
    app.testing_target_batches
        .insert("app-rules:all".into(), BTreeSet::from(["Proxy".to_owned()]));
    app.cancel_manual_delay_checks();
    assert!(app.testing_target_batches.is_empty());
    assert!(app.target_batch_aborters.is_empty());
}
