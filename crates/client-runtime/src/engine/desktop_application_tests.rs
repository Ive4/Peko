use super::*;
#[path = "application_capture_tests.rs"]
mod capture_tests;
use crate::control::{
    DesktopApplicationRulesChange as Change, DesktopApplicationRulesStatus as Status,
};
use peko_client_core::{
    application_rules::{RouteMode, Target, TargetKind},
    desktop_application_rules::{AppCustomRule, MatchMode, Rule},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use yaml_serde::Value as Yaml;

const RAW: &str = "proxies: [{name: Leaf, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,DIRECT']\nlocal-application-rules: [untrusted]\n";
#[cfg(windows)]
const SELECTOR_RAW: &str = "proxies: [{name: Leaf, type: socks5, server: 192.0.2.1, port: 1080}]\nproxy-groups: [{name: Choice, type: select, proxies: [DIRECT, Leaf]}]\nprofile: {store-selected: false}\nrules: ['MATCH,Choice']\n";

fn reject(path: String) -> Rule {
    Rule::exact(
        path,
        Target {
            kind: TargetKind::Reject,
            ..Target::default()
        },
        true,
    )
}

fn fixture() -> (tempfile::TempDir, Engine, String) {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let mut engine = test_support::fixture(store);
    let id = uuid::Uuid::new_v4().to_string();
    engine.profiles.push(Profile {
        age_secret_key: None,
        id: id.clone(),
        name: "fixture".into(),
        source: "fixture.yaml".into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    std::fs::write(engine.store.profile_path(&id).unwrap(), RAW).unwrap();
    engine.settings.active_profile = Some(id.clone());
    engine.settings.proxy_mode = ProxyMode::Tun;
    engine.settings.run_mode = "rule".into();
    engine.settings.desktop_application_rules.insert(
        id.clone(),
        Arc::new(vec![reject("/missing/Browser".into())]),
    );
    engine.store.save_settings(&engine.settings).unwrap();
    (root, engine, id)
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_windows_rule_mode_uses_managed_payload_without_tun() {
    use crate::platform::windows_service::capture_launch::CaptureLaunch;
    let (_root, mut engine, id) = fixture();
    let core = attach_with(&mut engine, &id, "global", false).await;
    engine.test_desktop.as_mut().unwrap().qualified = false;
    engine.windows_capture_launch =
        Some(CaptureLaunch::new(uuid::Uuid::new_v4(), Default::default()));
    engine.mode("rule").await.unwrap();
    {
        let core = core.lock().unwrap();
        assert_eq!(core.yaml["tun"]["enable"].as_bool(), Some(false));
        let rules = core.yaml["local-application-rules"].as_sequence().unwrap();
        assert!(
            rules
                .iter()
                .any(|rule| rule.as_str().unwrap().contains("MANAGED-APPLICATION"))
        );
    }
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::Applied
    );
    engine.windows_capture_launch = None;
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::Unqualified
    );
}

#[tokio::test]
async fn desktop_application_rules_global_scope_persists_across_profile_switches() {
    use peko_client_core::desktop_application_rules::GLOBAL_PROFILE_ID;
    let (_root, mut engine, id_a) = fixture();
    engine.settings.desktop_application_rules.clear();
    let id_b = uuid::Uuid::new_v4().to_string();
    engine.profiles.push(Profile {
        age_secret_key: None,
        id: id_b.clone(),
        name: "BackupSub".into(),
        source: "backup.yaml".into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    let raw_b = "proxies: [{name: NodeB, type: socks5, server: 192.0.2.2, port: 1081}]\nproxy-groups: [{name: ProxyB, type: select, proxies: [NodeB]}]\nrules: ['MATCH,ProxyB']\n";
    std::fs::write(engine.store.profile_path(&id_b).unwrap(), raw_b).unwrap();
    let controller = attach(&mut engine, &id_a).await;

    let doc = engine
        .desktop_application_rules_document(GLOBAL_PROFILE_ID)
        .await
        .unwrap();
    assert_eq!(doc.profile, GLOBAL_PROFILE_ID);
    assert_eq!(doc.status, Status::NoRules);
    assert!(
        doc.targets
            .iter()
            .any(|t| t.kind == TargetKind::Profile && t.profile_id == id_a),
        "global targets should include active profile as secondary option"
    );
    assert!(
        doc.targets
            .iter()
            .any(|t| t.kind == TargetKind::Profile && t.profile_id == id_b),
        "global targets should include secondary profile option"
    );

    let sub_b_target = doc
        .targets
        .iter()
        .find(|t| t.kind == TargetKind::Profile && t.profile_id == id_b)
        .unwrap()
        .clone();
    let global_rule = Rule {
        image_path: "codex.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Target::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let receipt = engine
        .save_desktop_application_rules(Change {
            profile: GLOBAL_PROFILE_ID.into(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: vec![global_rule],
            default_target: sub_b_target,
            default_reject_missing: false,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.profile, GLOBAL_PROFILE_ID);
    assert_eq!(receipt.rules.len(), 1);
    assert!(controller.lock().unwrap().yaml["local-application-rules"].is_sequence());
    let after_save = engine
        .desktop_application_rules_document(GLOBAL_PROFILE_ID)
        .await
        .unwrap();
    assert_eq!(after_save.status, Status::Applied);

    // Switch active default subscription to profile B; global rules must still apply!
    engine.activate(id_b.clone()).await.unwrap();
    assert!(
        controller.lock().unwrap().yaml["local-application-rules"].is_sequence(),
        "global rules must remain compiled after switching active profile"
    );
    let after_switch = engine
        .desktop_application_rules_document(GLOBAL_PROFILE_ID)
        .await
        .unwrap();
    assert_eq!(after_switch.status, Status::Applied);
}

#[tokio::test]
async fn desktop_application_list_running_processes_returns_entries() {
    let (_root, engine, _id) = fixture();
    let processes = engine.list_running_processes().await.unwrap();
    assert!(!processes.is_empty());
    assert!(
        processes
            .iter()
            .all(|p| !p.name.is_empty() && !p.path.is_empty())
    );
}

struct Controller {
    yaml: Yaml,
    configs_available: bool,
    rejected_reloads: usize,
    drop_tun_on_reload: bool,
    block_enable_patch: bool,
    block_disable_patch: bool,
    selector: Option<String>,
    closed_connections: usize,
    reloads: usize,
    #[cfg(target_os = "linux")]
    config_reads: usize,
    rejected_mode_patches: usize,
    capabilities: Vec<String>,
    connections: Vec<Value>,
    closed_connection_ids: Vec<String>,
    missing_close_ids: std::collections::BTreeSet<String>,
}

async fn attach(engine: &mut Engine, id: &str) -> Arc<Mutex<Controller>> {
    attach_with(engine, id, "rule", true).await
}

async fn attach_with(
    engine: &mut Engine,
    id: &str,
    mode: &str,
    tun: bool,
) -> Arc<Mutex<Controller>> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.api = Api::new(&engine.settings).unwrap();
    engine.test_desktop = Some(test_support::DesktopController {
        qualified: true,
        running: Some(true),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |yaml| {
            let config: Yaml = yaml_serde::from_str(yaml)?;
            ensure!(
                config["mixed-port"].is_number() && config["rules"].is_sequence(),
                "invalid runtime"
            );
            Ok(())
        },
        validate_hook: None,
    });
    let raw = read_profile(&engine.store.profile_path(id).unwrap()).unwrap();
    let payload = engine.profile_payload(&raw, &engine.settings, id).unwrap();
    let yaml = live_yaml(payload.selected(mode, tun), mode, tun).unwrap();
    std::fs::write(engine.store.runtime().join("config.yaml"), &yaml).unwrap();
    engine.set_runtime_receipt(Some(RuntimeReceipt::new(&yaml, payload.receipt(mode, tun))));
    engine.store.save_settings(&engine.settings).unwrap();
    let state = Arc::new(Mutex::new(Controller {
        yaml: yaml_serde::from_str(&yaml).unwrap(),
        configs_available: true,
        rejected_reloads: 0,
        drop_tun_on_reload: false,
        block_enable_patch: false,
        block_disable_patch: false,
        selector: raw.contains("name: Choice").then(|| "Leaf".into()),
        closed_connections: 0,
        reloads: 0,
        #[cfg(target_os = "linux")]
        config_reads: 0,
        rejected_mode_patches: 0,
        capabilities: if engine.loopback_ingress_supported() {
            vec![desktop_application::CAPABILITY_LOCAL_APP_LOOPBACK_INGRESS.into()]
        } else {
            Vec::new()
        },
        connections: Vec::new(),
        closed_connection_ids: Vec::new(),
        missing_close_ids: Default::default(),
    }));
    let server = state.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some(length_text) = line.to_ascii_lowercase().strip_prefix("content-length:")
                {
                    length = length_text.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            let (status, body) = {
                let mut state = server.lock().unwrap();
                if request.starts_with("PUT /configs?force=false ") {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    use base64::Engine as _;
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(body["payload"].as_str().unwrap())
                        .unwrap();
                    state.yaml = yaml_serde::from_slice(&decoded).unwrap();
                    state.reloads += 1;
                    if state.selector.is_some() {
                        state.selector = Some("DIRECT".into());
                    }
                    if state.yaml["tun"]["enable"] == true
                        && std::mem::take(&mut state.drop_tun_on_reload)
                    {
                        state.yaml["tun"]["enable"] = false.into();
                        state.block_enable_patch = true;
                    } else {
                        state.block_enable_patch = false;
                    }
                    if state.rejected_reloads > 0 {
                        state.rejected_reloads -= 1;
                        ("400 Bad Request", Value::Null)
                    } else {
                        ("200 OK", Value::Null)
                    }
                } else if request.starts_with("PATCH /configs ") {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    if body["mode"].is_string() && state.rejected_mode_patches > 0 {
                        state.rejected_mode_patches -= 1;
                        (
                            "400 Bad Request",
                            json!({"message":"fixture rejected mode"}),
                        )
                    } else {
                        if let Some(mode) = body["mode"].as_str() {
                            state.yaml["mode"] = mode.into();
                        }
                        if let Some(tun) = body["tun"]["enable"].as_bool()
                            && !(if tun {
                                state.block_enable_patch
                            } else {
                                state.block_disable_patch
                            })
                        {
                            state.yaml["tun"]["enable"] = tun.into();
                        }
                        ("200 OK", Value::Null)
                    }
                } else if request.starts_with("GET /configs ") {
                    #[cfg(target_os = "linux")]
                    {
                        state.config_reads += 1;
                    }
                    if state.configs_available {
                        (
                            "200 OK",
                            json!({"mode": state.yaml["mode"], "tun": state.yaml["tun"]}),
                        )
                    } else {
                        (
                            "503 Service Unavailable",
                            json!({"message": "fixture configs unavailable"}),
                        )
                    }
                } else if request.starts_with("GET /proxies ") {
                    let proxies = state.selector.as_ref().map_or_else(
                        || json!({}),
                        |now| json!({"Choice":{"type":"Selector","now":now,"all":["DIRECT","Leaf"]}}),
                    );
                    ("200 OK", json!({"proxies":proxies}))
                } else if request.starts_with("GET /proxies/Choice ") {
                    (
                        "200 OK",
                        json!({"type":"Selector","now":state.selector,"all":["DIRECT","Leaf"]}),
                    )
                } else if request.starts_with("GET /proxies/Leaf ") {
                    ("200 OK", json!({"type":"Socks5","name":"Leaf"}))
                } else if request.starts_with("PUT /proxies/Choice ") {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    state.selector = Some(body["name"].as_str().unwrap().into());
                    ("200 OK", Value::Null)
                } else if request.starts_with("GET /dns/query?") {
                    (
                        "200 OK",
                        json!({"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}),
                    )
                } else if let Some(conn_id) = request
                    .strip_prefix("DELETE /connections/")
                    .and_then(|rest| rest.split(' ').next())
                {
                    if state.missing_close_ids.contains(conn_id) {
                        ("404 Not Found", json!({"message": "connection not found"}))
                    } else {
                        state.closed_connection_ids.push(conn_id.to_owned());
                        state.closed_connections += 1;
                        state
                            .connections
                            .retain(|conn| conn["id"].as_str() != Some(conn_id));
                        ("200 OK", Value::Null)
                    }
                } else if request.starts_with("DELETE /connections ") {
                    state.closed_connections += 1;
                    ("200 OK", Value::Null)
                } else if request.starts_with("GET /logs?")
                    || request.starts_with("POST /cache/dns/flush ")
                {
                    ("200 OK", Value::Null)
                } else if request.starts_with("GET /connections ") {
                    ("200 OK", json!({"connections": state.connections}))
                } else if request.starts_with("GET /version ") {
                    (
                        "200 OK",
                        json!({"version": "fixture", "capabilities": state.capabilities}),
                    )
                } else {
                    panic!("unexpected controller request {request}");
                }
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.to_string().len()
            );
            stream
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    state
}

#[tokio::test]
async fn desktop_application_rules_rollback_failure_invalidates_attached_clients() {
    use crate::control::{Command, Owner, Poll, Remote, serve};

    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let store = engine.store.clone();
    let server = Arc::new(tokio::sync::Mutex::new(engine));
    serve(&server, Owner::Daemon).await.unwrap();
    let connect = || {
        Remote::discover(&store, Duration::from_secs(5))
            .unwrap()
            .unwrap()
    };
    let writer = connect();
    let observer = connect();
    let poll = || Command::Snapshot {
        scope: Scope::Other,
        header: false,
    };
    let read = || Command::DesktopApplicationRulesDocument {
        profile: id.clone(),
    };
    let before: Poll = observer.request(poll()).await.unwrap();
    let saved: crate::control::DesktopApplicationRulesDocument =
        observer.request(read()).await.unwrap();
    assert_eq!(saved.status, Status::Applied);
    assert!(before.snapshot.tun);

    let mut rules = saved.rules;
    rules[0].target.kind = TargetKind::Direct;
    let change = Command::DesktopApplicationRules {
        change: Change {
            profile: id.clone(),
            expected_source_digest: saved.source_digest,
            expected_rules_revision: saved.rules_revision.clone(),
            rules,
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        },
    };
    controller.lock().unwrap().rejected_reloads = 2;
    assert!(writer.request::<Value>(change).await.is_err());
    let after: Poll = observer.request(poll()).await.unwrap();
    let uncertain: crate::control::DesktopApplicationRulesDocument =
        observer.request(read()).await.unwrap();
    assert!(after.meta.running && after.snapshot.tun);
    assert_eq!(after.snapshot.mode, before.snapshot.mode);
    assert_eq!(uncertain.rules_revision, saved.rules_revision);
    assert_eq!(uncertain.status, Status::RuntimeUnconfirmed);
    assert_ne!(
        after.meta.view_revision, before.meta.view_revision,
        "the observing client must receive invalidation with the same running Rule/TUN flags"
    );
}

#[tokio::test]
async fn desktop_application_rules_poll_recovers_after_unreadable_configs() {
    use crate::control::{
        Command, DesktopApplicationRulesDocument, Meta, Owner, Poll, Remote, serve,
    };

    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let store = engine.store.clone();
    let server = Arc::new(tokio::sync::Mutex::new(engine));
    serve(&server, Owner::Daemon).await.unwrap();
    let observer = Remote::discover(&store, Duration::from_secs(5))
        .unwrap()
        .unwrap();
    let poll = || Command::Snapshot {
        scope: Scope::Other,
        header: false,
    };
    let read = || Command::DesktopApplicationRulesDocument {
        profile: id.clone(),
    };
    let initial: Poll = observer.request(poll()).await.unwrap();
    let applied: DesktopApplicationRulesDocument = observer.request(read()).await.unwrap();
    assert_eq!(applied.status, Status::Applied);

    controller.lock().unwrap().configs_available = false;
    assert!(observer.request::<Poll>(poll()).await.is_err());
    assert!(
        observer
            .request::<DesktopApplicationRulesDocument>(read())
            .await
            .is_err()
    );
    let meta: Meta = observer.request(Command::Meta).await.unwrap();
    assert!(meta.running);
    assert_eq!(meta.view_revision, initial.meta.view_revision);

    controller.lock().unwrap().configs_available = true;
    let recovered: Poll = observer.request(poll()).await.unwrap();
    let applied_again: DesktopApplicationRulesDocument = observer.request(read()).await.unwrap();
    assert!(recovered.snapshot.running && recovered.snapshot.tun);
    assert_eq!(recovered.meta.view_revision, initial.meta.view_revision);
    assert_eq!(
        applied_again.applied_rules_revision,
        applied.applied_rules_revision
    );
}

#[tokio::test]
async fn desktop_application_rules_save_is_transactional() {
    let (root, mut engine, id) = fixture();
    let initial = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(initial.status, Status::Unqualified);
    assert!(initial.applied_rules_revision.is_none());
    let image = root.path().join("Mixed Case,App.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &image).unwrap();
    let change = Change {
        profile: id.clone(),
        expected_source_digest: initial.source_digest,
        expected_rules_revision: initial.rules_revision.clone(),
        rules: vec![reject(image.to_str().unwrap().into())],
        default_target: Default::default(),
        default_reject_missing: true,
        default_route_mode: RouteMode::default(),
        close_connections: true,
    };
    assert!(
        engine
            .save_desktop_application_rules(change.clone())
            .await
            .is_err()
    );
    let controller = attach(&mut engine, &id).await;
    let old = engine.settings.clone();
    let old_runtime = controller.lock().unwrap().yaml.clone();
    for stale in [
        Change {
            expected_source_digest: "stale".into(),
            ..change.clone()
        },
        Change {
            expected_rules_revision: "stale".into(),
            ..change.clone()
        },
        Change {
            rules: vec![reject(
                root.path().join("missing.exe").to_str().unwrap().into(),
            )],
            ..change.clone()
        },
    ] {
        assert!(engine.save_desktop_application_rules(stale).await.is_err());
        assert_eq!(engine.store.read_settings().unwrap(), old);
        assert_eq!(controller.lock().unwrap().reloads, 0);
    }
    controller.lock().unwrap().rejected_reloads = 1;
    assert!(
        engine
            .save_desktop_application_rules(change.clone())
            .await
            .is_err()
    );
    assert_eq!(engine.store.read_settings().unwrap(), old);
    assert_eq!(engine.settings, old);
    assert_eq!(controller.lock().unwrap().yaml, old_runtime);
    assert_eq!(controller.lock().unwrap().reloads, 2);
    let receipt = engine
        .save_desktop_application_rules(change)
        .await
        .unwrap()
        .unwrap();
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc.status, Status::Applied);
    assert_eq!(
        doc.applied_rules_revision.as_ref(),
        Some(&doc.rules_revision)
    );
    assert_ne!(doc.rules_revision, initial.rules_revision);
    assert_eq!(receipt.profile, doc.profile);
    assert_eq!(receipt.source_digest, doc.source_digest);
    assert_eq!(receipt.rules_revision, doc.rules_revision);
    assert_eq!(receipt.rules, doc.rules);
    assert!(doc.rules[0].image_path.ends_with("Mixed Case,App.exe"));
    #[cfg(windows)]
    assert!(!doc.rules[0].image_path.starts_with(r"\\?\"));
    assert!(
        controller.lock().unwrap().yaml["local-application-rules"][0]
            .as_str()
            .unwrap()
            .contains(r"Mixed Case\x{2c}App")
    );
    let mut stale = old;
    stale.desktop_application_rules.clear();
    stale.text_scale = 125;
    engine.save_settings(stale).await.unwrap();
    assert_eq!(
        *engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules[&id],
        doc.rules
    );
    engine.test_desktop.as_mut().unwrap().running = Some(false);
    engine.settings.proxy_mode = ProxyMode::Off;
    engine.test_desktop.as_mut().unwrap().validate = |yaml| {
        ensure!(
            !yaml.contains("local-application-rules:"),
            "fixture rejected managed config"
        );
        Ok(())
    };
    let mut direct = doc.rules.clone();
    direct[0].target.kind = TargetKind::Direct;
    let staged = Change {
        profile: id.clone(),
        expected_source_digest: doc.source_digest.clone(),
        expected_rules_revision: doc.rules_revision.clone(),
        rules: direct,
        default_target: Default::default(),
        default_reject_missing: true,
        default_route_mode: RouteMode::default(),
        close_connections: true,
    };
    let failure = engine
        .save_desktop_application_rules(staged.clone())
        .await
        .unwrap_err();
    assert!(
        failure
            .to_string()
            .contains("fixture rejected managed config")
    );
    assert_eq!(
        *engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules[&id],
        doc.rules
    );
    engine.test_desktop.as_mut().unwrap().validate = |_| Ok(());
    let applied_before_stop = controller.lock().unwrap().yaml.clone();
    engine.save_desktop_application_rules(staged).await.unwrap();
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc.status, Status::Stopped);
    assert!(doc.applied_rules_revision.is_none());
    assert_eq!(doc.rules[0].target.kind, TargetKind::Direct);
    assert_eq!(controller.lock().unwrap().yaml, applied_before_stop);
    std::fs::remove_file(image).unwrap();
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest,
            expected_rules_revision: doc.rules_revision,
            rules: vec![],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap();
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert!(doc.rules.is_empty() && doc.applied_rules_revision.is_none());
    assert_eq!(doc.status, Status::Stopped);
}

#[tokio::test]
async fn desktop_application_rules_save_directory_image_and_process_name_modes() {
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let initial = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();

    let app_root = root.path().join("Codex, Suite");
    let v1 = app_root.join("app-1.0.0");
    std::fs::create_dir_all(&v1).unwrap();
    let image = v1.join("codex.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &image).unwrap();

    let dir_rule = Rule {
        image_path: image.to_str().unwrap().into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(app_root.to_str().unwrap().into()),
        target: Target {
            kind: TargetKind::Direct,
            ..Target::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let receipt = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: initial.source_digest.clone(),
            expected_rules_revision: initial.rules_revision.clone(),
            rules: vec![dir_rule],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.rules[0].match_mode, MatchMode::DirectoryImage);
    assert!(
        receipt.rules[0]
            .match_directory
            .as_deref()
            .unwrap()
            .ends_with("Codex, Suite")
    );
    #[cfg(windows)]
    assert!(
        !receipt.rules[0]
            .match_directory
            .as_deref()
            .unwrap()
            .starts_with(r"\\?\")
    );
    let compiled_dir = controller.lock().unwrap().yaml["local-application-rules"][0]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(compiled_dir.contains(r"Codex\x{2c} Suite"));
    assert!(compiled_dir.contains(r"codex\.exe\z"));

    // Even after the old version directory is removed during an upgrade, switching
    // the saved rule to ProcessName succeeds without re-opening the deleted binary.
    std::fs::remove_dir_all(&v1).unwrap();
    let mut as_process_name = receipt.rules.clone();
    as_process_name[0].match_mode = MatchMode::ProcessName;
    as_process_name[0].match_directory = None;
    let receipt2 = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: receipt.source_digest,
            expected_rules_revision: receipt.rules_revision,
            rules: as_process_name,
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt2.rules[0].match_mode, MatchMode::ProcessName);
    assert_eq!(receipt2.rules[0].match_directory, None);
    let compiled_name = controller.lock().unwrap().yaml["local-application-rules"][0]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(compiled_name.contains(r"(?i)\A(?:.*[/\\])?codex\.exe\z"));
}

#[tokio::test]
async fn desktop_application_rules_follow_engine_lifecycle() {
    let (_root, mut engine, id) = fixture();
    let payload = engine.profile_payload(RAW, &engine.settings, &id).unwrap();
    let config: Yaml = yaml_serde::from_str(payload.preview(&engine.settings)).unwrap();
    assert!(config["local-application-rules"].is_null());
    assert_eq!(config["find-process-mode"].as_str(), Some("off"));
    assert_eq!(config["tun"]["enable"].as_bool(), Some(false));
    let controller = attach(&mut engine, &id).await;
    let has_table = || controller.lock().unwrap().yaml["local-application-rules"].is_sequence();
    let payload = engine.profile_payload(RAW, &engine.settings, &id).unwrap();
    assert!(!payload.ordinary.contains("local-application-rules:"));
    assert!(
        engine
            .effective_config()
            .unwrap()
            .contains("local-application-rules:")
    );
    let before_flags = controller.lock().unwrap().reloads;
    engine.select_mode("global").await.unwrap();
    assert!(has_table());
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::RuleModeRequired
    );
    engine.select_mode("rule").await.unwrap();
    assert!(has_table());
    set_fixture_tun(&engine, false).await;
    assert!(has_table());
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::TunRequired
    );
    set_fixture_tun(&engine, true).await;
    assert!(has_table());
    assert_eq!(controller.lock().unwrap().reloads, before_flags);
    let other = uuid::Uuid::new_v4().to_string();
    engine
        .import_content(
            "other".into(),
            "other.yaml".into(),
            Some(other.clone()),
            DownloadedSubscription {
                raw: RAW.into(),
                usage: None,
                name: None,
            },
            None,
        )
        .await
        .unwrap();
    engine.activate(other.clone()).await.unwrap();
    assert!(!has_table());
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::InactiveProfile
    );
    let mut inactive = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    inactive.rules[0].target.kind = TargetKind::Direct;
    let reloads = controller.lock().unwrap().reloads;
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: inactive.source_digest,
            expected_rules_revision: inactive.rules_revision,
            rules: inactive.rules,
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap();
    let inactive = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(inactive.profile, id);
    assert_eq!(inactive.status, Status::InactiveProfile);
    assert!(inactive.applied_rules_revision.is_none());
    assert_eq!(controller.lock().unwrap().reloads, reloads);
    engine.activate(id.clone()).await.unwrap();
    assert!(has_table());
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    let leaf = doc
        .targets
        .iter()
        .find(|target| target.name == "Leaf")
        .unwrap()
        .clone();
    let mut bound = doc.rules.clone();
    bound[0].target = leaf.clone();
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: bound,
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap();
    let fresh = RAW
        .replace("MATCH,DIRECT", "MATCH,REJECT")
        .replace("Leaf", "Other Leaf");
    engine
        .import_content(
            "updated".into(),
            "fixture.yaml".into(),
            Some(id.clone()),
            DownloadedSubscription {
                raw: fresh,
                usage: None,
                name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(has_table());
    let refreshed = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_ne!(refreshed.source_digest, doc.source_digest);
    assert_eq!(refreshed.rules[0].target, leaf);
    assert!(!refreshed.targets.contains(&leaf));
    assert!(
        controller.lock().unwrap().yaml["local-application-rules"][0]
            .as_str()
            .unwrap()
            .ends_with(",REJECT")
    );
    let mut protected = engine.settings.clone();
    use crate::claude_check::protection::{Previous, Protection};
    protected.claude_protection = Some(Arc::new(Protection::new(
        id.clone(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Tun,
            selectors: vec![],
        },
    )));
    let payload = engine.profile_payload(RAW, &protected, &id).unwrap();
    assert!(
        !payload
            .selected("rule", true)
            .contains("local-application-rules:")
    );
    assert!(
        engine
            .profile_payload(RAW, &engine.settings, &id)
            .unwrap()
            .selected("rule", true)
            .contains("local-application-rules:")
    );
    #[cfg(windows)]
    {
        // The fake core represents an already-authorized Windows TUN service.
        // Off/TUN transitions use its loopback API. The temp store has no OS proxy journal.
        engine.windows_tun = true;
        engine
            .apply_claude_protection(protected.claude_protection, None)
            .await
            .unwrap();
        engine.protection_guard = None;
        assert!(!has_table());
        assert_eq!(
            engine
                .desktop_application_rules_document(&id)
                .await
                .unwrap()
                .status,
            Status::Protected
        );
        assert!(
            engine
                .save_desktop_application_rules(Change {
                    profile: id.clone(),
                    expected_source_digest: refreshed.source_digest,
                    expected_rules_revision: refreshed.rules_revision.clone(),
                    rules: vec![],
                    default_target: Default::default(),
                    default_reject_missing: true,
                    default_route_mode: RouteMode::default(),
                    close_connections: true,
                })
                .await
                .is_err()
        );
        engine.claude_protection(false).await.unwrap();
        assert!(has_table());
        assert_eq!(
            engine
                .desktop_application_rules_document(&id)
                .await
                .unwrap()
                .applied_rules_revision,
            Some(refreshed.rules_revision)
        );
    }
    engine
        .profiles
        .iter_mut()
        .find(|p| p.id == other)
        .unwrap()
        .builtin = true;
    engine.delete_profile(&id).await.unwrap();
    assert!(!has_table());
    assert_eq!(engine.settings.active_profile, Some(other));
    assert!(
        !engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules
            .contains_key(&id)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn refresh_loopback_ingress_from_binary_cache_hit_does_not_deadlock() {
    use std::os::unix::fs::PermissionsExt;

    let (root, mut engine, _id) = fixture();
    let resources = root.path().join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let script = resources.join("meow");
    std::fs::write(
        &script,
        "#!/bin/sh\necho '{\"capabilities\":[\"local-app-loopback-ingress\"]}'\n",
    )
    .unwrap();
    let mut perms = std::fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script, perms).unwrap();
    engine.resources = resources;

    assert!(engine.refresh_loopback_ingress_from_binary().await);
    assert!(engine.loopback_ingress_supported());

    engine.set_loopback_ingress_supported(false);
    assert!(!engine.loopback_ingress_supported());

    // Second invocation hits the cached metadata fast path and must neither
    // self-deadlock on runtime_receipt nor leave the flag stale.
    let refreshed = tokio::time::timeout(
        Duration::from_secs(5),
        engine.refresh_loopback_ingress_from_binary(),
    )
    .await
    .expect("cached loopback ingress probe must not deadlock");
    assert!(refreshed);
    assert!(engine.loopback_ingress_supported());
}

async fn set_fixture_tun(engine: &Engine, enabled: bool) {
    // On Windows this entry talks only to the fake core. Unix additionally
    // inspects native TUN permissions or changes host DNS at this boundary.
    #[cfg(windows)]
    engine.set_tun_state(enabled).await.unwrap();
    #[cfg(not(windows))]
    {
        let current: ConfigStatus = engine.api.get("configs").await.unwrap();
        if !engine
            .transition_application_ingress(&current, "rule", enabled)
            .await
            .unwrap()
        {
            engine.api.patch_tun(enabled).await.unwrap();
        }
    }
}

#[tokio::test]
async fn desktop_application_rules_runtime_source_uses_the_saved_or_applied_candidate() {
    let (_root, mut engine, id) = fixture();
    let _core = attach(&mut engine, &id).await;
    engine.test_desktop.as_mut().unwrap().running = Some(false);
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let request = source_view::Request {
        profile: id,
        view: source_view::View::Runtime,
        show_credentials: false,
        position: source_view::Position::From(0),
        revision: None,
    };
    let saved = Engine::subscription_source(&shared, request.clone(), None)
        .await
        .unwrap();
    assert!(!saved.applied && saved.text.contains("local-application-rules:"));
    {
        let mut engine = shared.lock().await;
        engine.settings.proxy_mode = ProxyMode::System;
    }
    let saved = Engine::subscription_source(&shared, request.clone(), None)
        .await
        .unwrap();
    assert!(!saved.applied && !saved.text.contains("local-application-rules:"));
    shared.lock().await.test_desktop.as_mut().unwrap().running = Some(true);
    let live = Engine::subscription_source(&shared, request, None)
        .await
        .unwrap();
    assert!(live.applied && live.text.contains("local-application-rules:"));
}

#[tokio::test]
async fn desktop_application_rules_save_does_not_reapply_profile_extension() {
    use peko_client_core::config::profile_extensions::{
        ExtensionMode, ProfileExtension, ScriptApproval,
    };

    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let draft = ProfileExtension {
        mode: ExtensionMode::Script,
        script: Some(ScriptApproval {
            script_id: uuid::Uuid::new_v4(),
            content_sha256: "a".repeat(64),
        }),
        ..Default::default()
    };
    let composed = "proxies: [{name: ExtLeaf, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,ExtLeaf']\n";
    let applied = engine
        .store
        .persist_profile_extension(&id, RAW, draft, composed, std::collections::BTreeMap::new())
        .unwrap();
    engine
        .settings
        .profile_extensions
        .insert(id.clone(), Arc::new(applied));
    engine.store.save_settings(&engine.settings).unwrap();

    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    let rule = Rule {
        image_path: "IME".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Target::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest,
            expected_rules_revision: doc.rules_revision,
            rules: vec![rule],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();

    let state = controller.lock().unwrap();
    assert!(
        state.yaml["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|proxy| proxy["name"].as_str() == Some("ExtLeaf")),
        "composed extension payload must be applied cleanly without snapshot mismatch"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn desktop_application_rules_protection_rejects_accepted_reload_without_tun() {
    let (_root, mut engine, id) = fixture();
    std::fs::write(engine.store.profile_path(&id).unwrap(), SELECTOR_RAW).unwrap();
    let controller = attach(&mut engine, &id).await;
    engine.windows_tun = true;
    controller.lock().unwrap().drop_tun_on_reload = true;
    let error = engine.claude_protection(true).await.unwrap_err();
    assert!(format!("{error:#}").contains("内核未应用候选模式"));
    assert!(engine.settings.claude_protection.is_none());
    assert!(
        engine
            .store
            .read_settings()
            .unwrap()
            .claude_protection
            .is_none()
    );
    let state = controller.lock().unwrap();
    assert_eq!(
        state.reloads, 2,
        "protected candidate and explicit rollback"
    );
    assert_eq!(state.yaml["tun"]["enable"], true);
    assert!(state.yaml["local-application-rules"].is_sequence());
    assert_eq!(state.closed_connections, 0);
}

#[cfg(windows)]
#[tokio::test]
async fn desktop_application_rules_exit_tun_without_reading_subscription() {
    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let profile = engine.store.profile_path(&id).unwrap();
    std::fs::remove_file(&profile).unwrap();
    engine.select_proxy_mode(ProxyMode::System).await.unwrap();
    assert_eq!(
        crate::proxy::Backend::system_mode(&engine).unwrap(),
        ProxyMode::System
    );
    assert_eq!(controller.lock().unwrap().yaml["tun"]["enable"], false);
    engine.select_proxy_mode(ProxyMode::Off).await.unwrap();
    assert_eq!(
        crate::proxy::Backend::system_mode(&engine).unwrap(),
        ProxyMode::Off
    );
    // Exercise shutdown separately with TUN still on and the same missing source.
    controller.lock().unwrap().yaml["tun"]["enable"] = true.into();
    engine.stop().await.unwrap();
    let state = controller.lock().unwrap();
    assert_eq!(state.yaml["tun"]["enable"], false);
    assert_eq!(state.reloads, 0);
}

#[cfg(windows)]
#[tokio::test]
async fn desktop_application_rules_startup_restoration_preserves_live_selector() {
    let (_root, mut engine, id) = fixture();
    std::fs::write(engine.store.profile_path(&id).unwrap(), SELECTOR_RAW).unwrap();
    let controller = attach_with(&mut engine, &id, "rule", false).await;
    engine.windows_tun = true;
    engine.restore_proxy_mode().await.unwrap();
    let state = controller.lock().unwrap();
    assert_eq!(state.reloads, 1);
    assert!(state.yaml["local-application-rules"].is_sequence());
    assert_eq!(state.yaml["tun"]["enable"], true);
    assert_eq!(state.yaml["profile"]["store-selected"], false);
    assert_eq!(state.selector.as_deref(), Some("Leaf"));
    assert_eq!(state.closed_connections, 0);
}

#[tokio::test]
async fn desktop_application_rules_follow_does_not_reload_on_mode_switch() {
    let (_root, mut engine, id) = fixture();
    let mut follow = reject("/missing/Browser".into());
    follow.target.kind = TargetKind::Follow;
    engine
        .settings
        .desktop_application_rules
        .insert(id.clone(), Arc::new(vec![follow]));
    let controller = attach_with(&mut engine, &id, "global", true).await;
    engine.select_mode("rule").await.unwrap();
    assert_eq!(controller.lock().unwrap().reloads, 0);
    assert_eq!(controller.lock().unwrap().yaml["mode"], "rule");
}

// Linux recovery also checks native TUN route coverage. The Windows loopback
// controller exercises recovery without host routes.
#[cfg(windows)]
#[tokio::test]
async fn desktop_application_rules_source_waits_for_confirmed_recovery_after_rollback_failure() {
    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let document = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    let mut rules = document.rules;
    rules[0].target.kind = TargetKind::Direct;
    controller.lock().unwrap().rejected_reloads = 2;
    assert!(
        engine
            .save_desktop_application_rules(Change {
                profile: id.clone(),
                expected_source_digest: document.source_digest,
                expected_rules_revision: document.rules_revision.clone(),
                rules,
                default_target: Default::default(),
                default_reject_missing: true,
                default_route_mode: RouteMode::default(),
                close_connections: true,
            })
            .await
            .is_err()
    );
    let request = source_view::Request {
        profile: id.clone(),
        view: source_view::View::Runtime,
        show_credentials: false,
        position: source_view::Position::From(0),
        revision: None,
    };
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let uncertain = Engine::subscription_source(&shared, request.clone(), None)
        .await
        .unwrap();
    assert!(
        !uncertain.applied,
        "failed rollback must invalidate applied YAML"
    );
    {
        let mut engine = shared.lock().await;
        let path = engine.store.runtime().join("config.yaml");
        let stale = read_runtime_config(&path)
            .unwrap()
            .replace(",REJECT", ",DIRECT");
        std::fs::write(path, stale).unwrap();
        engine.recover_network().await.unwrap();
        let recovered = engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap();
        assert_eq!(
            recovered.applied_rules_revision,
            Some(document.rules_revision)
        );
    }
    let confirmed = Engine::subscription_source(&shared, request, None)
        .await
        .unwrap();
    assert!(confirmed.applied);
    assert!(confirmed.text.contains(",REJECT"));
}

#[cfg(windows)]
#[tokio::test]
async fn desktop_application_rules_system_acquisition_failure_restores_retained_tun() {
    check_system_switch_rollback(false).await;
}

#[cfg(windows)]
#[tokio::test]
async fn desktop_application_rules_system_commit_failure_restores_retained_tun() {
    check_system_switch_rollback(true).await;
}

#[cfg(windows)]
async fn check_system_switch_rollback(fail_commit: bool) {
    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let original = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(original.status, Status::Applied);
    let source = engine.store.profile_path(&id).unwrap();
    std::fs::remove_file(&source).unwrap();
    let runtime = engine.store.runtime().join("config.yaml");
    let saved_runtime = std::fs::read(&runtime).unwrap();
    {
        let mut proxy = engine
            .test_desktop
            .as_ref()
            .unwrap()
            .system_proxy
            .lock()
            .unwrap();
        proxy.reject_next_enable = !fail_commit;
        proxy.block_settings_commit = fail_commit;
    }

    let error = engine
        .select_proxy_mode(ProxyMode::System)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains(if fail_commit {
            "提交配置文件失败"
        } else {
            "fixture rejected system proxy acquisition"
        }),
        "unexpected failure: {error:#}"
    );
    assert_eq!(engine.settings.proxy_mode, ProxyMode::Tun);
    assert_eq!(
        engine.store.read_settings().unwrap().proxy_mode,
        ProxyMode::Tun
    );
    assert_eq!(
        crate::proxy::Backend::system_mode(&engine).unwrap(),
        ProxyMode::Off
    );
    assert_eq!(controller.lock().unwrap().yaml["tun"]["enable"], true);
    assert_eq!(controller.lock().unwrap().reloads, 0);
    assert_eq!(std::fs::read(runtime).unwrap(), saved_runtime);
    std::fs::write(source, RAW).unwrap();
    let restored = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(restored.status, Status::Applied);
    assert_eq!(
        restored.applied_rules_revision,
        original.applied_rules_revision
    );

    std::fs::remove_file(engine.store.profile_path(&id).unwrap()).unwrap();
    engine.select_proxy_mode(ProxyMode::Off).await.unwrap();
    engine.windows_tun = true;
    assert!(engine.select_proxy_mode(ProxyMode::Tun).await.is_err());
    assert_eq!(controller.lock().unwrap().yaml["tun"]["enable"], false);
}

#[tokio::test]
async fn desktop_application_rules_default_target_and_multi_subscription_roundtrip() {
    use peko_client_core::config::load_balance_groups::{CrossSubLoadBalanceGroup, LbStrategy};

    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;

    // Import a secondary subscription.
    let secondary_raw = r#"
proxies:
  - {name: WorkNode, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: WorkProxy, type: select, proxies: [WorkNode, DIRECT]}
rules:
  - DOMAIN-SUFFIX,work.test,WorkProxy
  - MATCH,DIRECT
"#;
    engine
        .import_content(
            "Work".into(),
            "work.yaml".into(),
            None,
            DownloadedSubscription {
                raw: secondary_raw.into(),
                usage: None,
                name: None,
            },
            None,
        )
        .await
        .unwrap();
    let secondary_id = engine
        .profiles
        .iter()
        .find(|p| p.name == "Work")
        .unwrap()
        .id
        .clone();
    engine.settings.load_balance_groups.insert(
        id.clone(),
        vec![CrossSubLoadBalanceGroup {
            name: "FastLB".into(),
            sources: vec![id.clone()],
            strategy: LbStrategy::RoundRobin,
            ..Default::default()
        }],
    );

    let initial = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    let profile_target = initial
        .targets
        .iter()
        .find(|t| t.kind == TargetKind::Profile && t.profile_id == secondary_id)
        .cloned()
        .expect("secondary profile must be listed in targets");
    assert!(
        initial
            .targets
            .iter()
            .any(|t| t.kind == TargetKind::LoadBalanceGroup && t.name == "FastLB")
    );

    let receipt = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: initial.source_digest.clone(),
            expected_rules_revision: initial.rules_revision.clone(),
            rules: vec![],
            default_target: profile_target.clone(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.default_target, profile_target);
    assert!(receipt.default_reject_missing);
    assert_ne!(receipt.rules_revision, initial.rules_revision);

    let reloaded = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(reloaded.status, Status::Applied);
    assert_eq!(reloaded.default_target, profile_target);
    assert!(reloaded.default_reject_missing);

    // Verify compiled runtime YAML synthesized the rematch entry proxy and catch-all route.
    let live_yaml = controller.lock().unwrap().yaml.clone();
    let proxies = live_yaml["proxies"].as_sequence().unwrap();
    let entry = proxies
        .iter()
        .find(|p| p["type"].as_str() == Some("rematch"))
        .expect("synthesized rematch proxy must be present in live runtime YAML");
    let entry_name = entry["name"].as_str().unwrap();
    let routes: Vec<&str> = live_yaml["local-application-rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(routes.contains(&format!("IN-TYPE,TUN,{entry_name}").as_str()));

    // Clearing back to Follow removes desktop_application_default_outbound cleanly.
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: reloaded.source_digest,
            expected_rules_revision: reloaded.rules_revision,
            rules: vec![],
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap();
    assert!(
        !engine
            .settings
            .desktop_application_default_outbound
            .contains_key(&id)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn desktop_application_rules_linux_stop_waits_for_graceful_child_when_disarm_fails() {
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    controller.lock().unwrap().block_disable_patch = true;
    let marker = spawn_stop_fixture(&root, &mut engine, "exit").await;
    engine.stop().await.unwrap();
    assert!(engine.child.is_none());
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "TERM");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn desktop_application_rules_linux_stop_retains_child_when_grace_does_not_finish() {
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    controller.lock().unwrap().block_disable_patch = true;
    let marker = spawn_stop_fixture(&root, &mut engine, "stay").await;
    let result = engine.stop().await;
    let still_owned = engine
        .child
        .as_mut()
        .is_some_and(|child| child.try_wait().unwrap().is_none());
    if let Some(mut child) = engine.child.take() {
        // This process is an ordinary shell fixture with no network state.
        child.kill().await.unwrap();
    }
    assert!(result.is_err());
    assert!(still_owned);
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "TERM");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn desktop_application_rules_linux_stop_retry_waits_after_tun_is_already_off() {
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    controller.lock().unwrap().block_disable_patch = true;
    let marker = spawn_stop_fixture(&root, &mut engine, "delayed").await;
    let first = engine.stop().await.unwrap_err();
    assert!(format!("{first:#}").contains("清理超时"));
    assert!(engine.child.is_some());
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "TERM");
    let reads_before = {
        let mut state = controller.lock().unwrap();
        state.yaml["tun"]["enable"] = false.into();
        state.config_reads
    };

    {
        let stop = engine.stop();
        tokio::pin!(stop);
        tokio::select! {
            result = &mut stop => panic!("Stop returned before the child finished cleanup: {result:?}"),
            () = async {
                while controller.lock().unwrap().config_reads == reads_before {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            } => {}
        }
        std::fs::write(root.path().join("allow-cleanup"), []).unwrap();
        stop.await.unwrap();
    }
    assert!(engine.child.is_none());
    assert_eq!(
        std::fs::read_to_string(root.path().join("cleanup-result")).unwrap(),
        "done"
    );
}

#[tokio::test]
async fn desktop_application_rules_process_name_and_directory_skip_missing_image_binary() {
    use peko_client_core::desktop_application_rules::GLOBAL_PROFILE_ID;
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let doc = engine
        .desktop_application_rules_document(GLOBAL_PROFILE_ID)
        .await
        .unwrap();

    let missing_winapps = r"C:\Program Files\WindowsApps\Example.App_1.0.0_x64__abc\App.exe";
    let dir_root = root.path().join("Suite");
    std::fs::create_dir_all(&dir_root).unwrap();
    let missing_under_dir = dir_root.join("app-2.0").join("tool.exe");

    let rules = vec![
        Rule {
            image_path: missing_winapps.into(),
            match_mode: MatchMode::ProcessName,
            match_directory: None,
            target: Target {
                kind: TargetKind::Direct,
                ..Target::default()
            },
            reject_missing: true,
            group: None,
            route_mode: RouteMode::default(),
            custom_rules: Vec::new(),
        },
        Rule {
            image_path: missing_under_dir.to_str().unwrap().into(),
            match_mode: MatchMode::DirectoryImage,
            match_directory: Some(dir_root.to_str().unwrap().into()),
            target: Target {
                kind: TargetKind::Direct,
                ..Target::default()
            },
            reject_missing: true,
            group: None,
            route_mode: RouteMode::default(),
            custom_rules: Vec::new(),
        },
    ];
    let receipt = engine
        .save_desktop_application_rules(Change {
            profile: GLOBAL_PROFILE_ID.into(),
            expected_source_digest: doc.source_digest,
            expected_rules_revision: doc.rules_revision,
            rules,
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.rules.len(), 2);
    assert_eq!(receipt.rules[0].image_path, missing_winapps);
    let compiled = controller.lock().unwrap().yaml["local-application-rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert!(compiled.iter().any(|r| r.contains(r"App\.exe\z")));
    assert!(compiled.iter().any(|r| r.contains(r"tool\.exe\z")));
}

#[tokio::test]
async fn desktop_application_rules_save_failure_logs_to_buffer_and_client_events() {
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    controller.lock().unwrap().rejected_reloads = 1;
    let image = root.path().join("MyApp.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &image).unwrap();
    let err = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest,
            expected_rules_revision: doc.rules_revision,
            rules: vec![reject(image.to_str().unwrap().into())],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("400 Bad Request"));
    assert!(
        engine
            .logs
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("保存应用规则失败（commit_and_reload）")),
        "{:?}",
        engine.logs.lock().unwrap()
    );
    let events = std::fs::read_to_string(
        root.path()
            .join(peko_client_core::support::CLIENT_EVENTS_FILE),
    )
    .unwrap();
    assert!(
        events.contains("save_desktop_application_rules"),
        "{events}"
    );
    assert!(events.contains("commit_and_reload"), "{events}");
}

#[tokio::test]
async fn desktop_application_rules_global_save_does_not_reapply_profile_extension() {
    use peko_client_core::config::profile_extensions::{
        ExtensionMode, ProfileExtension, ScriptApproval,
    };
    use peko_client_core::desktop_application_rules::GLOBAL_PROFILE_ID;

    let (_root, mut engine, id) = fixture();
    engine.settings.desktop_application_rules.clear();
    let controller = attach(&mut engine, &id).await;
    let draft = ProfileExtension {
        mode: ExtensionMode::Script,
        script: Some(ScriptApproval {
            script_id: uuid::Uuid::new_v4(),
            content_sha256: "a".repeat(64),
        }),
        ..Default::default()
    };
    let composed = "proxies: [{name: ExtLeaf, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,ExtLeaf']\n";
    let applied = engine
        .store
        .persist_profile_extension(&id, RAW, draft, composed, std::collections::BTreeMap::new())
        .unwrap();
    engine
        .settings
        .profile_extensions
        .insert(id.clone(), Arc::new(applied));
    engine.store.save_settings(&engine.settings).unwrap();

    let doc = engine
        .desktop_application_rules_document(GLOBAL_PROFILE_ID)
        .await
        .unwrap();
    let rule = Rule {
        image_path: "IME".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Target::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    engine
        .save_desktop_application_rules(Change {
            profile: GLOBAL_PROFILE_ID.into(),
            expected_source_digest: doc.source_digest,
            expected_rules_revision: doc.rules_revision,
            rules: vec![rule],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();

    let after = engine
        .desktop_application_rules_document(GLOBAL_PROFILE_ID)
        .await
        .unwrap();
    assert_eq!(after.status, Status::Applied);
    let state = controller.lock().unwrap();
    assert!(
        state.yaml["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|proxy| proxy["name"].as_str() == Some("ExtLeaf")),
        "global save with composed extension payload must apply cleanly"
    );
}

#[test]
fn desktop_application_windows_win32_path_normalization_and_windowsapps_detection() {
    assert_eq!(
        desktop_application::normalize_windows_win32_path(
            r"\\?\C:\Program Files\WindowsApps\App_1.0_x64__abc\App.exe"
        )
        .unwrap(),
        r"C:\Program Files\WindowsApps\App_1.0_x64__abc\App.exe"
    );
    assert_eq!(
        desktop_application::normalize_windows_win32_path(r"\\?\UNC\server\share\Tools\app.exe")
            .unwrap(),
        r"\\server\share\Tools\app.exe"
    );
    assert!(desktop_application::normalize_windows_win32_path(r"C:\Apps\..\app.exe").is_err());
    assert!(desktop_application::is_windows_apps_exe(
        r"C:\Program Files\WindowsApps\App_1.0_x64__abc\App.exe"
    ));
    assert!(!desktop_application::is_windows_apps_exe(
        r"C:\Program Files\WindowsApps\App_1.0_x64__abc\AppxManifest.xml"
    ));
}

#[tokio::test]
async fn desktop_application_rules_route_mode_and_custom_rules_reload_and_detect_table_diffs() {
    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;

    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc.default_route_mode, RouteMode::FollowRules);
    let leaf = doc
        .targets
        .iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "Leaf")
        .unwrap()
        .clone();

    // 1. Saving a Node target defaults to FollowRules -> synthesizes rematch + sub-rules.
    let rule = Rule {
        image_path: "browser.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: leaf.clone(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::FollowRules,
        custom_rules: vec![],
    };
    let r1 = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: vec![rule.clone()],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::FollowRules,
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_ne!(r1.rules_revision, doc.rules_revision);
    assert!(controller.lock().unwrap().yaml["sub-rules"].is_mapping());

    // 2. Switching route_mode -> ForceOutbound updates revision and drops sub-rules.
    let mut forced = rule.clone();
    forced.route_mode = RouteMode::ForceOutbound;
    let r2 = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: r1.source_digest.clone(),
            expected_rules_revision: r1.rules_revision.clone(),
            rules: vec![forced.clone()],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::FollowRules,
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_ne!(r2.rules_revision, r1.rules_revision);
    assert!(controller.lock().unwrap().yaml["sub-rules"].is_null());

    // 3. Adding custom_rules updates revision and re-synthesizes sub-rules.
    let mut with_custom = forced.clone();
    with_custom.custom_rules = vec![AppCustomRule {
        kind: "DOMAIN-SUFFIX".into(),
        value: "corp.test".into(),
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
    }];
    let r3 = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: r2.source_digest.clone(),
            expected_rules_revision: r2.rules_revision.clone(),
            rules: vec![with_custom.clone()],
            default_target: leaf.clone(),
            default_reject_missing: true,
            default_route_mode: RouteMode::ForceOutbound,
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_ne!(r3.rules_revision, r2.rules_revision);
    assert_eq!(r3.default_route_mode, RouteMode::ForceOutbound);
    assert!(controller.lock().unwrap().yaml["sub-rules"].is_mapping());

    // 4. Changing default_route_mode updates revision and document.
    let r4 = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: r3.source_digest.clone(),
            expected_rules_revision: r3.rules_revision.clone(),
            rules: vec![with_custom],
            default_target: leaf,
            default_reject_missing: true,
            default_route_mode: RouteMode::FollowRules,
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_ne!(r4.rules_revision, r3.rules_revision);
    assert_eq!(r4.default_route_mode, RouteMode::FollowRules);
    let doc_after = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc_after.default_route_mode, RouteMode::FollowRules);
    assert_eq!(doc_after.rules_revision, r4.rules_revision);

    // 5. same_application_table detects sub-rules / proxies changes even when local-application-rules string matches.
    let left_yaml = "proxies: [{name: peko-app-1-entry, type: rematch, target-sub-rule: peko-app-1-rules}]\nsub-rules:\n  peko-app-1-rules: ['DOMAIN,a.test,DIRECT', 'MATCH,Leaf']\nlocal-application-rules: ['IN-TYPE,TUN,peko-app-1-entry']\n";
    let right_yaml = "proxies: [{name: peko-app-1-entry, type: rematch, target-sub-rule: peko-app-1-rules}]\nsub-rules:\n  peko-app-1-rules: ['DOMAIN,b.test,DIRECT', 'MATCH,Leaf']\nlocal-application-rules: ['IN-TYPE,TUN,peko-app-1-entry']\n";
    assert!(desktop_application::same_application_table(left_yaml, left_yaml).unwrap());
    assert!(!desktop_application::same_application_table(left_yaml, right_yaml).unwrap());

    // 6. Legacy JSON Change without default_route_mode / close_connections defaults cleanly.
    let legacy_change: Change = serde_json::from_value(serde_json::json!({
        "profile": id,
        "expected_source_digest": "d",
        "expected_rules_revision": "r",
        "rules": []
    }))
    .unwrap();
    assert_eq!(legacy_change.default_route_mode, RouteMode::FollowRules);
    assert!(legacy_change.close_connections);
}

#[tokio::test]
async fn desktop_application_proxy_mode_off_whitelist_and_blacklist_end_to_end() {
    use peko_client_core::desktop_application_rules::ApplicationProxyMode;
    let (_root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;

    let mut off = engine.settings.clone();
    off.desktop_application_proxy_mode = ApplicationProxyMode::Off;
    engine.save_settings(off).await.unwrap();
    let off_doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(off_doc.status, Status::Disabled);
    assert_eq!(off_doc.proxy_mode, ApplicationProxyMode::Off);
    assert!(
        controller.lock().unwrap().yaml["local-application-rules"].is_null(),
        "Off must not emit local-application-rules"
    );

    // Empty whitelist still applies and routes every app DIRECT.
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: off_doc.source_digest,
            expected_rules_revision: off_doc.rules_revision,
            rules: vec![],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::FollowRules,
            close_connections: true,
        })
        .await
        .unwrap();
    let mut wl = engine.settings.clone();
    wl.desktop_application_proxy_mode = ApplicationProxyMode::Whitelist;
    engine.save_settings(wl).await.unwrap();
    let wl_doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(wl_doc.status, Status::Applied);
    assert_eq!(wl_doc.proxy_mode, ApplicationProxyMode::Whitelist);
    let wl_routes = controller.lock().unwrap().yaml["local-application-rules"].clone();
    assert_eq!(wl_routes.as_sequence().unwrap().len(), 1);
    assert_eq!(wl_routes[0].as_str(), Some("IN-TYPE,TUN,DIRECT"));

    // Blacklist with a saved rule forces that app DIRECT without a catch-all.
    let leaf = wl_doc
        .targets
        .iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "Leaf")
        .unwrap()
        .clone();
    let bl_rule = Rule {
        image_path: "direct-only.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: leaf,
        reject_missing: true,
        group: None,
        route_mode: RouteMode::ForceOutbound,
        custom_rules: vec![],
    };
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: wl_doc.source_digest,
            expected_rules_revision: wl_doc.rules_revision,
            rules: vec![bl_rule],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::FollowRules,
            close_connections: true,
        })
        .await
        .unwrap();
    let mut bl = engine.settings.clone();
    bl.desktop_application_proxy_mode = ApplicationProxyMode::Blacklist;
    engine.save_settings(bl).await.unwrap();
    let bl_doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(bl_doc.status, Status::Applied);
    assert_eq!(bl_doc.proxy_mode, ApplicationProxyMode::Blacklist);
    let bl_routes = controller.lock().unwrap().yaml["local-application-rules"].clone();
    let bl_seq = bl_routes.as_sequence().unwrap();
    assert_eq!(bl_seq.len(), 1);
    assert!(bl_seq[0].as_str().unwrap().ends_with(",DIRECT"));
}

#[tokio::test]
async fn app_scoped_site_rules_trigger_rule_tun_and_load_secondary_profiles() {
    use peko_client_core::rule_manager::{BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope};

    let (_root, mut engine, id) = fixture();
    let id_b = uuid::Uuid::new_v4().to_string();
    let raw_b = "proxies:\n  - {name: LeafB, type: socks5, server: 127.0.0.1, port: 1081}\nrules:\n  - MATCH,LeafB\n";
    std::fs::write(engine.store.profile_path(&id_b).unwrap(), raw_b).unwrap();
    engine.profiles.push(Profile {
        id: id_b.clone(),
        name: "Airport B".into(),
        source: "https://example.invalid/b".into(),
        updated: 0,
        usage: None,
        builtin: false,
        age_secret_key: None,
    });
    engine.settings.desktop_application_rules.clear();
    engine.settings.desktop_application_default_outbound.clear();
    let raw = read_profile(&engine.store.profile_path(&id).unwrap()).unwrap();

    // Baseline revision & payload before adding Chrome-scoped site rules.
    attach(&mut engine, &id).await;
    let base_doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(base_doc.status, Status::NoRules);

    // Disabled App-scoped site rule does NOT compile rule_tun.
    engine.settings.browser_site_rules = vec![BrowserSiteRule {
        id: uuid::Uuid::new_v4().to_string(),
        rule: "DOMAIN-SUFFIX,disabled.test,DIRECT".into(),
        enabled: false,
        target: None,
        scope: SiteRuleScope::App {
            app: "Google Chrome".into(),
        },
    }];
    let disabled_payload = engine.profile_payload(&raw, &engine.settings, &id).unwrap();
    assert!(disabled_payload.rule_tun.is_none());

    // Enabled App-scoped site rule targeting secondary profile MUST compile rule_tun and load sub B.
    let sub_b_target = Target {
        kind: TargetKind::Profile,
        name: "Airport B".into(),
        provider: String::new(),
        fingerprint: String::new(),
        profile_id: id_b.clone(),
    };
    engine.settings.browser_site_rules = vec![
        BrowserSiteRule {
            id: uuid::Uuid::new_v4().to_string(),
            rule: "DOMAIN,pinned.test,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::Pinned,
        },
        BrowserSiteRule {
            id: uuid::Uuid::new_v4().to_string(),
            rule: "DOMAIN,global.test,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::Global,
        },
        BrowserSiteRule {
            id: uuid::Uuid::new_v4().to_string(),
            rule: "DOMAIN-SUFFIX,chrome-sub-b.test,Airport B".into(),
            enabled: true,
            target: Some(sub_b_target),
            scope: SiteRuleScope::App {
                app: "Google Chrome".into(),
            },
        },
    ];
    engine
        .save_browser_site_rules(engine.settings.browser_site_rules.clone())
        .await
        .unwrap();

    let payload = engine.profile_payload(&raw, &engine.settings, &id).unwrap();
    let rule_tun = payload
        .rule_tun
        .as_deref()
        .expect("enabled App-scoped browser site rule must trigger rule_tun");
    assert!(rule_tun.contains("chrome-sub-b.test"));
    assert!(rule_tun.contains("peko-sub-"));

    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc.status, Status::Applied);
    assert_eq!(doc.rules_revision, base_doc.rules_revision);
    assert_eq!(doc.pinned_site_rules_count, 1);
    assert_eq!(doc.global_site_rules_count, 1);
    assert_eq!(doc.app_site_rules_count, 1);
    assert_eq!(doc.routing_pipeline_order, RoutingPipelineOrder::Default);
}

#[tokio::test]
async fn loopback_ingress_capability_toggle_switches_tun_and_loopback_and_unblocks_tun_required() {
    let (_root, mut engine, id) = fixture();
    // Without local-app-loopback-ingress capability, rule + tun=false reports TunRequired.
    let controller = attach_with(&mut engine, &id, "rule", false).await;
    assert!(!engine.loopback_ingress_supported());

    let raw = read_profile(&engine.store.profile_path(&id).unwrap()).unwrap();
    let payload_without_cap = engine.profile_payload(&raw, &engine.settings, &id).unwrap();
    assert!(!payload_without_cap.applies("rule", false));
    assert!(payload_without_cap.applies("rule", true));

    let doc_without_cap = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc_without_cap.status, Status::TunRequired);
    assert!(!doc_without_cap.loopback_ingress_supported);

    // Enable capability on controller /version and confirm live probe + transition_application_ingress.
    controller.lock().unwrap().capabilities =
        vec![desktop_application::CAPABILITY_LOCAL_APP_LOOPBACK_INGRESS.into()];
    let doc_after_cap = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert!(engine.loopback_ingress_supported());
    assert!(doc_after_cap.loopback_ingress_supported);
    assert_eq!(doc_after_cap.status, Status::RuntimeUnconfirmed);

    let payload_with_cap = engine.profile_payload(&raw, &engine.settings, &id).unwrap();
    assert!(payload_with_cap.applies("rule", false));
    assert!(payload_with_cap.applies("rule", true));

    // Switch live controller temporarily to global (tun=false) and transition back to rule (tun=false).
    {
        let mut state = controller.lock().unwrap();
        state.yaml["mode"] = "global".into();
        state.yaml["tun"]["enable"] = false.into();
    }
    let current = engine.api.get::<ConfigStatus>("configs").await.unwrap();
    assert!(
        engine
            .transition_application_ingress(&current, "rule", false)
            .await
            .unwrap()
    );
    let doc_applied = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc_applied.status, Status::Applied);
    assert!(doc_applied.loopback_ingress_supported);
    let live_rules = controller.lock().unwrap().yaml["local-application-rules"].clone();
    let serialized = yaml_serde::to_string(&live_rules).unwrap();
    assert!(serialized.contains("IN-TYPE,HTTP"));
    assert!(serialized.contains("IN-TYPE,SOCKS5"));
}

#[tokio::test]
async fn routing_pipeline_order_hot_reload_and_selective_connection_closing() {
    use peko_client_core::rule_manager::{BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope};

    let (root, mut engine, id) = fixture();
    let exe_a = root.path().join("AppA.exe");
    let dir_b = root.path().join("AppsB");
    std::fs::create_dir_all(&dir_b).unwrap();
    let exe_b = dir_b.join("WorkerB.exe");
    std::fs::write(&exe_a, b"fixture").unwrap();
    std::fs::write(&exe_b, b"fixture").unwrap();

    engine.settings.desktop_application_rules.insert(
        id.clone(),
        Arc::new(vec![Rule::exact(
            exe_a.to_str().unwrap(),
            Target {
                kind: TargetKind::Direct,
                ..Target::default()
            },
            true,
        )]),
    );
    engine.settings.browser_site_rules = vec![BrowserSiteRule {
        id: uuid::Uuid::new_v4().to_string(),
        rule: "DOMAIN,site-affected.test,DIRECT".into(),
        enabled: true,
        target: None,
        scope: SiteRuleScope::Global,
    }];
    let controller = attach(&mut engine, &id).await;

    // Seed active connections for pipeline order change closing test.
    {
        let mut state = controller.lock().unwrap();
        state.connections = vec![
            serde_json::json!({
                "id": "conn-appa",
                "metadata": {
                    "host": "unrelated.test",
                    "process": "AppA.exe",
                    "processPath": exe_a.to_str().unwrap()
                }
            }),
            serde_json::json!({
                "id": "conn-global-site",
                "metadata": {
                    "host": "site-affected.test",
                    "process": "curl",
                    "processPath": "/usr/bin/curl"
                }
            }),
            serde_json::json!({
                "id": "conn-untouched",
                "metadata": {
                    "host": "keepalive.internal",
                    "process": "sshd",
                    "processPath": "/usr/sbin/sshd"
                }
            }),
        ];
    }

    engine
        .set_routing_pipeline_order(RoutingPipelineOrder::AppDefaultBeforeGlobalSite)
        .await
        .unwrap();
    assert_eq!(
        engine.store.read_settings().unwrap().routing_pipeline_order,
        RoutingPipelineOrder::AppDefaultBeforeGlobalSite
    );
    let doc_after_order = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc_after_order.status, Status::Applied);
    assert_eq!(
        doc_after_order.routing_pipeline_order,
        RoutingPipelineOrder::AppDefaultBeforeGlobalSite
    );
    {
        let state = controller.lock().unwrap();
        assert!(
            state
                .closed_connection_ids
                .contains(&"conn-appa".to_owned())
        );
        assert!(
            state
                .closed_connection_ids
                .contains(&"conn-global-site".to_owned())
        );
        assert!(
            !state
                .closed_connection_ids
                .contains(&"conn-untouched".to_owned())
        );
    }

    // Selective close on save_desktop_application_rules:
    // 1) close_connections: false keeps all active connections open.
    let doc_before_edit = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    {
        let mut state = controller.lock().unwrap();
        state.closed_connection_ids.clear();
        state.connections = vec![
            serde_json::json!({
                "id": "c-exact",
                "metadata": {
                    "host": "a.test",
                    "process": "AppA.exe",
                    "processPath": exe_a.to_str().unwrap()
                }
            }),
            serde_json::json!({
                "id": "c-dir",
                "metadata": {
                    "host": "b.test",
                    "process": "WorkerB.exe",
                    "processPath": exe_b.to_str().unwrap()
                }
            }),
            serde_json::json!({
                "id": "c-chrome",
                "metadata": {
                    "host": "c.test",
                    "process": "Google Chrome",
                    "processPath": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                }
            }),
            serde_json::json!({
                "id": "c-404",
                "metadata": {
                    "host": "gone.test",
                    "process": "Google Chrome",
                    "processPath": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                }
            }),
            serde_json::json!({
                "id": "c-other",
                "metadata": {
                    "host": "stay.test",
                    "process": "sshd",
                    "processPath": "/usr/sbin/sshd"
                }
            }),
        ];
        state.missing_close_ids.insert("c-404".into());
    }

    let dir_rule = Rule {
        image_path: "WorkerB.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(dir_b.to_str().unwrap().into()),
        target: Target {
            kind: TargetKind::Direct,
            ..Target::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let chrome_rule = Rule {
        image_path: "/Applications/Google Chrome.app".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Target::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let mut no_close_rules = doc_before_edit.rules.clone();
    no_close_rules[0].target.kind = TargetKind::Reject;
    no_close_rules.push(dir_rule.clone());
    no_close_rules.push(chrome_rule.clone());

    let no_close_receipt = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc_before_edit.source_digest.clone(),
            expected_rules_revision: doc_before_edit.rules_revision.clone(),
            rules: no_close_rules.clone(),
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: false,
        })
        .await
        .unwrap()
        .unwrap();
    assert!(controller.lock().unwrap().closed_connection_ids.is_empty());

    // 2) close_connections: true closes modified/removed/added ExactPath, DirectoryImage, ProcessName/bundle
    //    and ignores 404 without failing save, while leaving unrelated sshd connection open.
    let close_receipt = engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: no_close_receipt.source_digest.clone(),
            expected_rules_revision: no_close_receipt.rules_revision.clone(),
            rules: vec![],
            default_target: Default::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap()
        .unwrap();
    {
        let state = controller.lock().unwrap();
        assert!(state.closed_connection_ids.contains(&"c-exact".to_owned()));
        assert!(state.closed_connection_ids.contains(&"c-dir".to_owned()));
        assert!(state.closed_connection_ids.contains(&"c-chrome".to_owned()));
        assert!(!state.closed_connection_ids.contains(&"c-other".to_owned()));
    }

    // 3) Changing default_outbound closes remaining active managed connections (like c-other).
    engine
        .save_desktop_application_rules(Change {
            profile: id,
            expected_source_digest: close_receipt.source_digest,
            expected_rules_revision: close_receipt.rules_revision,
            rules: vec![],
            default_target: Target {
                kind: TargetKind::Direct,
                ..Target::default()
            },
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            close_connections: true,
        })
        .await
        .unwrap();
    assert!(
        controller
            .lock()
            .unwrap()
            .closed_connection_ids
            .contains(&"c-other".to_owned())
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn desktop_application_rules_linux_stop_reaps_nonzero_child_and_reports_failure() {
    let (root, mut engine, id) = fixture();
    let controller = attach(&mut engine, &id).await;
    controller.lock().unwrap().block_disable_patch = true;
    let marker = spawn_stop_fixture(&root, &mut engine, "fail").await;
    let error = engine.stop().await.unwrap_err();
    assert!(format!("{error:#}").contains("exit status: 7"));
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "TERM");
    engine.test_desktop = None;
    assert!(
        !engine.running(),
        "the failed cleanup process has already been reaped"
    );
}

#[cfg(target_os = "linux")]
async fn spawn_stop_fixture(
    root: &tempfile::TempDir,
    engine: &mut Engine,
    stop_behavior: &str,
) -> PathBuf {
    engine.child = Some(
        stop_fixture_command(root.path(), stop_behavior)
            .spawn()
            .unwrap(),
    );
    let ready = root.path().join("child-ready");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !ready.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    root.path().join("child-signal")
}

#[cfg(target_os = "linux")]
fn stop_fixture_command(directory: &std::path::Path, stop_behavior: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            r#"trap 'trap "" TERM; printf TERM > "$2";
                case "$3" in
                    exit) exit 0 ;;
                    fail) exit 7 ;;
                    delayed)
                        until [ -f "$4" ]; do sleep 0.02; done
                        printf done > "$5"
                        exit 0 ;;
                esac' TERM
        : > "$1"
        while :; do sleep 0.02; done"#,
            "fixture",
        ])
        .arg(directory.join("child-ready"))
        .arg(directory.join("child-signal"))
        .arg(stop_behavior)
        .arg(directory.join("allow-cleanup"))
        .arg(directory.join("cleanup-result"))
        .kill_on_drop(true);
    command
}

#[cfg(target_os = "linux")]
mod geo {
    use super::*;
    use std::{fs, path::Path};

    #[tokio::test]
    async fn geo_linux_install_restarts_after_old_child_exits_nonzero() {
        platform::with_test_system_proxy(async {
            let (_root, mut engine, staged) = setup("fail", "exit", false).await;
            let journal = fs::read(engine.journal()).unwrap();

            engine.install_geo(&staged).await.unwrap();

            assert_geo(&engine, "candidate", false);
            assert_eq!(fs::read(engine.journal()).unwrap(), journal);
            assert!(platform::is_owned(&engine.journal()).unwrap());
            assert!(engine.running());
            assert!(
                engine
                    .logs
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|line| line.contains("exit status: 7"))
            );
            engine.stop().await.unwrap();
            assert!(!engine.journal().exists());
        })
        .await;
    }

    #[tokio::test]
    async fn geo_linux_install_recovers_after_candidate_child_exits_nonzero() {
        platform::with_test_system_proxy(async {
            let (_root, mut engine, staged) = setup("exit", "fail", true).await;
            let journal = fs::read(engine.journal()).unwrap();

            let error = engine.install_geo(&staged).await.unwrap_err();

            assert_geo(&engine, "original", false);
            assert!(
                format!("{error:#}").contains("400 Bad Request"),
                "{error:#}"
            );
            assert_eq!(fs::read(engine.journal()).unwrap(), journal);
            assert!(platform::is_owned(&engine.journal()).unwrap());
            assert!(engine.running());
            engine.stop().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn geo_linux_install_keeps_original_files_while_initial_child_is_running() {
        platform::with_test_system_proxy(async {
            let (root, mut engine, staged) = setup("delayed", "exit", false).await;
            let pid = engine.child.as_ref().unwrap().id();

            let error = engine.install_geo(&staged).await.unwrap_err();

            assert_pending_stop(&mut engine, &error);
            assert_eq!(engine.child.as_ref().unwrap().id(), pid);
            assert_geo(&engine, "original", false);
            fs::write(root.path().join("allow-cleanup"), []).unwrap();
            engine.stop().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn geo_linux_install_keeps_transaction_while_candidate_child_is_running() {
        platform::with_test_system_proxy(async {
            let (root, mut engine, staged) = setup("exit", "delayed", true).await;

            let error = engine.install_geo(&staged).await.unwrap_err();

            assert_pending_stop(&mut engine, &error);
            assert_geo(&engine, "candidate", true);
            fs::write(root.path().join("candidate/allow-cleanup"), []).unwrap();
            engine.stop().await.unwrap();
            assets::recover(&engine.store.runtime()).unwrap();
            assert_geo(&engine, "original", false);
        })
        .await;
    }

    fn assert_pending_stop(engine: &mut Engine, error: &anyhow::Error) {
        assert!(format!("{error:#}").contains("清理超时"), "{error:#}");
        assert!(engine.child.as_mut().unwrap().try_wait().unwrap().is_none());
        assert!(platform::is_owned(&engine.journal()).unwrap());
    }

    fn assert_geo(engine: &Engine, version: &str, transaction: bool) {
        let runtime = engine.store.runtime();
        assert_eq!(assets::verify_geo(&runtime).unwrap().version, version);
        for name in assets::GEO_FILES {
            assert_eq!(fs::read_to_string(runtime.join(name)).unwrap(), version);
        }
        assert_eq!(runtime.join("geo-transaction.json").exists(), transaction);
    }

    async fn setup(
        initial_stop: &str,
        candidate_stop: &str,
        reject_candidate: bool,
    ) -> (tempfile::TempDir, Engine, PathBuf) {
        let (root, mut engine, id) = fixture();
        let controller = attach_with(&mut engine, &id, "global", false).await;
        controller.lock().unwrap().rejected_mode_patches = usize::from(reject_candidate);
        let fake = engine.test_desktop.as_mut().unwrap();
        fake.running = None;
        fake.start = Some(start_child);
        spawn_stop_fixture(&root, &mut engine, initial_stop).await;
        let staged = root.path().join("staged");
        write_geo(&engine.store.runtime(), "original");
        write_geo(&staged, "candidate");
        fs::write(root.path().join("candidate-stop"), candidate_stop).unwrap();
        platform::enable(&engine.journal(), engine.settings.mixed_port).unwrap();
        (root, engine, staged)
    }

    fn start_child(engine: &mut Engine) -> Result<()> {
        ensure!(
            !engine.running(),
            "fixture cannot start with an owned child"
        );
        let version = assets::verify_geo(&engine.store.runtime())?.version;
        let directory = engine.store.root.join(&version);
        fs::create_dir(&directory)?;
        let behavior = if version == "candidate" {
            fs::read_to_string(engine.store.root.join("candidate-stop"))?
        } else {
            "exit".into()
        };
        engine.child = Some(stop_fixture_command(&directory, &behavior).spawn()?);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !directory.join("child-ready").is_file() {
            ensure!(Instant::now() < deadline, "fixture child failed to start");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn write_geo(directory: &Path, version: &str) {
        fs::create_dir_all(directory).unwrap();
        let files = assets::GEO_FILES
            .into_iter()
            .map(|name| {
                let path = directory.join(name);
                fs::write(&path, version).unwrap();
                let (sha256, size) = assets::hash_file(&path).unwrap();
                assets::GeoFile {
                    name: name.into(),
                    source: "fixture".into(),
                    sha256,
                    size,
                }
            })
            .collect();
        fs::write(
            directory.join(assets::MANIFEST),
            serde_json::to_vec(&GeoManifest {
                version: version.into(),
                updated: 1,
                installed_at: None,
                source: Default::default(),
                files,
            })
            .unwrap(),
        )
        .unwrap();
    }
}
