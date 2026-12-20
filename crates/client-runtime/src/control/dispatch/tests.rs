use super::*;
use crate::claude_check::protection::{Previous, Protection};
use crate::config::Store;

#[tokio::test]
async fn stopped_owner_retains_logs_and_diagnostics_without_starting() {
    let root = tempfile::tempdir().unwrap();
    let engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    engine.record_failure("test-exit");
    let shared = Arc::new(Mutex::new(engine));
    let Payload::Json(logs) = execute(&shared, Command::Logs { clear: false }, Owner::Daemon, None)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(logs.to_string().contains("test-exit"));
    let Payload::Json(report) = execute(&shared, Command::RuntimeDiagnostics, Owner::Daemon, None)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(report["log_stream"].is_object());
    assert!(!shared.lock().await.running());
}

#[tokio::test]
async fn profile_extension_wire_never_applies_an_unpreviewed_draft() {
    use crate::config::profile_extensions::ProfileExtension;
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let shared = Arc::new(Mutex::new(crate::engine::test_support::fixture(
        store.clone(),
    )));
    crate::control::serve(&shared, Owner::Daemon).await.unwrap();
    let remote = crate::control::Remote::discover(&store, std::time::Duration::from_secs(2))
        .unwrap()
        .unwrap();
    let error = remote
        .request::<Value>(Command::ProfileExtensionApply {
            profile_id: uuid::Uuid::new_v4().to_string(),
            draft: ProfileExtension::default(),
            expected: 0,
            preview_sha256: "a".repeat(64),
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("重新预览"), "{error:#}");
    assert!(!store.root.join("settings.json").exists());
}

#[tokio::test]
async fn profile_extension_survives_a_settings_write_from_an_older_client() {
    use crate::config::profile_extensions::{ProfileExtension, StandardExtension};
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let mut engine = crate::engine::test_support::fixture(store.clone());
    let profile_id = uuid::Uuid::new_v4().to_string();
    let stored = store
        .persist_profile_extension(
            &profile_id,
            "proxies: []\n",
            ProfileExtension {
                standard: StandardExtension {
                    include: Some("Node".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "proxies: []\n",
            Default::default(),
        )
        .unwrap();
    engine
        .settings
        .profile_extensions
        .insert(profile_id.clone(), Arc::new(stored));
    store.save_settings(&engine.settings).unwrap();
    let mut request = engine.settings.clone();
    request.profile_extensions.clear();
    request.dark = !request.dark;
    let mut expected = serde_json::to_value(&engine.settings).unwrap();
    expected
        .as_object_mut()
        .unwrap()
        .remove("profile_extensions");
    let shared = Arc::new(Mutex::new(engine));
    execute(
        &shared,
        Command::Settings {
            settings: Box::new(request.clone()),
            expected: Some(expected),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    let persisted = store.read_settings().unwrap();
    assert_eq!(persisted.dark, request.dark);
    assert!(persisted.profile_extensions.contains_key(&profile_id));
}

#[tokio::test]
async fn backup_wire_reports_expired_ticket() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let engine = crate::engine::test_support::fixture(store.clone());
    let shared = Arc::new(Mutex::new(engine));
    crate::control::serve(&shared, Owner::Daemon).await.unwrap();
    let remote = crate::control::Remote::discover(&store, std::time::Duration::from_secs(2))
        .unwrap()
        .unwrap();
    let error = remote
        .request::<Value>(Command::BackupApply {
            ticket: uuid::Uuid::new_v4(),
            expected: 0,
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("预览已失效"), "{error:#}");
    assert!(!store.root.join("profiles.json").exists());
}

#[tokio::test]
async fn backup_wire_localizes_invalid_archive_for_the_english_owner() {
    use crate::config::{LanguagePreference, backup::RestoreScope};

    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let mut engine = crate::engine::test_support::fixture(store.clone());
    engine.settings.language = LanguagePreference::English;
    let shared = Arc::new(Mutex::new(engine));
    crate::control::serve(&shared, Owner::Daemon).await.unwrap();
    let remote = crate::control::Remote::discover(&store, std::time::Duration::from_secs(2))
        .unwrap()
        .unwrap();
    let path = root.path().join("invalid.zip");
    std::fs::write(&path, "invalid archive fixture").unwrap();
    let error = remote
        .request::<Value>(Command::BackupPreview {
            path,
            scope: RestoreScope::ProfilesOnly,
        })
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Invalid backup archive. Select a valid backup ZIP."),
        "{error:#}"
    );
    assert!(!store.root.join("profiles.json").exists());
}

#[tokio::test]
async fn backup_wire_round_trip_does_not_replace_an_existing_archive() {
    use crate::config::backup::RestoreScope;
    use crate::engine::RestorePreview;

    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let engine = crate::engine::test_support::fixture(store.clone());
    let shared = Arc::new(Mutex::new(engine));
    crate::control::serve(&shared, Owner::Daemon).await.unwrap();
    let remote = crate::control::Remote::discover(&store, std::time::Duration::from_secs(3))
        .unwrap()
        .unwrap();
    let path = root.path().join("fixture.zip");
    let export = Command::BackupCreate { path: path.clone() };
    let _: Value = remote.request(export.clone()).await.unwrap();
    let exported = std::fs::read(&path).unwrap();
    let no_clobber = remote.request::<Value>(export).await.unwrap_err();
    assert!(
        no_clobber
            .to_string()
            .contains(crate::messages::backup_destination_exists(
                shared.lock().await.settings.language.resolve_desktop(),
            ))
    );
    assert_eq!(std::fs::read(&path).unwrap(), exported);
    let preview = Command::BackupPreview {
        path,
        scope: RestoreScope::ProfilesOnly,
    };
    let first: RestorePreview = remote.request(preview.clone()).await.unwrap();
    let second: RestorePreview = remote.request(preview).await.unwrap();
    let apply = |preview: RestorePreview| Command::BackupApply {
        ticket: preview.ticket,
        expected: preview.base_revision,
    };
    assert!(remote.request::<Value>(apply(first)).await.is_err());
    let _: Value = remote.request(apply(second)).await.unwrap();
    assert!(!store.root.join("settings.json").exists());
    assert!(!store.root.join("profiles.json").exists());
}

#[tokio::test]
async fn protection_transition_cannot_overlap_a_login_service_change() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let mut engine = crate::engine::test_support::fixture(store.clone());
    let service = store.protection_transition_lock().unwrap();
    let error = engine.claude_protection(true).await.unwrap_err();
    assert!(error.to_string().contains("登录自启动"));
    assert!(engine.settings.claude_protection.is_none());
    drop(service);
    assert!(store.protection_transition_lock().is_ok());
}

#[tokio::test]
async fn protected_measurement_cannot_start_a_stopped_core() {
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    engine.settings.claude_protection = Some(Arc::new(Protection::new(
        uuid::Uuid::new_v4().to_string(),
        "fixture".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: Default::default(),
        },
    )));
    engine.settings.active_profile = engine
        .settings
        .claude_protection
        .as_ref()
        .map(|protection| protection.profile_id.clone());
    let settings = serde_json::to_value(&engine.settings).unwrap();
    let shared = Arc::new(Mutex::new(engine));
    for command in [
        Command::Delay {
            name: None,
            group: false,
        },
        Command::Delay {
            name: Some("fixture".into()),
            group: true,
        },
        Command::Delay {
            name: Some("fixture".into()),
            group: false,
        },
    ] {
        let error = execute(&shared, command, Owner::Daemon, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Claude 保护"), "{error:#}");
        let engine = shared.lock().await;
        assert!(!engine.running());
        assert_eq!(serde_json::to_value(&engine.settings).unwrap(), settings);
        assert!(!engine.store.runtime().join("config.yaml").exists());
        assert_eq!(engine.view_revision(), 0);
    }
    assert!(matches!(
        execute(&shared, Command::RecoverUnreachable, Owner::Daemon, None)
            .await
            .unwrap(),
        Payload::Json(Value::Null)
    ));
    let Payload::Json(meta) = execute(&shared, Command::Meta, Owner::Daemon, None)
        .await
        .unwrap()
    else {
        panic!("metadata command must return a JSON payload");
    };
    assert!(meta["settings"]["claude_protection"].is_object());
}

#[tokio::test]
async fn protected_display_patch_persists_without_starting_or_changing_protection() {
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    let profile = uuid::Uuid::new_v4().to_string();
    engine.settings.active_profile = Some(profile.clone());
    engine.settings.claude_protection = Some(Arc::new(Protection::new(
        profile,
        "fixture".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: Default::default(),
        },
    )));
    let protection = engine.settings.claude_protection.clone();
    let shared = Arc::new(Mutex::new(engine));
    execute(
        &shared,
        Command::ConfigSet {
            key: "accent_color".into(),
            value: json!("blue"),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    execute(
        &shared,
        Command::ConfigSet {
            key: "tui_node_sort".into(),
            value: json!("name"),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    execute(
        &shared,
        Command::ConfigSet {
            key: "language".into(),
            value: json!("en"),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    execute(
        &shared,
        Command::ConfigSet {
            key: "proxy_groups_paginated".into(),
            value: json!(true),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    let settings = {
        let engine = shared.lock().await;
        assert!(!engine.running());
        assert!(engine.store.load_settings().unwrap().proxy_groups_paginated);
        assert_eq!(engine.settings.claude_protection, protection);
        assert_eq!(
            engine.store.load_settings().unwrap().accent_color,
            crate::config::AccentColor::Blue
        );
        assert_eq!(
            engine.store.load_settings().unwrap().tui_node_sort,
            peko_client_core::proxy_order::NodeSort::Name
        );
        assert_eq!(
            engine.store.load_settings().unwrap().language,
            peko_client_core::config::LanguagePreference::English
        );
        assert!(!engine.store.runtime().join("config.yaml").exists());
        engine.settings.clone()
    };
    let mut mixed = settings.clone();
    mixed.text_scale = 125;
    mixed.ipv6 = !mixed.ipv6;
    let error = execute(
        &shared,
        Command::Settings {
            settings: Box::new(mixed),
            expected: None,
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("Claude 保护"));
    let engine = shared.lock().await;
    assert_eq!(engine.settings, settings);
    assert_eq!(engine.store.load_settings().unwrap(), settings);
}

#[tokio::test]
async fn pac_preview_uses_only_the_effective_revision() {
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    engine.settings.claude_protection = Some(Arc::new(Protection::new(
        uuid::Uuid::new_v4().to_string(),
        "fixture".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: Default::default(),
        },
    )));
    let shared = Arc::new(Mutex::new(engine));
    let Payload::Json(status) = execute(&shared, Command::PacStatus, Owner::Daemon, None)
        .await
        .unwrap()
    else {
        panic!("PAC status must return JSON");
    };
    for (input, decision) in [
        ("https://example.test/path", "proxy"),
        ("localhost", "direct"),
    ] {
        let Payload::Json(preview) = execute(
            &shared,
            Command::PacPreview {
                input: input.into(),
            },
            Owner::Daemon,
            None,
        )
        .await
        .unwrap() else {
            panic!("PAC preview must return JSON");
        };
        assert_eq!(preview["decision"], decision);
        assert_eq!(preview["revision"], status["revision"]);
    }
    for command in [
        Command::PacSetSource {
            source: PacSource::Builtin,
            expected: 0,
        },
        Command::PacRefresh,
    ] {
        let error = execute(&shared, command, Owner::Daemon, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Claude 保护"), "{error:#}");
    }
    shared.lock().await.settings.claude_protection = None;
    let (_cancel, signal) = watch::channel(true);
    let command = Command::PacSetSource {
        source: PacSource::Builtin,
        expected: 0,
    };
    let error = execute(&shared, command.clone(), Owner::Daemon, Some(signal))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("请求已断开"), "{error:#}");
    assert_eq!(shared.lock().await.view_revision(), 0);
    shared.lock().await.invalidate_views();
    let error = execute(&shared, command, Owner::Daemon, None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("PAC 设置已变更"), "{error:#}");
    assert!(!root.path().join("pac-source.json").exists());
}

#[test]
#[ignore = "idle subprocess for the loopback diagnostics test"]
fn diagnostics_fixture_idle_worker() {
    std::thread::sleep(std::time::Duration::from_secs(30));
}

#[tokio::test]
async fn request_diagnostics_session_default_off_and_ignores_stale_epoch() {
    use peko_client_core::api::{Api, HistoryPage, HistoryQuery};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let mut engine = crate::engine::test_support::fixture(store.clone());
    assert!(!engine.request_diagnostics_enabled());
    let baseline = crate::config::runtime_config(
        "proxies: []\nrules: [MATCH,DIRECT]\nconnection-notes: true\n",
        &engine.settings,
    )
    .unwrap();
    let config: yaml_serde::Value = yaml_serde::from_str(&baseline).unwrap();
    assert_eq!(config["connection-notes"].as_bool(), Some(false));
    let path = engine.store.runtime().join("config.yaml");
    std::fs::write(&path, &baseline).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.api = Api::new(&engine.settings).unwrap();
    let (request_sent, mut dns_started) = mpsc::channel(1);
    let (send_dns, allow_dns_reply) = tokio::sync::oneshot::channel();
    let new_epoch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let legacy_history_endpoint = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reject_enable = Arc::new(std::sync::atomic::AtomicU16::new(0));
    let lose_ack_and_readback = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reject_disable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = tokio::spawn({
        let new_epoch = new_epoch.clone();
        let legacy_history_endpoint = legacy_history_endpoint.clone();
        let reject_enable = reject_enable.clone();
        let lose_ack_and_readback = lose_ack_and_readback.clone();
        let reject_disable = reject_disable.clone();
        async move {
            use std::sync::atomic::Ordering::Relaxed;
            let mut allow_dns_reply = Some(allow_dns_reply);
            let mut enabled = false;
            let mut lost_toggle = false;
            let mut failed_readback = false;
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                let length = request
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse::<usize>()
                            .ok()
                    })
                    .unwrap_or_default();
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                let (status, body) = if request.starts_with("GET /connections/history?") {
                    if legacy_history_endpoint.load(Relaxed) {
                        assert!(request.starts_with("GET /connections/history?limit=1 HTTP/"));
                        ("400 Bad Request", r#"{"message":"Body invalid"}"#.into())
                    } else if failed_readback {
                        failed_readback = false;
                        ("503 Service Unavailable", String::new())
                    } else {
                        let epoch = usize::from(new_epoch.load(Relaxed)) + 1;
                        (
                            "200 OK",
                            format!(
                                r#"{{"enabled":{enabled},"epoch":"00000000-0000-0000-0000-00000000000{epoch}","entries":[],"next_before":17}}"#
                            ),
                        )
                    }
                } else if request.starts_with("PATCH /connections/history ") {
                    let payload: Value = serde_json::from_slice(&body).unwrap();
                    let requested = payload["enabled"].as_bool().unwrap();
                    let enable_status = reject_enable.load(Relaxed);
                    if requested && enable_status == 403 {
                        ("403 Forbidden", String::new())
                    } else if requested && enable_status == 500 {
                        ("500 Internal Server Error", String::new())
                    } else if lose_ack_and_readback.load(Relaxed) {
                        enabled = requested;
                        failed_readback = true;
                        ("500 Internal Server Error", String::new())
                    } else if !requested && reject_disable.load(Relaxed) {
                        ("500 Internal Server Error", String::new())
                    } else if requested && !lost_toggle {
                        // The core committed but the acknowledgement did not reach the client.
                        lost_toggle = true;
                        enabled = requested;
                        ("500 Internal Server Error", String::new())
                    } else {
                        enabled = requested;
                        let epoch = usize::from(new_epoch.load(Relaxed)) + 1;
                        (
                            "200 OK",
                            format!(
                                r#"{{"enabled":{enabled},"epoch":"00000000-0000-0000-0000-00000000000{epoch}"}}"#
                            ),
                        )
                    }
                } else if request.starts_with("GET /configs ") {
                    (
                        "200 OK",
                        r#"{"mode":"global","tun":{"enable":false}}"#.into(),
                    )
                } else if request.starts_with("GET /version ") {
                    ("200 OK", r#"{"version":"fixture"}"#.into())
                } else if request.starts_with("PATCH /configs ") {
                    ("204 No Content", String::new())
                } else if request.starts_with("GET /dns/results?limit=1&search=192.0.2.7 HTTP/") {
                    (
                        "200 OK",
                        r#"[{"name":"cached.test","ips":["192.0.2.7"],"ttl":60}]"#.into(),
                    )
                } else if request.starts_with("GET /dns/results?") {
                    let request_sent = request_sent.clone();
                    let wait = allow_dns_reply.take().unwrap();
                    tokio::spawn(async move {
                        request_sent.send(()).await.unwrap();
                        wait.await.unwrap();
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await.unwrap();
                    });
                    continue;
                } else {
                    panic!("unexpected request {request:?}");
                };
                stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
        }
    });

    let shared = Arc::new(Mutex::new(engine));
    crate::control::serve(&shared, Owner::Daemon).await.unwrap();
    let remote = crate::control::Remote::discover(&store, std::time::Duration::from_secs(2))
        .unwrap()
        .unwrap();
    let attach = || {
        let store = store.clone();
        tokio::task::spawn_blocking(move || Engine::with_resources(store, PathBuf::new()))
    };
    let query = |before, epoch| Command::ConnectionHistory {
        query: HistoryQuery { before, limit: 16 },
        epoch,
    };
    let run = |operation| execute(&shared, operation, Owner::Daemon, None);
    assert_eq!(
        run(query(None, None)).await.unwrap_err().to_string(),
        "请先启动内核"
    );
    {
        let mut engine = shared.lock().await;
        crate::engine::test_support::own_diagnostics_fixture_process(
            &mut engine,
            "control::dispatch::tests::diagnostics_fixture_idle_worker",
        );
    }
    legacy_history_endpoint.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        run(query(None, None)).await.unwrap(),
        Payload::Json(Value::Null)
    ));
    legacy_history_endpoint.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(
        run(query(None, None))
            .await
            .unwrap_err()
            .to_string()
            .contains("开启")
    );
    let mut attached = attach().await.unwrap().unwrap();
    for (status, reason) in [(403, "403"), (500, "未应用")] {
        reject_enable.store(status, std::sync::atomic::Ordering::Relaxed);
        let error = attached
            .set_request_diagnostics_for_view(true, attached.view_revision())
            .await
            .unwrap_err();
        assert!(error.to_string().contains(reason), "{error:#}");
        assert!(!attached.request_diagnostics_enabled());
        assert!(!attached.request_diagnostics_unconfirmed());
    }
    reject_enable.store(0, std::sync::atomic::Ordering::Relaxed);

    let revision = shared.lock().await.view_revision();
    lose_ack_and_readback.store(true, std::sync::atomic::Ordering::Relaxed);
    let error = attached
        .set_request_diagnostics_for_view(true, revision)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("无法读回"));
    assert!(attached.request_diagnostics_unconfirmed());
    assert_eq!(shared.lock().await.view_revision(), revision);
    assert!(!shared.lock().await.request_diagnostics_enabled());
    let unknown: Value = remote.request(Command::Meta).await.unwrap();
    assert_eq!(unknown["request_diagnostics_unconfirmed"], true);
    assert!(unknown.get("request_diagnostics_enabled").is_none());
    let mut attached = attach().await.unwrap().unwrap();
    assert!(attached.request_diagnostics_unconfirmed());
    assert_eq!(
        run(query(None, None)).await.unwrap_err().to_string(),
        "请求诊断状态未知，请重新设置"
    );
    let Payload::Json(cache) = run(Command::DnsCache {
        search: Some("192.0.2.7".into()),
        limit: 1,
    })
    .await
    .unwrap() else {
        panic!("the DNS cache must use a JSON reply");
    };
    assert_eq!(cache[0]["name"], "cached.test");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), baseline);

    lose_ack_and_readback.store(false, std::sync::atomic::Ordering::Relaxed);
    reject_disable.store(true, std::sync::atomic::Ordering::Relaxed);
    let error = run(Command::RequestDiagnosticsSet { enabled: false })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("未应用"));
    assert!(shared.lock().await.request_diagnostics_enabled());
    assert_ne!(shared.lock().await.view_revision(), revision);

    reject_disable.store(false, std::sync::atomic::Ordering::Relaxed);
    run(Command::RequestDiagnosticsSet { enabled: false })
        .await
        .unwrap();
    let confirmed_off: Value = remote
        .request(Command::Snapshot {
            scope: Scope::Other,
            header: false,
        })
        .await
        .unwrap();
    assert!(
        confirmed_off["meta"]
            .get("request_diagnostics_unconfirmed")
            .is_none()
    );
    assert!(
        confirmed_off["meta"]
            .get("request_diagnostics_enabled")
            .is_none()
    );
    attached
        .poll_with_header(Scope::Other, false)
        .await
        .unwrap();
    assert!(!attached.request_diagnostics_unconfirmed());
    assert!(!attached.request_diagnostics_enabled());
    let api = shared.lock().await.api.clone();
    let actual = api
        .connection_history(HistoryQuery {
            before: None,
            limit: 1,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actual.enabled, Some(false));

    run(Command::RequestDiagnosticsSet { enabled: true })
        .await
        .unwrap();
    assert!(shared.lock().await.request_diagnostics_enabled());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), baseline);
    let Payload::Json(page) = run(query(None, None)).await.unwrap() else {
        panic!("history must use a JSON reply");
    };
    let page: HistoryPage = serde_json::from_value(page).unwrap();
    let before = page.next_before;
    run(query(before, Some(page.epoch.clone()))).await.unwrap();
    new_epoch.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(
        run(query(before, Some(page.epoch)))
            .await
            .unwrap_err()
            .to_string()
            .contains("第一页")
    );

    let stale_dns = tokio::spawn({
        let shared = shared.clone();
        async move {
            execute(
                &shared,
                Command::DnsCache {
                    search: None,
                    limit: 1,
                },
                Owner::Daemon,
                None,
            )
            .await
        }
    });
    dns_started.recv().await.unwrap();
    for mode in ["rule", "global"] {
        run(Command::Mode { mode: mode.into() }).await.unwrap();
    }
    send_dns.send(()).unwrap();
    assert!(
        stale_dns
            .await
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("状态已变更")
    );

    run(Command::RequestDiagnosticsSet { enabled: false })
        .await
        .unwrap();
    assert!(!shared.lock().await.request_diagnostics_enabled());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), baseline);
    assert!(!crate::engine::test_support::fixture(store).request_diagnostics_enabled());

    let displayed_revision = shared.lock().await.view_revision();
    {
        let mut owner = shared.lock().await;
        #[cfg(not(target_os = "macos"))]
        owner.stop().await.unwrap();
        #[cfg(target_os = "macos")]
        crate::engine::test_support::stop_diagnostics_fixture_process(&mut owner).await;
        let stopped = owner.view_revision();
        for _ in 0..2 {
            owner.poll_with_header(Scope::Other, false).await.unwrap();
            assert_eq!(owner.view_revision(), stopped);
        }
        crate::engine::test_support::own_diagnostics_fixture_process(
            &mut owner,
            "control::dispatch::tests::diagnostics_fixture_idle_worker",
        );
        let stale = owner
            .set_request_diagnostics_for_view(true, displayed_revision)
            .await
            .unwrap_err();
        assert!(stale.to_string().contains("状态已变更"), "{stale:#}");
    }
    let stale = attached
        .set_request_diagnostics_for_view(true, displayed_revision)
        .await
        .unwrap_err();
    assert!(stale.to_string().contains("状态已变更"), "{stale:#}");
    assert!(!shared.lock().await.request_diagnostics_enabled());
    let actual = api
        .connection_history(HistoryQuery {
            before: None,
            limit: 1,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actual.enabled, Some(false));
    server.abort();
}

#[tokio::test]
async fn desktop_application_rules_wire_defaults_and_general_settings_conflicts() {
    use peko_client_core::desktop_application_rules::Rule;
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    let id = uuid::Uuid::new_v4().to_string();
    let rule = Rule::exact("/opt/Desktop/App", Default::default(), true);
    let legacy_settings = serde_json::to_value(&engine.settings).unwrap();
    engine
        .settings
        .desktop_application_rules
        .insert(id.clone(), Arc::new(vec![rule.clone()]));
    engine.store.save_settings(&engine.settings).unwrap();
    let mut legacy_meta = serde_json::to_value(meta(&engine, Owner::Daemon).unwrap()).unwrap();
    assert_eq!(legacy_meta["desktop_application_rules_document"], true);
    legacy_meta
        .as_object_mut()
        .unwrap()
        .remove("desktop_application_rules_document");
    legacy_meta["settings"]
        .as_object_mut()
        .unwrap()
        .remove("desktop_application_rules");
    let old: Meta = serde_json::from_value(legacy_meta).unwrap();
    assert!(!old.desktop_application_rules_document);
    assert!(old.settings.desktop_application_rules.is_empty());

    let shared = Arc::new(Mutex::new(engine));
    let mut changed: Settings = serde_json::from_value(legacy_settings.clone()).unwrap();
    changed.text_scale = 125;
    let patch = Command::Settings {
        settings: Box::new(changed),
        expected: Some(legacy_settings),
    };
    execute(&shared, patch.clone(), Owner::Gui, None)
        .await
        .unwrap();
    assert!(execute(&shared, patch, Owner::Gui, None).await.is_err());
    let engine = shared.lock().await;
    assert_eq!(engine.settings.text_scale, 125);
    assert_eq!(
        engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules[&id]
            .as_ref(),
        &[rule]
    );
}

#[tokio::test]
async fn application_capture_daemon_exposes_a_backward_compatible_snapshot() {
    #[derive(serde::Deserialize)]
    struct LegacyMeta {
        desktop_application_rules_document: bool,
        view_revision: u64,
        settings: StoreSettings,
        profiles: Vec<crate::config::Profile>,
        geo: crate::assets::GeoManifest,
        running: bool,
        version: String,
        owner: Owner,
        executable: std::path::PathBuf,
    }
    #[derive(serde::Deserialize)]
    struct StoreSettings {
        proxy_mode: ProxyMode,
    }

    let root = tempfile::tempdir().unwrap();
    let store = crate::config::Store::at(root.path().into()).unwrap();
    let engine = Arc::new(Mutex::new(crate::engine::test_support::fixture(store)));
    let request = serde_json::from_str(r#"{"command":"meta"}"#).unwrap();
    let reply = execute(&engine, request, Owner::Daemon, None)
        .await
        .unwrap();
    let Payload::Json(reply) = reply else {
        panic!("expected a JSON control reply");
    };
    assert_eq!(reply["settings"]["proxy_mode"], "off");
    assert_eq!(
        reply["application_capture"]["snapshot"]["saved"]["mode"],
        "all"
    );
    assert!(reply["application_capture"]["snapshot"]["applied"].is_null());
    assert_eq!(reply["application_capture"]["status"], "unavailable");
    let previous: LegacyMeta = serde_json::from_value(reply.clone()).unwrap();
    assert!(previous.desktop_application_rules_document);
    assert_eq!(previous.view_revision, 0);
    assert_eq!(previous.settings.proxy_mode, ProxyMode::Off);
    assert!(previous.profiles.is_empty());
    assert_eq!(previous.geo.version, "fixture");
    assert!(!previous.running);
    assert!(!previous.version.is_empty());
    assert_eq!(previous.owner, Owner::Daemon);
    assert!(previous.executable.is_absolute());

    let mut reply = reply;
    reply.as_object_mut().unwrap().remove("application_capture");
    let restored: Meta = serde_json::from_value(reply).unwrap();
    assert!(restored.application_capture.is_none());
}

#[test]
fn rule_set_refresh_preserves_snapshot_and_bindings() {
    use crate::config::rule_sets::*;
    let dir = tempfile::tempdir().unwrap();
    let record = RuleSetImport {
        id: None,
        label: "docs".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Yaml,
        behavior: Behavior::Domain,
        preset: None,
    };
    let mut catalog = Catalog::default();
    let first = catalog
        .candidate(&record, b"payload: [example.test]", 0)
        .unwrap();
    first
        .install_snapshot(dir.path(), b"payload: [example.test]")
        .unwrap();
    catalog.select(first.clone(), 1).unwrap();
    catalog.bindings.insert(
        "active".into(),
        vec![Binding {
            set_id: first.id,
            target: "DIRECT".into(),
        }],
    );
    let stored = serde_json::to_vec(&catalog).unwrap();
    let refresh = RuleSetImport {
        id: Some(first.id),
        ..record
    };
    assert!(catalog.candidate(&refresh, b"rules: []", 1).is_err());
    assert!(
        catalog
            .candidate(&refresh, &vec![0; 8 * 1024 * 1024 + 1], 1)
            .is_err()
    );
    assert!(
        catalog
            .candidate(&refresh, b"payload: [changed.test]", 0)
            .is_err()
    );
    let next = catalog
        .candidate(&refresh, b"payload: [changed.test]", 1)
        .unwrap();
    assert_eq!(first.id, next.id);
    assert_ne!(first.snapshot_path(), next.snapshot_path());
    next.install_snapshot(dir.path(), b"payload: [changed.test]")
        .unwrap();
    assert_eq!(
        std::fs::read(dir.path().join(first.snapshot_path())).unwrap(),
        b"payload: [example.test]"
    );
    assert_eq!(stored, serde_json::to_vec(&catalog).unwrap());
}
#[test]
fn rule_set_references_include_inactive_profiles() {
    use crate::config::rule_sets::*;
    let id = RuleSetId(uuid::Uuid::new_v4());
    let mut catalog = Catalog::default();
    catalog.bindings.insert(
        "inactive".into(),
        vec![Binding {
            set_id: id,
            target: "REJECT".into(),
        }],
    );
    assert_eq!(catalog.references(id), vec!["inactive"]);
    assert!(catalog.remove(id).is_err());
}
