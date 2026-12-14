use super::*;

async fn rejected_reload(listener: tokio::net::TcpListener, recovered: bool) -> Vec<String> {
    use base64::Engine as _;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut payloads = Vec::new();
    for (method, status, body) in [
        ("GET", 200, r#"{"mode":"rule"}"#),
        ("PUT", 409, "{}"),
        ("PUT", 200, "{}"),
        (
            "GET",
            if recovered { 200 } else { 503 },
            r#"{"version":"fixture"}"#,
        ),
    ] {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(method), "{line}");
        let mut length = 0;
        loop {
            line.clear();
            socket.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        if length > 0 {
            let mut bytes = vec![0; length];
            socket.read_exact(&mut bytes).await.unwrap();
            let data: Value = serde_json::from_slice(&bytes).unwrap();
            let yaml = base64::engine::general_purpose::STANDARD
                .decode(data["payload"].as_str().unwrap())
                .unwrap();
            payloads.push(String::from_utf8(yaml).unwrap());
        }
        socket.get_mut().write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    }
    payloads
}

#[tokio::test]
#[ignore = "requires COR_RULE_SET_TEST_RESOURCES containing the pinned Meow binary"]
async fn rule_set_refresh_pinned_engine_commits_and_recovers() {
    let resources = PathBuf::from(std::env::var_os("COR_RULE_SET_TEST_RESOURCES").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.resources = resources;
    let profile = uuid::Uuid::new_v4().to_string();
    engine.profiles.push(Profile {
        age_secret_key: None,
        id: profile.clone(),
        name: "sample".into(),
        source: "".into(),
        updated: 0,
        usage: None,
        builtin: true,
    });
    let raw = "proxies: []\nrules: ['MATCH,DIRECT']\n";
    std::fs::write(store.profile_path(&profile).unwrap(), raw).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let draft = RuleSetImport {
        id: None,
        label: "Example".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        preset: None,
    };
    let bytes = b"example.test\n";
    let local = tmp.path().join("source.txt");
    std::fs::write(&local, bytes).unwrap();
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let id = Engine::acquire_rule_set(
        &shared,
        ControlCommand::RuleSetImport {
            draft: draft.clone(),
            file: Some(local.clone()),
            expected: 0,
        },
        None,
    )
    .await
    .unwrap()
    .id;
    std::fs::remove_file(local).unwrap();
    let mut engine = Arc::try_unwrap(shared).ok().unwrap().into_inner();
    assert_eq!(
        engine.rule_set_preview(id, false).await.unwrap()["excerpt"],
        "example.test\n"
    );
    let first = Catalog::load(&store.root)
        .unwrap()
        .find(id)
        .unwrap()
        .clone();
    engine
        .bind_rule_sets(
            &profile,
            vec![Binding {
                set_id: id,
                target: "DIRECT".into(),
            }],
            1,
        )
        .await
        .unwrap();
    let before = engine
        .profile_payload(raw, &engine.settings, &profile)
        .unwrap()
        .ordinary;
    assert!(before.contains(&format!("RULE-SET,peko-set-{},DIRECT", id.0)));
    assert!(engine.remove_rule_set(id, 2).await.is_err());
    let refresh = RuleSetImport {
        id: Some(id),
        ..draft
    };
    let blocked_bytes = b"write-blocked.test";
    let would_be = Catalog::load(&store.root)
        .unwrap()
        .candidate(&refresh, blocked_bytes, 2)
        .unwrap();
    let blocked_path = store.runtime().join(would_be.snapshot_path());
    std::fs::create_dir(&blocked_path).unwrap();
    assert!(
        engine
            .commit_rule_set(refresh.clone(), blocked_bytes, 2)
            .await
            .is_err()
    );
    std::fs::remove_dir(&blocked_path).unwrap();
    assert_eq!(Catalog::load(&store.root).unwrap().generation, 2);
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    let invalid = RuleSetImport {
        format: Format::Mrs,
        ..refresh.clone()
    };
    assert!(
        engine
            .commit_rule_set(invalid, &[0x28, 0xb5, 0x2f, 0xfd, 0], 2)
            .await
            .is_err()
    );
    assert_eq!(
        before,
        engine
            .profile_payload(raw, &engine.settings, &profile)
            .unwrap()
            .ordinary
    );
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    assert!(
        Engine::acquire_rule_set(&shared, ControlCommand::RuleSetRefresh { id }, None)
            .await
            .is_err()
    );
    let catalog = Catalog::load(&store.root).unwrap();
    assert_eq!(catalog.generation, 2);
    assert!(catalog.status[&id].last_error.is_some());
    assert!(catalog.status[&id].last_success_unix.is_some());
    let mut engine = shared.lock().await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.settings.active_profile = Some(profile.clone());
    engine.api = Api::new(&engine.settings).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let runtime_path = store.runtime().join("config.yaml");
    std::fs::write(&runtime_path, &before).unwrap();
    let mock = tokio::spawn(rejected_reload(listener, true));
    // An exited version probe represents an owned process handle without starting networking.
    let mut child = engine
        .validation_command()
        .unwrap()
        .arg("-v")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child.wait().await.unwrap();
    engine.child = Some(child);
    let error = engine
        .commit_rule_set(refresh.clone(), b"rejected.test", 2)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("409"), "{error:#}");
    let observed = tokio::time::timeout(Duration::from_secs(5), mock)
        .await
        .unwrap()
        .unwrap();
    let key = format!("peko-set-{}", id.0);
    let old = parse_managed_yaml(&before).unwrap();
    let rollback = parse_managed_yaml(&observed[1]).unwrap();
    assert_eq!(
        rollback["rule-providers"][&key],
        old["rule-providers"][&key]
    );
    assert_eq!(rollback["rules"], old["rules"]);
    assert_ne!(
        parse_managed_yaml(&observed[0]).unwrap()["rule-providers"][&key],
        old["rule-providers"][&key]
    );
    assert_eq!(std::fs::read_to_string(&runtime_path).unwrap(), before);
    assert_eq!(Catalog::load(&store.root).unwrap().generation, 2);
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    let rejected = catalog.candidate(&refresh, b"rejected.test", 2).unwrap();
    assert!(
        !store.runtime().join(rejected.snapshot_path()).exists(),
        "recovered candidate survived"
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.api = Api::new(&engine.settings).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let mock = tokio::spawn(rejected_reload(listener, false));
    let uncertain = catalog.candidate(&refresh, b"uncertain.test", 2).unwrap();
    let error = engine
        .commit_rule_set(refresh.clone(), b"uncertain.test", 2)
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<Recovery>(),
        Some(&Recovery::RuntimeFailed)
    );
    mock.await.unwrap();
    assert_eq!(
        uncertain.snapshot_bytes(&store.runtime()).unwrap(),
        b"uncertain.test"
    );
    engine.child = None;
    engine.private_rule_sets = Some(PrivateRuleSets::capture(&store).unwrap());
    let result = engine
        .commit_rule_set(refresh, b"next.example.test\n", 2)
        .await
        .unwrap();
    assert_eq!(result.id, id);
    assert!(result.last_error.is_none());
    assert!(result.pending_activation);
    assert!(engine.rule_set_list().await.unwrap().status[&id].pending_activation);
    assert_eq!(std::fs::read_to_string(&runtime_path).unwrap(), before);
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    // The ordinary startup path reads the newly selected revision into the next private snapshot.
    engine.private_rule_sets = Some(PrivateRuleSets::capture(&store).unwrap());
    assert!(!engine.rule_set_list().await.unwrap().status[&id].pending_activation);
    let generated = engine
        .profile_payload(raw, &engine.settings, &profile)
        .unwrap()
        .ordinary;
    let private = private_snapshot_payload(generated.as_bytes(), &store.runtime()).unwrap();
    assert_ne!(
        parse_managed_yaml(&private).unwrap()["rule-providers"][&key],
        old["rule-providers"][&key]
    );
    assert_eq!(
        engine.rule_set_preview(id, false).await.unwrap()["excerpt"],
        "next.example.test\n"
    );
    assert_ne!(
        before,
        engine
            .profile_payload(raw, &engine.settings, &profile)
            .unwrap()
            .ordinary
    );
    engine.bind_rule_sets(&profile, vec![], 3).await.unwrap();
    engine.remove_rule_set(id, 4).await.unwrap();
    assert!(Catalog::load(&store.root).unwrap().sets.is_empty());
    assert!(
        !engine
            .profile_payload(raw, &engine.settings, &profile)
            .unwrap()
            .ordinary
            .contains("peko-set-")
    );
}

#[test]
fn rule_set_refresh_rejects_foreign_destinations_even_on_unbound_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut catalog = Catalog::default();
    let bytes = b"example.test";
    let set = catalog
        .candidate(
            &RuleSetImport {
                id: None,
                label: "owned".into(),
                format: Format::Text,
                behavior: Behavior::Domain,
                source: RuleSetSource::LocalSnapshot,
                preset: None,
            },
            bytes,
            0,
        )
        .unwrap();
    set.install_snapshot(&store.runtime(), bytes).unwrap();
    let snapshot = store.runtime().join(set.snapshot_path());
    let alias = store.runtime().join("alias.txt");
    std::fs::hard_link(&snapshot, &alias).unwrap();
    catalog.select(set.clone(), 1).unwrap();
    let profile = "unbound";
    let paths = [
        snapshot.to_string_lossy().to_string(),
        String::from("alias.txt"),
        format!(
            "./rule-sets/./{}",
            snapshot.file_name().unwrap().to_str().unwrap()
        ),
    ];
    for path in paths {
        let raw =
            format!("proxies: []\nproxy-providers:\n  foreign: {{type: http, path: '{path}'}}");
        assert!(
            Engine::profile_payload_with_catalog(
                &store,
                &raw,
                &Settings::default(),
                profile,
                true,
                None,
                &catalog
            )
            .is_err(),
            "{raw}"
        );
    }
    let raw = format!(
        "proxies: []\nrule-providers:\n  foreign: {{type: inline, path: '{}', behavior: domain, payload: ['example.test']}}",
        set.snapshot_path()
    );
    assert!(
        Engine::profile_payload_with_catalog(
            &store,
            &raw,
            &Settings::default(),
            profile,
            true,
            None,
            &catalog
        )
        .is_ok()
    );
    catalog.bindings.insert(
        profile.into(),
        vec![Binding {
            set_id: set.id,
            target: "DIRECT".into(),
        }],
    );
    let yaml = "proxies: []\ndns: {enable: true, nameserver: [1.1.1.1], nameserver-policy: {first.test: 1.1.1.1, second.test: 8.8.8.8}}\nrule-providers:\n  '<<': {type: inline, behavior: domain, payload: ['example.test']}\nrules: ['RULE-SET,<<,DIRECT','MATCH,DIRECT']";
    let emitted = Engine::profile_payload_with_catalog(
        &store,
        yaml,
        &Settings {
            dns_override: false,
            ..Settings::default()
        },
        profile,
        true,
        None,
        &catalog,
    )
    .unwrap();
    let actual = parse_managed_yaml(&emitted).unwrap();
    let private = private_snapshot_payload(emitted.as_bytes(), &store.runtime()).unwrap();
    let private = parse_managed_yaml(&private).unwrap();
    assert_eq!(private["rule-providers"]["<<"]["type"], "inline");
    assert_eq!(private["rules"], actual["rules"]);
    let order: Vec<_> = private["dns"]["nameserver-policy"]
        .as_mapping()
        .unwrap()
        .keys()
        .map(|key| key.as_str().unwrap())
        .collect();
    assert_eq!(order, ["first.test", "second.test"]);
    assert_eq!(actual["rule-providers"]["<<"]["type"], "inline");
    assert_eq!(actual["rules"][0], "RULE-SET,<<,DIRECT");
    catalog
        .protect_paths(actual.as_mapping().unwrap(), &store.runtime(), profile)
        .unwrap();
}

#[tokio::test]
#[ignore = "requires COR_RULE_SET_TEST_RESOURCES containing the pinned Meow binary"]
async fn rule_set_refresh_cleanup_and_private_sibling_status() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.resources = PathBuf::from(std::env::var_os("COR_RULE_SET_TEST_RESOURCES").unwrap());
    let active = uuid::Uuid::new_v4().to_string();
    let fallback = uuid::Uuid::new_v4().to_string();
    for (id, builtin) in [(&active, false), (&fallback, true)] {
        engine.profiles.push(Profile {
            age_secret_key: None,
            id: id.clone(),
            name: id.clone(),
            source: String::new(),
            updated: 0,
            usage: None,
            builtin,
        });
        std::fs::write(
            store.profile_path(id).unwrap(),
            "proxies: []\nrules: ['MATCH,DIRECT']",
        )
        .unwrap();
    }
    store.save_settings(&engine.settings).unwrap();
    let draft = RuleSetImport {
        id: None,
        label: "one".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        preset: None,
    };
    let mut catalog = Catalog::default();
    let mut bindings = Vec::new();
    for bytes in [b"a.test", b"b.test"] {
        let set = catalog
            .candidate(&draft, bytes, catalog.generation)
            .unwrap();
        set.install_snapshot(&store.runtime(), bytes).unwrap();
        bindings.push(Binding {
            set_id: set.id,
            target: "DIRECT".into(),
        });
        catalog.select(set, 1).unwrap();
    }
    let a = bindings[0].set_id;
    let b = bindings[1].set_id;
    catalog.bindings.insert(active.clone(), bindings);
    atomic_write(
        &store.root.join("rule-sets.json"),
        &serde_json::to_vec(&catalog).unwrap(),
    )
    .unwrap();
    let update = RuleSetImport {
        id: Some(b),
        ..draft
    };
    let candidate = catalog
        .candidate(&update, b"new.test", catalog.generation)
        .unwrap();
    std::fs::write(store.profile_path(&active).unwrap(),"proxies: [{name: bad, type: unsupported-test-protocol}]\nstrict: true\nrules: ['MATCH,DIRECT']").unwrap();
    assert!(
        engine
            .commit_rule_set(update.clone(), b"new.test", catalog.generation)
            .await
            .is_err()
    );
    assert!(
        !store.runtime().join(candidate.snapshot_path()).exists(),
        "inactive candidate survived"
    );
    std::fs::write(
        store.profile_path(&active).unwrap(),
        "proxies: []\nrules: ['MATCH,DIRECT']",
    )
    .unwrap();
    engine.settings.rule_profiles.insert(
        active.clone(),
        Arc::new(crate::rule_manager::ProfileRules {
            enabled: [false; 5],
            custom: vec![],
            order: vec![],
        }),
    );
    engine.settings.active_profile = Some(active.clone());
    store.save_settings(&engine.settings).unwrap();
    engine.private_rule_sets = Some(PrivateRuleSets::capture(&store).unwrap());
    engine
        .commit_rule_set(update, b"new.test", catalog.generation)
        .await
        .unwrap();
    let list = engine.rule_set_list().await.unwrap();
    assert!(list.status[&b].pending_activation);
    assert!(
        !list.status[&a].pending_activation,
        "unchanged sibling marked pending"
    );
    let live = catalog.clone();
    engine.activate(fallback.clone()).await.unwrap();
    assert!(!engine.rule_set_list().await.unwrap().status[&b].pending_activation);
    assert!(
        engine
            .private_rule_sets
            .as_ref()
            .unwrap()
            .deferred
            .is_none()
    );
    // Recreate the deferred active owner to exercise the separate deletion/fallback transaction.
    engine.settings.active_profile = Some(active.clone());
    store.save_settings(&engine.settings).unwrap();
    engine.private_rule_sets.as_mut().unwrap().deferred = Some((active.clone(), live));
    engine.delete_profile(&active).await.unwrap();
    assert_eq!(engine.settings.active_profile, Some(fallback));
    assert!(!engine.rule_set_list().await.unwrap().status[&b].pending_activation);
    assert!(
        engine
            .private_rule_sets
            .as_ref()
            .unwrap()
            .deferred
            .is_none()
    );
}

#[tokio::test]
async fn rule_set_preview_reports_revision_of_the_installed_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let engine = super::super::test_support::fixture(store.clone());
    let mut catalog = Catalog::default();
    let draft = RuleSetImport {
        id: None,
        label: "Example".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        preset: None,
    };
    let bytes = b"example.test\n";
    let set = catalog
        .candidate(&draft, bytes, catalog.generation)
        .unwrap();
    set.install_snapshot(&store.runtime(), bytes).unwrap();
    catalog.select(set.clone(), 1).unwrap();
    atomic_write(
        &store.root.join("rule-sets.json"),
        &serde_json::to_vec(&catalog).unwrap(),
    )
    .unwrap();
    let legacy = engine.rule_set_preview(set.id, false).await.unwrap();
    assert!(legacy.get("revision").is_none());
    assert!(legacy.get("catalog_generation").is_none());

    let preview = engine.rule_set_preview(set.id, true).await.unwrap();
    assert_eq!(preview["revision"], json!(set.revision));
    assert_eq!(preview["catalog_generation"], catalog.generation);
    assert_eq!(preview["excerpt"], "example.test\n");
}

#[tokio::test]
async fn acquire_rule_set_releases_shared_lock_during_preparation_and_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    store.save_settings(&engine.settings).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let gate = Arc::new(std::sync::Mutex::new((entered_tx, release_rx)));
    engine.test_desktop = Some(super::super::test_support::DesktopController {
        qualified: true,
        running: Some(false),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: Some(Arc::new(move |_| {
            let (entered_tx, release_rx) = &*gate.lock().unwrap();
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            Ok(())
        })),
    });
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let local = tmp.path().join("source.txt");
    std::fs::write(&local, b"example.test\n").unwrap();
    let draft = RuleSetImport {
        id: None,
        label: "Example".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        preset: None,
    };
    let shared_for_task = Arc::clone(&shared);
    let mut task = tokio::spawn(async move {
        Engine::acquire_rule_set(
            &shared_for_task,
            ControlCommand::RuleSetImport {
                draft,
                file: Some(local),
                expected: 0,
            },
            None,
        )
        .await
    });
    let wait_entered = tokio::task::spawn_blocking(move || entered_rx.recv());
    tokio::pin!(wait_entered);
    tokio::select! {
        res = &mut wait_entered => {
            res.unwrap().unwrap();
        }
        outcome = &mut task => {
            panic!("acquire_rule_set exited before validation: {:?}", outcome);
        }
    }
    {
        let guard = shared
            .try_lock()
            .expect("shared engine lock must be released during rule-set validation");
        assert!(guard.rule_set_list().await.unwrap().sets.is_empty());
    }
    release_tx.send(()).unwrap();
    let status = task.await.unwrap().unwrap();
    assert_eq!(Catalog::load(&store.root).unwrap().generation, 1);
    assert!(Catalog::load(&store.root).unwrap().find(status.id).is_ok());
}

#[tokio::test]
async fn acquire_rule_set_rejects_stale_generation_after_unlocked_validation_and_cleans_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    store.save_settings(&engine.settings).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let gate = Arc::new(std::sync::Mutex::new((entered_tx, release_rx)));
    engine.test_desktop = Some(super::super::test_support::DesktopController {
        qualified: true,
        running: Some(false),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: Some(Arc::new(move |_| {
            let (entered_tx, release_rx) = &*gate.lock().unwrap();
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            Ok(())
        })),
    });
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let local = tmp.path().join("source.txt");
    std::fs::write(&local, b"stale-check.test\n").unwrap();
    let draft = RuleSetImport {
        id: None,
        label: "Stale".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        preset: None,
    };
    let shared_for_task = Arc::clone(&shared);
    let mut task = tokio::spawn(async move {
        Engine::acquire_rule_set(
            &shared_for_task,
            ControlCommand::RuleSetImport {
                draft,
                file: Some(local),
                expected: 0,
            },
            None,
        )
        .await
    });
    let wait_entered = tokio::task::spawn_blocking(move || entered_rx.recv());
    tokio::pin!(wait_entered);
    tokio::select! {
        res = &mut wait_entered => {
            res.unwrap().unwrap();
        }
        outcome = &mut task => {
            panic!("acquire_rule_set exited before validation: {:?}", outcome);
        }
    }
    {
        let _guard = shared.try_lock().unwrap();
        let mut advanced = Catalog::load(&store.root).unwrap();
        advanced.advance().unwrap();
        atomic_write(
            &store.root.join("rule-sets.json"),
            &serde_json::to_vec_pretty(&advanced).unwrap(),
        )
        .unwrap();
    }
    release_tx.send(()).unwrap();
    assert!(task.await.unwrap().is_err());
    let cache_dir = cache_directory(&store.runtime()).unwrap();
    let entries: Vec<_> = std::fs::read_dir(cache_dir).unwrap().collect();
    assert!(entries.is_empty(), "orphaned snapshot was not cleaned up");
}

async fn spawn_mock_release_server(
    assets: Vec<(String, Vec<u8>, Option<String>)>,
    max_requests: usize,
) -> (
    String,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let asset_downloads = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asset_downloads);
    let release_body = serde_json::json!({
        "assets": assets.iter().map(|(name, bytes, override_digest)| {
            let digest = override_digest.clone().unwrap_or_else(|| {
                format!("sha256:{}", crate::file_hash::hex(Sha256::digest(bytes)))
            });
            serde_json::json!({
                "name": name,
                "size": bytes.len(),
                "digest": digest,
                "browser_download_url": format!("{base_url}/assets/{name}"),
            })
        }).collect::<Vec<_>>()
    })
    .to_string();
    let release_url = format!("{base_url}/release");
    let task = tokio::spawn(async move {
        for _ in 0..max_requests {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut buf = [0u8; 1024];
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            let first_line = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            if path == "/release" {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{release_body}",
                    release_body.len()
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
            } else if let Some(name) = path.strip_prefix("/assets/")
                && let Some((_, bytes, _)) = assets.iter().find(|(n, _, _)| n == name)
            {
                counter.fetch_add(1, Ordering::SeqCst);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(bytes).await.unwrap();
            } else {
                socket
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
            }
        }
    });
    (release_url, asset_downloads, task)
}

#[tokio::test]
async fn import_rule_set_presets_verifies_sha256_and_skips_unchanged_snapshots() {
    use std::sync::atomic::Ordering;

    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.test_desktop = Some(super::super::test_support::DesktopController {
        qualified: true,
        running: Some(false),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: None,
    });
    store.save_settings(&engine.settings).unwrap();
    let shared = Arc::new(tokio::sync::Mutex::new(engine));

    let ai_bytes = b"openai.com\n".to_vec();
    let cn_bytes = b"baidu.com\n".to_vec();
    let (release_url, downloads, server) = spawn_mock_release_server(
        vec![
            ("ai.list".into(), ai_bytes.clone(), None),
            ("cn.list".into(), cn_bytes.clone(), None),
        ],
        10,
    )
    .await;

    let first = Engine::import_rule_set_presets_with(
        &shared,
        vec!["dustinwin/ai".into(), "cn".into(), "ai".into()],
        Format::Text,
        0,
        &release_url,
        true,
        None,
    )
    .await
    .unwrap();
    assert_eq!(first.imported.len(), 2);
    assert!(first.reused.is_empty());
    assert_eq!(downloads.load(Ordering::SeqCst), 2);

    let second = Engine::import_rule_set_presets_with(
        &shared,
        vec!["ai".into(), "cn".into()],
        Format::Text,
        2,
        &release_url,
        true,
        None,
    )
    .await
    .unwrap();
    assert!(second.imported.is_empty());
    assert_eq!(second.reused.len(), 2);
    assert_eq!(second.skipped_unchanged, 2);
    assert_eq!(
        downloads.load(Ordering::SeqCst),
        2,
        "unchanged preset SHA256 must skip downloading assets"
    );
    server.abort();

    // Tampered SHA256 must be rejected atomically without leaving orphaned snapshots.
    let (bad_url, _, bad_server) = spawn_mock_release_server(
        vec![(
            "gfw.list".into(),
            b"google.com\n".to_vec(),
            Some(format!("sha256:{}", "0".repeat(64))),
        )],
        4,
    )
    .await;
    let err = Engine::import_rule_set_presets_with(
        &shared,
        vec!["gfw".into()],
        Format::Text,
        2,
        &bad_url,
        true,
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("SHA256"), "{err:#}");
    bad_server.abort();
    assert_eq!(Catalog::load(&store.root).unwrap().sets.len(), 2);
}

#[tokio::test]
async fn apply_rule_set_scheme_merges_bindings_atomically_and_rolls_back_on_bad_target() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.test_desktop = Some(super::super::test_support::DesktopController {
        qualified: true,
        running: Some(false),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: None,
    });
    let profile = uuid::Uuid::new_v4().to_string();
    engine.profiles.push(Profile {
        age_secret_key: None,
        id: profile.clone(),
        name: "Main".into(),
        source: String::new(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    std::fs::write(
        store.profile_path(&profile).unwrap(),
        "proxies:\n  - {name: ProxyNode, type: direct}\nproxy-groups:\n  - {name: Select, type: select, proxies: [ProxyNode, DIRECT]}\nrules:\n  - MATCH,Select\n",
    )
    .unwrap();
    engine.settings.active_profile = Some(profile.clone());
    store.save_settings(&engine.settings).unwrap();

    // Add one pre-existing custom binding that must survive scheme application.
    let custom_draft = RuleSetImport {
        id: None,
        label: "Custom".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
        preset: None,
    };
    let custom_bytes = b"custom.example.test\n";
    let custom_status = engine
        .commit_rule_set(custom_draft, custom_bytes, 0)
        .await
        .unwrap();
    engine
        .bind_rule_sets(
            &profile,
            vec![Binding {
                set_id: custom_status.id,
                target: "DIRECT".into(),
            }],
            1,
        )
        .await
        .unwrap();
    let shared = Arc::new(tokio::sync::Mutex::new(engine));

    let scheme_assets = vec![
        ("private.list".into(), b"localhost\n".to_vec(), None),
        ("cn-lite.list".into(), b"qq.com\n".to_vec(), None),
        ("proxy.list".into(), b"github.com\n".to_vec(), None),
        ("privateip.list".into(), b"127.0.0.0/8\n".to_vec(), None),
        ("cnip.list".into(), b"1.2.4.0/24\n".to_vec(), None),
    ];
    let (release_url, _, server) = spawn_mock_release_server(scheme_assets, 20).await;

    // Invalid target policy must roll back without storing scheme sets.
    let err = Engine::apply_rule_set_scheme_with(
        &shared,
        "dustinwin-light".into(),
        profile.clone(),
        "MissingPolicy".into(),
        None,
        None,
        Format::Text,
        2,
        &release_url,
        true,
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("MissingPolicy"), "{err:#}");
    assert_eq!(Catalog::load(&store.root).unwrap().sets.len(), 1);

    // Valid target commits all 5 scheme sets + binds them after the existing custom binding.
    let applied = Engine::apply_rule_set_scheme_with(
        &shared,
        "dustinwin-light".into(),
        profile.clone(),
        "Select".into(),
        None,
        None,
        Format::Text,
        2,
        &release_url,
        true,
        None,
    )
    .await
    .unwrap();
    server.abort();
    assert_eq!(applied.imported.len(), 5);
    let catalog = Catalog::load(&store.root).unwrap();
    let bindings = catalog.view(&profile).bindings;
    assert_eq!(bindings.len(), 6);
    assert_eq!(bindings[0].set_id, custom_status.id);
    assert_eq!(bindings[0].target, "DIRECT");
    assert_eq!(bindings[1].target, "DIRECT"); // private
    assert_eq!(bindings[2].target, "DIRECT"); // cn-lite
    assert_eq!(bindings[3].target, "Select"); // proxy
    assert_eq!(bindings[4].target, "DIRECT"); // privateip
    assert_eq!(bindings[5].target, "DIRECT"); // cnip
}

#[tokio::test]
async fn refresh_all_rule_sets_skips_unchanged_and_preserves_failed_snapshots() {
    use std::sync::atomic::Ordering;

    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.test_desktop = Some(super::super::test_support::DesktopController {
        qualified: true,
        running: Some(false),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: None,
    });
    store.save_settings(&engine.settings).unwrap();
    let shared = Arc::new(tokio::sync::Mutex::new(engine));

    let ai_v1 = b"openai.com\n".to_vec();
    let cn_v1 = b"baidu.com\n".to_vec();
    let (release_v1, _, server_v1) = spawn_mock_release_server(
        vec![
            ("ai.list".into(), ai_v1.clone(), None),
            ("cn.list".into(), cn_v1.clone(), None),
        ],
        10,
    )
    .await;
    Engine::import_rule_set_presets_with(
        &shared,
        vec!["ai".into(), "cn".into()],
        Format::Text,
        0,
        &release_v1,
        true,
        None,
    )
    .await
    .unwrap();
    server_v1.abort();

    // Add a failing HTTPS set pointing to an unreachable local listener.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let failing_id = {
        let mut engine = shared.lock().await;
        let draft = RuleSetImport {
            id: None,
            label: "Failing".into(),
            source: RuleSetSource::Https(
                reqwest::Url::parse(&format!("https://{dead_addr}/rules.txt")).unwrap(),
            ),
            format: Format::Text,
            behavior: Behavior::Domain,
            preset: None,
        };
        engine
            .commit_rule_set(draft, b"kept.test\n", 2)
            .await
            .unwrap()
            .id
    };

    // In v2, ai is unchanged and cn has updated content.
    let cn_v2 = b"baidu.com\nqq.com\n".to_vec();
    let (release_v2, downloads_v2, server_v2) = spawn_mock_release_server(
        vec![
            ("ai.list".into(), ai_v1.clone(), None),
            ("cn.list".into(), cn_v2.clone(), None),
        ],
        10,
    )
    .await;
    let summary = Engine::refresh_all_rule_sets_with(&shared, &release_v2, true, None)
        .await
        .unwrap();
    server_v2.abort();

    assert_eq!(summary.updated, 1);
    assert_eq!(summary.unchanged, 1);
    assert_eq!(summary.failed.len(), 1);
    assert_eq!(summary.failed[0].id, failing_id);
    assert_eq!(
        downloads_v2.load(Ordering::SeqCst),
        1,
        "only the changed asset should be downloaded"
    );

    let catalog = Catalog::load(&store.root).unwrap();
    let cn_set = catalog
        .find_by_preset(&crate::config::rule_set_presets::preset_tag(
            "cn",
            Format::Text,
        ))
        .unwrap();
    assert_eq!(cn_set.snapshot_bytes(&store.runtime()).unwrap(), cn_v2);
    let failing_set = catalog.find(failing_id).unwrap();
    assert_eq!(
        failing_set.snapshot_bytes(&store.runtime()).unwrap(),
        b"kept.test\n"
    );
    assert!(catalog.status[&failing_id].last_error.is_some());
}

#[tokio::test]
async fn set_fake_ip_filter_preset_verifies_sha256_reuses_matching_snapshot_and_disables_cleanly() {
    use std::sync::atomic::Ordering;

    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.test_desktop = Some(super::super::test_support::DesktopController {
        qualified: true,
        running: Some(false),
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: None,
    });
    engine.settings.dns_override = true;
    engine.settings.fake_ip = true;
    store.save_settings(&engine.settings).unwrap();

    let mut invalid_settings = engine.settings.clone();
    invalid_settings.fake_ip_filter_preset = FakeIpFilterPreset::DustinWin;
    assert!(engine.save_settings(invalid_settings).await.is_err());
    let mut invalid_geo = engine.settings.clone();
    invalid_geo.geo_source = peko_client_core::geodata::GeoSource::DustinWinAll;
    assert!(engine.save_settings(invalid_geo).await.is_err());

    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let v1 = b"fakeip-mrs-v1".to_vec();
    let (release_v1, downloads_v1, server_v1) =
        spawn_mock_release_server(vec![("fakeip-filter.mrs".into(), v1.clone(), None)], 10).await;

    Engine::set_fake_ip_filter_preset_with(
        &shared,
        FakeIpFilterPreset::DustinWin,
        &release_v1,
        true,
        None,
    )
    .await
    .unwrap();
    assert_eq!(downloads_v1.load(Ordering::SeqCst), 1);
    let preset_file = fake_ip_preset_path(&store.runtime(), FakeIpFilterPreset::DustinWin).unwrap();
    let sha_file =
        fake_ip_preset_sha256_path(&store.runtime(), FakeIpFilterPreset::DustinWin).unwrap();
    assert_eq!(std::fs::read(&preset_file).unwrap(), v1);
    assert_eq!(
        std::fs::read_to_string(&sha_file).unwrap().trim(),
        peko_client_core::file_hash::hex(sha256_bytes(&v1))
    );
    assert_eq!(
        shared.lock().await.settings.fake_ip_filter_preset,
        FakeIpFilterPreset::DustinWin
    );

    // Switching off then back on with unchanged remote digest skips downloading.
    Engine::set_fake_ip_filter_preset_with(
        &shared,
        FakeIpFilterPreset::None,
        &release_v1,
        true,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        shared.lock().await.settings.fake_ip_filter_preset,
        FakeIpFilterPreset::None
    );

    Engine::set_fake_ip_filter_preset_with(
        &shared,
        FakeIpFilterPreset::DustinWin,
        &release_v1,
        true,
        None,
    )
    .await
    .unwrap();
    assert_eq!(downloads_v1.load(Ordering::SeqCst), 1);
    server_v1.abort();

    // refresh_all updates outdated Fake-IP preset snapshot atomically.
    let v2 = b"fakeip-mrs-v2".to_vec();
    let (release_v2, downloads_v2, server_v2) =
        spawn_mock_release_server(vec![("fakeip-filter.mrs".into(), v2.clone(), None)], 10).await;
    Engine::refresh_all_rule_sets_with(&shared, &release_v2, true, None)
        .await
        .unwrap();
    server_v2.abort();
    assert_eq!(downloads_v2.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(&preset_file).unwrap(), v2);
    assert_eq!(
        std::fs::read_to_string(&sha_file).unwrap().trim(),
        peko_client_core::file_hash::hex(sha256_bytes(&v2))
    );
}
