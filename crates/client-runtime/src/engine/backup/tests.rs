use super::super::*;
use crate::config::backup::{PortableProfile, PortableSettings, PortableSnapshot, RestoreScope};
use base64::Engine as _;
use std::collections::BTreeMap;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

#[cfg(unix)]
#[test]
fn remote_backup_staging_directory_is_private_at_creation() {
    use std::os::unix::fs::PermissionsExt;

    let directory = super::backup_transfer_directory(crate::config::Language::English).unwrap();
    let permissions = std::fs::metadata(directory.path()).unwrap().permissions();
    assert_eq!(permissions.mode() & 0o077, 0);
}

#[tokio::test]
async fn remote_backup_download_enters_preview_and_a_late_download_cannot_replace_it() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let engine = test_support::fixture(store.clone());
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let snapshot = PortableSnapshot {
        profiles: Vec::new(),
        settings: None,
        global_override: None,
    };
    let mut bytes = std::io::Cursor::new(Vec::new());
    crate::config::backup::write_zip(&mut bytes, &snapshot).unwrap();
    let bytes = bytes.into_inner();
    let earlier = bytes.clone();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let (release, blocked) = tokio::sync::oneshot::channel();
    let earlier_owner = shared.clone();
    let slow_download = tokio::spawn(async move {
        Engine::preview_remote_backup_from(
            &earlier_owner,
            RestoreScope::ProfilesOnly,
            None,
            move || async move {
                started.send(()).unwrap();
                blocked.await.unwrap();
                Ok(earlier)
            },
        )
        .await
    });
    waiting.await.unwrap();
    let preview = Engine::preview_remote_backup_from(
        &shared,
        RestoreScope::ProfilesOnly,
        None,
        move || async move { Ok(bytes) },
    )
    .await
    .unwrap();
    assert_eq!(preview.profiles_to_add, 0);
    assert!(!store.root.join("settings.json").exists());
    assert!(!store.root.join("profiles.json").exists());
    release.send(()).unwrap();
    assert!(slow_download.await.unwrap().is_err());
    let mut engine = shared.lock().await;
    engine
        .apply_restore(preview.ticket, preview.base_revision)
        .await
        .unwrap();
    assert!(!crate::profile_transaction::pending(&store.root).unwrap());
}

#[tokio::test]
async fn remote_backup_preview_expires_when_controller_port_changes_during_download() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let engine = test_support::fixture(store.clone());
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let snapshot = PortableSnapshot {
        profiles: Vec::new(),
        settings: None,
        global_override: None,
    };
    let mut bytes = std::io::Cursor::new(Vec::new());
    crate::config::backup::write_zip(&mut bytes, &snapshot).unwrap();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let (release, blocked) = tokio::sync::oneshot::channel();
    let owner = shared.clone();
    let preview = tokio::spawn(async move {
        Engine::preview_remote_backup_from(
            &owner,
            RestoreScope::ProfilesOnly,
            None,
            move || async move {
                started.send(()).unwrap();
                blocked.await.unwrap();
                Ok(bytes.into_inner())
            },
        )
        .await
    });
    waiting.await.unwrap();
    {
        let mut engine = shared.lock().await;
        // Starting the owner can reserve a new controller port and bump only the revision.
        engine.settings.controller_port += 1;
        engine.view_revision = engine.view_revision.wrapping_add(1);
    }
    release.send(()).unwrap();
    assert!(preview.await.unwrap().is_err());
    assert!(shared.lock().await.restore.pending.is_none());
    assert!(!store.root.join("settings.json").exists());
}

#[tokio::test]
async fn remote_backup_preview_expires_when_the_owner_edits_the_subscription_age_key() {
    use age::secrecy::ExposeSecret;

    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let mut engine = test_support::fixture(store.clone());
    let id = Uuid::new_v4().to_string();
    let name = "Encrypted subscription";
    let source = "https://example.test/profile";
    engine.profiles.push(Profile {
        age_secret_key: None,
        id: id.clone(),
        name: name.into(),
        source: source.into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    store.save_profiles(&engine.profiles).unwrap();
    let owner = Arc::new(tokio::sync::Mutex::new(engine));
    let mut bytes = std::io::Cursor::new(Vec::new());
    crate::config::backup::write_zip(
        &mut bytes,
        &PortableSnapshot {
            profiles: Vec::new(),
            settings: None,
            global_override: None,
        },
    )
    .unwrap();
    let identity = age::x25519::Identity::generate().to_string();
    let key = AgeSecretKey::parse(identity.expose_secret()).unwrap();

    let error =
        Engine::preview_remote_backup_from(&owner, RestoreScope::ProfilesOnly, None, || async {
            owner
                .lock()
                .await
                .edit_profile_with_age(&id, name, source, AgeKeyUpdate::Set(key))?;
            Ok(bytes.into_inner())
        })
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), super::expired().to_string());
    assert!(owner.lock().await.restore.pending.is_none());
    assert!(store.profiles().unwrap()[0].age_secret_key.is_some());
}

#[tokio::test]
async fn remote_backup_download_is_cancelled_when_updates_are_stopped() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let shared = Arc::new(tokio::sync::Mutex::new(test_support::fixture(
        store.clone(),
    )));
    let (started, waiting) = tokio::sync::oneshot::channel();
    let owner = shared.clone();
    let preview = tokio::spawn(async move {
        Engine::preview_remote_backup_from(
            &owner,
            RestoreScope::ProfilesOnly,
            None,
            move || async move {
                started.send(()).unwrap();
                std::future::pending().await
            },
        )
        .await
    });
    waiting.await.unwrap();
    shared.lock().await.cancel_pending_updates();
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), preview)
        .await
        .expect("stopping updates must cancel an ongoing backup download")
        .unwrap();
    assert!(result.is_err());
    assert!(shared.lock().await.restore.pending.is_none());
    assert!(!store.root.join("settings.json").exists());
}

#[tokio::test]
async fn remote_backup_does_not_start_an_upload_after_cancellation_during_archive_preparation() {
    use crate::config::Language;
    use tokio::sync::watch;

    let owner = watch::Sender::<()>::default();
    let (_connection, disconnected) = watch::channel(false);
    let mut cancellation = owner.subscribe();
    owner.send_replace(());
    let result: anyhow::Result<()> = super::await_backup_transfer(
        Language::English,
        &mut cancellation,
        &mut Some(disconnected),
        async { panic!("the upload request was polled after cancellation") },
    )
    .await;
    assert_eq!(
        result.unwrap_err().to_string(),
        "Remote backup transfer cancelled"
    );

    let (connection, disconnected) = watch::channel(false);
    let mut cancellation = owner.subscribe();
    connection.send_replace(true);
    let result: anyhow::Result<()> = super::await_backup_transfer(
        Language::English,
        &mut cancellation,
        &mut Some(disconnected),
        async { panic!("the upload request was polled after the owner client disconnected") },
    )
    .await;
    assert_eq!(
        result.unwrap_err().to_string(),
        "Remote backup transfer cancelled"
    );
}

#[tokio::test]
#[ignore = "requires PEKO_BACKUP_TEST_RESOURCES containing the pinned Meow binary"]
async fn backup_restore_expires_when_an_inactive_local_provider_changes() {
    use crate::config::rule_sets::{
        Behavior, Binding, Catalog, Format, RuleSet, RuleSetId, RuleSetSource,
    };

    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let mut engine = test_support::fixture(store.clone());
    engine.resources = std::env::var_os("PEKO_BACKUP_TEST_RESOURCES")
        .unwrap()
        .into();
    let id = uuid::Uuid::new_v4().to_string();
    let source = store.profile_path(&id).unwrap();
    let provider = store.runtime().join("backup-local.yaml");
    let original = b"payload: ['DOMAIN,before.example.test']\n";
    let managed = RuleSet {
        id: RuleSetId(Uuid::new_v4()),
        label: "managed fixture".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Yaml,
        behavior: Behavior::Classical,
        revision: Some(Sha256::digest(original).into()),
        preset: None,
    };
    let managed_path = store.runtime().join(managed.snapshot_path());
    managed
        .install_snapshot(&store.runtime(), original)
        .unwrap();
    let catalog = Catalog {
        bindings: BTreeMap::from([(
            id.clone(),
            vec![Binding {
                set_id: managed.id,
                target: "DIRECT".into(),
            }],
        )]),
        sets: vec![managed],
        ..Catalog::default()
    };
    std::fs::write(
        store.root.join("rule-sets.json"),
        serde_json::to_vec(&catalog).unwrap(),
    )
    .unwrap();
    let snapshot = PortableSnapshot {
        profiles: vec![PortableProfile {
            profile_id: id,
            name: "inactive archive subscription".into(),
            remote_url: None,
            source_yaml: concat!(
                "proxies: []\n",
                "rule-providers:\n",
                "  local: {type: file, path: backup-local.yaml, behavior: classical}\n",
                "rules: ['RULE-SET,local,DIRECT','MATCH,DIRECT']\n",
            )
            .into(),
            rules: None,
        }],
        settings: None,
        global_override: None,
    };
    for (changed, replacement) in [
        (&provider, Some("payload: ['DOMAIN,after.example.test']\n")),
        (&provider, None),
        (
            &managed_path,
            Some("payload: ['DOMAIN,after.example.test']\n"),
        ),
        (&managed_path, None),
    ] {
        std::fs::write(&provider, original).unwrap();
        std::fs::write(&managed_path, original).unwrap();
        let preview = engine
            .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
            .await
            .unwrap();
        if let Some(text) = replacement {
            std::fs::write(changed, text).unwrap();
        } else {
            std::fs::remove_file(changed).unwrap();
        }
        assert!(
            engine
                .apply_restore(preview.ticket, preview.base_revision)
                .await
                .is_err()
        );
        assert!(store.profiles().unwrap().is_empty());
        assert!(!source.exists());
        assert!(!crate::profile_transaction::pending(&store.root).unwrap());
    }
}

#[tokio::test]
#[ignore = "requires PEKO_BACKUP_TEST_RESOURCES containing the pinned Meow binary"]
async fn backup_restore_binds_an_existing_inactive_provider_affected_by_portable_settings() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let mut engine = test_support::fixture(store.clone());
    engine.resources = std::env::var_os("PEKO_BACKUP_TEST_RESOURCES")
        .unwrap()
        .into();
    let id = Uuid::new_v4().to_string();
    let source = store.profile_path(&id).unwrap();
    let profile = concat!(
        "proxies: []\n",
        "rule-providers:\n",
        "  local: {type: file, path: local.yaml, behavior: classical}\n",
        "rules: ['RULE-SET,local,DIRECT','MATCH,DIRECT']\n",
    );
    std::fs::write(&source, profile).unwrap();
    engine.profiles.push(Profile {
        age_secret_key: None,
        id,
        name: "existing inactive subscription".into(),
        source: String::new(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    store.save_profiles(&engine.profiles).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let provider = store.runtime().join("local.yaml");
    std::fs::write(&provider, "payload: ['DOMAIN,before.example.test']\n").unwrap();
    let mut portable_settings = PortableSettings::from(&engine.settings);
    portable_settings.ipv6 = !portable_settings.ipv6;
    let snapshot = PortableSnapshot {
        profiles: Vec::new(),
        settings: Some(portable_settings),
        global_override: None,
    };
    let preview = engine
        .prepare_restore(snapshot, RestoreScope::PortableSettingsAndProfiles)
        .await
        .unwrap();
    assert_eq!(
        (preview.profiles_to_add, preview.profiles_to_update),
        (0, 0)
    );
    let settings_before = std::fs::read(store.root.join("settings.json")).unwrap();
    std::fs::remove_file(provider).unwrap();
    let failure = engine
        .apply_restore(preview.ticket, preview.base_revision)
        .await
        .unwrap_err();
    assert_eq!(
        failure.to_string(),
        crate::messages::backup_expired(crate::config::Language::SimplifiedChinese)
    );
    assert_eq!(
        std::fs::read(store.root.join("settings.json")).unwrap(),
        settings_before
    );
    assert_eq!(std::fs::read_to_string(source).unwrap(), profile);
    assert!(!crate::profile_transaction::pending(&store.root).unwrap());
}

#[tokio::test]
#[ignore = "requires PEKO_BACKUP_TEST_RESOURCES containing the pinned Meow binary"]
async fn backup_restore_replays_compatible_live_choices_and_reports_failed_rollback() {
    const ORIGINAL: &str = "proxies: []
profile: {store-selected: false}
proxy-groups:
  - {name: Keep, type: select, proxies: [DIRECT, REJECT]}
  - {name: Dwindles, type: select, proxies: [DIRECT, PASS]}
rules: ['MATCH,Keep']
";
    for (fail_health, fail_replay) in [(false, false), (true, false), (true, true)] {
        let store_dir = tempfile::tempdir().unwrap();
        let store = Store::at(store_dir.path().join("state")).unwrap();
        let mut engine = test_support::fixture(store.clone());
        engine.resources = std::env::var_os("PEKO_BACKUP_TEST_RESOURCES")
            .unwrap()
            .into();
        let id = Uuid::new_v4().to_string();
        engine.settings.active_profile = Some(id.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        engine.settings.controller_port = listener.local_addr().unwrap().port();
        engine.api = Api::new(&engine.settings).unwrap();
        engine.profiles.push(Profile {
            age_secret_key: None,
            id: id.clone(),
            name: "test subscription".into(),
            source: "".into(),
            updated: 0,
            usage: None,
            builtin: false,
        });
        let source = store.profile_path(&id).unwrap();
        std::fs::write(&source, ORIGINAL).unwrap();
        store.save_profiles(&engine.profiles).unwrap();
        store.save_settings(&engine.settings).unwrap();
        let runtime = engine
            .profile_payload(ORIGINAL, &engine.settings, &id)
            .unwrap()
            .ordinary;
        std::fs::write(store.runtime().join("config.yaml"), runtime).unwrap();
        let mut child = engine
            .validation_command()
            .unwrap()
            .arg("-v")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(child.wait().await.unwrap().success());
        engine.child = Some(child);
        let mut snapshot = engine.portable_snapshot().unwrap();
        snapshot.profiles[0].source_yaml = ORIGINAL.replace("[DIRECT, PASS]", "[DIRECT, REJECT]");
        let preview = engine
            .prepare_restore(snapshot, RestoreScope::ProfilesOnly)
            .await
            .unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let controller = tokio::spawn(reloading_selectors(
            listener,
            calls.clone(),
            fail_health,
            fail_replay,
        ));
        let result = engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await;
        controller.abort();
        let _ = controller.await;
        let choices = calls.lock().unwrap().clone();
        if fail_health {
            let expected = if fail_replay {
                Recovery::RuntimeFailed
            } else {
                Recovery::Restored
            };
            assert_eq!(
                result.unwrap_err().downcast_ref::<Recovery>(),
                Some(&expected)
            );
            assert_eq!(std::fs::read_to_string(&source).unwrap(), ORIGINAL);
            assert!(choices.contains(&("Keep".into(), "REJECT".into())));
            assert!(choices.contains(&("Dwindles".into(), "PASS".into())));
        } else {
            result.unwrap();
            assert_ne!(std::fs::read_to_string(&source).unwrap(), ORIGINAL);
            assert_eq!(choices, [("Keep".into(), "REJECT".into())]);
        }
    }
}

async fn reloading_selectors(
    listener: tokio::net::TcpListener,
    choices: Arc<Mutex<Vec<(String, String)>>>,
    fail_health: bool,
    fail_replay: bool,
) {
    let mut loaded = false;
    let mut candidate = false;
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let (line, request) = controller_request(&mut socket).await;
        let (status, body) = if line.starts_with("GET /configs ") {
            (200, json!({"mode":"rule","tun":{"enable":false}}))
        } else if line.starts_with("GET /proxies ") {
            (
                200,
                json!({"proxies":{
                    "Keep":{"type":"Selector","all":["DIRECT","REJECT"],"now":if loaded {"DIRECT"} else {"REJECT"}},
                    "Dwindles":{"type":"Selector","all":["DIRECT",if candidate {"REJECT"} else {"PASS"}],"now":if loaded {"DIRECT"} else {"PASS"}},
                }}),
            )
        } else if line.starts_with("PUT /configs?") {
            let yaml = base64::engine::general_purpose::STANDARD
                .decode(request["payload"].as_str().unwrap())
                .unwrap();
            let parsed: Value = yaml_serde::from_slice(&yaml).unwrap();
            loaded = true;
            candidate = parsed["proxy-groups"][1]["proxies"][1] == "REJECT";
            (204, Value::Null)
        } else if line.starts_with("GET /version ") {
            if candidate && fail_health {
                (
                    503,
                    json!({"message":"injected candidate health check failure"}),
                )
            } else {
                (200, json!({"version":"fixture"}))
            }
        } else if let Some(group) = line.strip_prefix("PUT /proxies/") {
            let group = group.split_whitespace().next().unwrap();
            choices
                .lock()
                .unwrap()
                .push((group.into(), request["name"].as_str().unwrap().into()));
            if !candidate && fail_replay && group == "Dwindles" {
                (503, json!({"message":"injected replay failure"}))
            } else {
                (204, Value::Null)
            }
        } else {
            panic!("unexpected controller request");
        };
        let body = if status == 204 {
            String::new()
        } else {
            body.to_string()
        };
        controller_response(socket.get_mut(), status, &body).await;
    }
}

#[tokio::test]
#[ignore = "requires PEKO_BACKUP_TEST_RESOURCES containing the pinned Meow binary"]
async fn restore_preview_and_commit_preserve_old_state_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let mut engine = test_support::fixture(store.clone());
    engine.resources = std::env::var_os("PEKO_BACKUP_TEST_RESOURCES")
        .unwrap()
        .into();
    let old_id = uuid::Uuid::new_v4().to_string();
    let new_id = uuid::Uuid::new_v4().to_string();
    engine.settings.active_profile = Some(old_id.clone());
    let old = "proxies: []\nrules: ['MATCH,DIRECT']\n";
    let restored = "proxies: []\nrules: ['DOMAIN,backup.example.test,DIRECT','MATCH,DIRECT']\n";
    engine.profiles.push(Profile {
        age_secret_key: None,
        id: old_id.clone(),
        name: "测试订阅".into(),
        source: "https://old.example.test/profile".into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    let old_path = store.profile_path(&old_id).unwrap();
    let new_path = store.profile_path(&new_id).unwrap();
    std::fs::write(&old_path, old).unwrap();
    store.save_profiles(&engine.profiles).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let base_settings = engine.settings.clone();
    let mut portable = PortableSettings::from(&base_settings);
    portable.ipv6 = !base_settings.ipv6;
    let mut snapshot = PortableSnapshot {
        profiles: [old_id.clone(), new_id.clone()]
            .map(|id| PortableProfile {
                profile_id: id,
                name: "测试订阅".into(),
                remote_url: None,
                source_yaml: restored.into(),
                rules: None,
            })
            .into(),
        settings: Some(portable),
        global_override: None,
    };

    snapshot.profiles[1].source_yaml =
        "proxies: [{name: dummy, type: INVALID-BACKUP, server: 127.0.0.1, port: 80}]\n".into();
    assert!(
        engine
            .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), old);
    assert!(!new_path.exists());
    snapshot.profiles[1].source_yaml = restored.into();

    let preview = engine
        .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    assert_eq!(
        (preview.profiles_to_add, preview.profiles_to_update),
        (1, 1)
    );
    assert_eq!(preview.renamed, ["测试订阅 (2)"]);
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), old);
    assert!(!new_path.exists());
    std::fs::write(&old_path, format!("#{old}")).unwrap();
    assert!(
        engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&old_path).unwrap(),
        format!("#{old}")
    );
    assert!(!new_path.exists());
    std::fs::write(&old_path, old).unwrap();

    let preview = engine
        .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    engine.invalidate_views();
    assert!(
        engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await
            .is_err()
    );
    let preview = engine
        .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    engine
        .apply_restore(preview.ticket, preview.base_revision)
        .await
        .unwrap();
    assert_eq!(engine.settings, base_settings);
    assert_eq!(store.load_settings().unwrap(), base_settings);
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), restored);
    assert_eq!(std::fs::read_to_string(&new_path).unwrap(), restored);
    assert_eq!(engine.profiles.len(), 2);
    assert_eq!(engine.profiles[1].name, "测试订阅 (2)");
    assert!(
        engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await
            .is_err()
    );

    let repeat = engine
        .prepare_restore(snapshot, RestoreScope::PortableSettingsAndProfiles)
        .await
        .unwrap();
    assert_eq!((repeat.profiles_to_add, repeat.profiles_to_update), (0, 2));
    assert!(repeat.renamed.is_empty());
    engine
        .apply_restore(repeat.ticket, repeat.base_revision)
        .await
        .unwrap();
    assert_ne!(engine.settings.ipv6, base_settings.ipv6);
    assert_eq!(engine.settings.secret, base_settings.secret);
    assert_eq!(
        engine.settings.active_profile.as_deref(),
        Some(old_id.as_str())
    );
    assert_eq!(engine.profiles[1].name, "测试订阅 (2)");

    // Exercise the live apply path without starting a networking core or
    // changing system proxy state. The fake controller rejects the candidate.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.api = Api::new(&engine.settings).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let runtime = engine
        .profile_payload(restored, &engine.settings, &old_id)
        .unwrap()
        .ordinary;
    let runtime_path = store.runtime().join("config.yaml");
    std::fs::write(&runtime_path, &runtime).unwrap();
    let mut child = engine
        .validation_command()
        .unwrap()
        .arg("-v")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    assert!(child.wait().await.unwrap().success());
    engine.child = Some(child);
    let mut snapshot = engine.portable_snapshot().unwrap();
    snapshot.profiles.retain(|p| p.profile_id == old_id);
    snapshot.profiles[0].source_yaml = old.into();
    let preview = engine
        .prepare_restore(snapshot, RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    let settings_bytes = std::fs::read(store.root.join("settings.json")).unwrap();
    let profiles_bytes = std::fs::read(store.root.join("profiles.json")).unwrap();
    let controller = tokio::spawn(reject_restore_reload(listener));
    let failure = engine
        .apply_restore(preview.ticket, preview.base_revision)
        .await
        .unwrap_err();
    assert_eq!(
        failure.downcast_ref::<Recovery>(),
        Some(&Recovery::Restored)
    );
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), restored);
    assert_eq!(std::fs::read_to_string(&runtime_path).unwrap(), runtime);
    assert_eq!(
        std::fs::read(store.root.join("settings.json")).unwrap(),
        settings_bytes
    );
    assert_eq!(
        std::fs::read(store.root.join("profiles.json")).unwrap(),
        profiles_bytes
    );
    assert!(!crate::profile_transaction::pending(&store.root).unwrap());
    let states = tokio::time::timeout(Duration::from_secs(5), controller)
        .await
        .unwrap()
        .unwrap();
    assert!(!states[0].contains("backup.example.test"));
    assert!(states[1].contains("backup.example.test"));
}

async fn reject_restore_reload(listener: tokio::net::TcpListener) -> Vec<String> {
    let responses = [
        (
            "GET /configs ",
            200,
            r#"{"mode":"rule","tun":{"enable":false}}"#,
        ),
        ("GET /proxies ", 200, r#"{"proxies":{}}"#),
        ("PUT /configs?", 409, "{}"),
        ("PUT /configs?", 204, ""),
        ("GET /version ", 200, r#"{"version":"fixture"}"#),
    ];
    let mut payloads = Vec::new();
    for (expected, status, body) in responses {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let (line, request) = controller_request(&mut socket).await;
        assert!(line.starts_with(expected), "unexpected method or path");
        if !request.is_null() {
            let yaml = base64::engine::general_purpose::STANDARD
                .decode(request["payload"].as_str().unwrap())
                .unwrap();
            payloads.push(String::from_utf8(yaml).unwrap());
        }
        controller_response(socket.get_mut(), status, body).await;
    }
    payloads
}

async fn controller_request(socket: &mut BufReader<tokio::net::TcpStream>) -> (String, Value) {
    let mut request = String::new();
    socket.read_line(&mut request).await.unwrap();
    let mut line = String::new();
    let mut length = 0;
    loop {
        line.clear();
        assert!(socket.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some((key, value)) = line.split_once(':')
            && key.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut bytes = vec![0; length];
    socket.read_exact(&mut bytes).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (request, body)
}

async fn controller_response(socket: &mut tokio::net::TcpStream, status: u16, body: &str) {
    socket.write_all(format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}",
        body.len()
    ).as_bytes()).await.unwrap();
}
