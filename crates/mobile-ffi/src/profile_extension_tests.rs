use super::*;
use peko_client_core::config::profile_extensions::{
    ExtensionMode, ProfileExtension, StandardExtension,
};
use peko_client_core::subscription::schedule::PendingUpdate;
use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use uuid::Uuid;

const RAW: &str = "proxies: [{name: Before, type: socks5, server: 192.0.2.1, port: 1080}]\n\
    rules: ['MATCH,Before']\n";

#[test]
fn mobile_profile_extensions_preserve_existing_rules() {
    let temporary = tempfile::tempdir().unwrap();
    let store = Store::at(temporary.path().into()).unwrap();
    let id = Uuid::new_v4().to_string();
    let draft = ProfileExtension {
        standard: StandardExtension {
            rename: BTreeMap::from([("Before".into(), "After".into())]),
            ..Default::default()
        },
        ..Default::default()
    };
    let installed = store
        .persist_profile_extension(&id, RAW, draft, RAW, BTreeMap::new())
        .unwrap();
    let mut settings = Settings::default();
    settings
        .profile_extensions
        .insert(id.clone(), Arc::new(installed));
    settings.rule_profiles.insert(
        id.clone(),
        Arc::new(ProfileRules {
            custom: vec![CustomRule {
                id: Uuid::new_v4().to_string(),
                rule: "DOMAIN,app.example.test,After".into(),
                enabled: true,
            }],
            ..Default::default()
        }),
    );
    let overrides = core::config::overrides::GlobalOverride::parse(
        "prepend-rules:\n  - DOMAIN,lan.example.test,DIRECT\n",
    )
    .unwrap();
    let rendered =
        mobile_runtime_with_override(&store, RAW, &settings, &id, false, Some(&overrides)).unwrap();
    let effective = core::config::rule_sets::parse_compiled_payload(&rendered).unwrap();
    assert_eq!(effective["proxies"][0]["name"].as_str(), Some("After"));
    assert_eq!(
        effective["rules"][0].as_str(),
        Some("DOMAIN,lan.example.test,DIRECT"),
    );
    assert_eq!(
        effective["rules"][1].as_str(),
        Some("DOMAIN,app.example.test,After"),
    );
    assert_eq!(effective["rules"][2].as_str(), Some("MATCH,After"));
}

#[derive(Default)]
struct Host {
    script_runs: AtomicUsize,
    generation: AtomicUsize,
    reject_reload: AtomicBool,
    race_reload: AtomicBool,
    live: Mutex<String>,
}

impl NativeHost for Host {
    fn request(&self, request: Value) -> Result<Value> {
        match request["op"].as_str() {
            Some("application-policy-capability") => Ok(json!({"supported":true})),
            Some("backup-generation") => {
                Ok(json!({"generation":self.generation.load(Ordering::Relaxed)}))
            }
            Some("reload") => {
                if self.race_reload.swap(false, Ordering::Relaxed) {
                    self.generation.fetch_add(1, Ordering::Relaxed);
                }
                if request["backup_generation"]
                    .as_u64()
                    .is_some_and(|value| value != self.generation.load(Ordering::Relaxed) as u64)
                {
                    return Ok(json!({"expired":true}));
                }
                ensure!(
                    !self.reject_reload.swap(false, Ordering::Relaxed),
                    "fixture reload rejected"
                );
                *self.live.lock().unwrap() = request["config"].as_str().unwrap().to_owned();
                Ok(json!({"generation":self.generation.fetch_add(1, Ordering::Relaxed) + 1}))
            }
            _ => Ok(json!({})),
        }
    }

    fn evaluate_profile_script(&self, source: &str, config: &Value) -> Result<Value> {
        assert_eq!(source, "function main(config) { return config; }");
        assert!(config.get("secret").is_none());
        self.script_runs.fetch_add(1, Ordering::Relaxed);
        let mut output = config.clone();
        output["proxies"][0]["name"] = "Script".into();
        output["rules"][0] = "MATCH,Script".into();
        Ok(output)
    }
}

fn active_profile(root: &std::path::Path, host: Arc<Host>) -> (Session, String) {
    let mut session = Session::open(root.into(), host).unwrap();
    session
        .save_profile_content(
            None,
            "Example",
            "https://example.test",
            RAW.into(),
            None,
            None,
        )
        .unwrap();
    let id = session
        .profiles
        .iter()
        .find(|profile| !profile.is_default())
        .unwrap()
        .id
        .clone();
    session.activate(&id).unwrap();
    (session, id)
}

fn combined(session: &Session, id: &str) -> ProfileExtension {
    let approval = session
        .approve_profile_script(id, "function main(config) { return config; }".into(), None)
        .unwrap();
    ProfileExtension {
        mode: ExtensionMode::Combined,
        script: Some(approval),
        standard: StandardExtension {
            rename: BTreeMap::from([("Script".into(), "After".into())]),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn mobile_profile_extensions_confirm_snapshot_and_refresh_with_the_same_approval() {
    let root = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::default());
    let (mut session, id) = active_profile(root.path(), host.clone());
    let draft = combined(&session, &id);
    let pending = session
        .begin_profile_extension_preview(&id, draft.clone())
        .unwrap();
    let preview = pending.prepare().await.unwrap();
    assert_eq!(preview.diff.changed, ["proxies[1]", "rules[1]"]);
    assert!(!session.settings.profile_extensions.contains_key(&id));
    assert_eq!(session.raw().unwrap(), RAW);

    session
        .commit_profile_extension(preview.ticket(), preview)
        .unwrap();
    assert_eq!(session.document().original[0].raw.as_ref(), "MATCH,After");
    let (cold, _) = Session::cold_android_runtime(root.path(), false).unwrap();
    assert_eq!(
        core::config::rule_sets::parse_compiled_payload(&cold).unwrap()["proxies"][0]["name"]
            .as_str(),
        Some("After")
    );
    assert_eq!(host.script_runs.load(Ordering::Relaxed), 1);
    let target = session
        .application_policy_targets()
        .unwrap()
        .into_iter()
        .find(|target| target.name == "After")
        .unwrap();
    session
        .save_application_rules(
            &id,
            vec![core::application_rules::Rule {
                package: "org.example.browser".into(),
                target,
                reject_missing: true,
                group: None,
            }],
        )
        .unwrap();
    let (cold, _) = Session::cold_android_runtime(root.path(), true).unwrap();
    assert!(cold.contains("PROCESS-NAME,org.example.browser,peko-application-"));

    let new_raw = RAW.replace("192.0.2.1", "192.0.2.2");
    let update = PendingUpdate::capture(session.profile().clone(), &session.store).unwrap();
    assert!(
        session
            .update_subscription(&update, new_raw.clone(), None)
            .unwrap()
    );
    assert_eq!(session.raw().unwrap(), new_raw);
    assert_eq!(session.settings.profile_extensions[&id].draft, draft);
    let (cold, _) = Session::cold_android_runtime(root.path(), true).unwrap();
    let config = core::config::rule_sets::parse_compiled_payload(&cold).unwrap();
    assert_eq!(config["proxies"][0]["server"].as_str(), Some("192.0.2.2"));
    assert_eq!(
        config["rules"]
            .as_sequence()
            .unwrap()
            .last()
            .and_then(yaml_serde::Value::as_str),
        Some("MATCH,After")
    );
    assert_eq!(host.script_runs.load(Ordering::Relaxed), 2);

    let approval = draft.script.unwrap();
    let source_path = root.path().join("profile-scripts").join(format!(
        "{}-{}.json",
        approval.script_id, approval.content_sha256
    ));
    std::fs::remove_file(source_path).unwrap();
    let replacement = RAW.replace("192.0.2.1", "192.0.2.3");
    let update = PendingUpdate::capture(session.profile().clone(), &session.store).unwrap();
    assert!(
        session
            .update_subscription(&update, replacement, None)
            .is_err()
    );
    assert_eq!(session.raw().unwrap(), new_raw);
    assert_eq!(
        Session::cold_android_runtime(root.path(), true).unwrap().0,
        cold
    );
    assert_eq!(host.script_runs.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn mobile_profile_extensions_reject_a_stale_preview_and_roll_back_a_failed_reload() {
    let root = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::default());
    let (mut session, id) = active_profile(root.path(), host.clone());
    session.running = true;
    let draft = combined(&session, &id);
    let runtime_path = session.store.runtime().join("config.yaml");
    let before = core::config::read_runtime_config(&runtime_path).unwrap();
    *host.live.lock().unwrap() = before.clone();
    let path = session.store.profile_path(&id).unwrap();
    let make_preview = |session: &Session| {
        session
            .begin_profile_extension_preview(&id, draft.clone())
            .unwrap()
    };

    let preview = make_preview(&session).prepare().await.unwrap();
    atomic_write(&path, RAW.replace("192.0.2.1", "192.0.2.3").as_bytes()).unwrap();
    let error = session
        .commit_profile_extension(preview.ticket(), preview)
        .unwrap_err();
    assert!(error.is::<profile_extensions::PreviewExpired>());
    atomic_write(&path, RAW.as_bytes()).unwrap();

    let preview = make_preview(&session).prepare().await.unwrap();
    host.race_reload.store(true, Ordering::Relaxed);
    let error = session
        .commit_profile_extension(preview.ticket(), preview)
        .unwrap_err();
    assert!(error.is::<profile_extensions::PreviewExpired>());
    assert!(!session.settings.profile_extensions.contains_key(&id));
    assert_eq!(host.generation.load(Ordering::Relaxed), 1);

    let preview = make_preview(&session).prepare().await.unwrap();
    host.reject_reload.store(true, Ordering::Relaxed);
    assert!(
        session
            .commit_profile_extension(preview.ticket(), preview)
            .is_err()
    );
    assert!(!session.settings.profile_extensions.contains_key(&id));
    assert!(
        !session
            .store
            .load_settings()
            .unwrap()
            .profile_extensions
            .contains_key(&id)
    );
    assert_eq!(
        core::config::read_runtime_config(&runtime_path).unwrap(),
        before
    );
    assert_eq!(*host.live.lock().unwrap(), before);
    assert_eq!(session.raw().unwrap(), RAW);
}
