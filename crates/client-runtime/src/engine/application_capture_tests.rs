use super::*;
use crate::control::{
    CaptureCapability, CaptureChange, CaptureSnapshot, CaptureState, CaptureStatus, Command, Meta,
    Owner, Remote, serve,
};
use crate::engine::application_capture::{Adapter, Applications, Receipt, Session};
use futures_util::future::BoxFuture;
use peko_client_core::application_scope::{Scope, ScopeMode};
use std::collections::BTreeSet;

#[derive(Default)]
struct Native {
    active: Option<Receipt>,
    owned: usize,
    deny_authorization: bool,
    fail_activation: bool,
    wrong_receipt: bool,
    fail_restore: bool,
    prepared: Vec<(Receipt, bool)>,
    receipt_override: Option<Receipt>,
    close_unconfirmed: bool,
    #[cfg(windows)]
    identity_unavailable: bool,
    #[cfg(windows)]
    deny_commit: Option<PathBuf>,
}

struct CaptureAdapter(Arc<Mutex<Native>>);

impl Adapter for CaptureAdapter {
    fn capability(&self) -> CaptureCapability {
        CaptureCapability {
            modes: vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude],
            reason: None,
        }
    }

    fn applications<'a>(
        &'a self,
        ids: &'a BTreeSet<String>,
    ) -> BoxFuture<'a, Result<Applications>> {
        Box::pin(async {
            #[cfg(windows)]
            ensure!(
                !self.0.lock().unwrap().identity_unavailable,
                "fixture application identity permanently unavailable"
            );
            Ok(Applications {
                verified: ids
                    .iter()
                    .filter(|id| matches!(id.as_str(), "A" | "B"))
                    .cloned()
                    .collect(),
                confirmed_absent: ids.get("gone").cloned().into_iter().collect(),
            })
        })
    }

    fn prepare(
        &self,
        expected: Receipt,
        interactive: bool,
    ) -> BoxFuture<'_, Result<Box<dyn Session>>> {
        Box::pin(async move {
            let mut native = self.0.lock().unwrap();
            native.prepared.push((expected.clone(), interactive));
            ensure!(
                !std::mem::take(&mut native.deny_authorization),
                "authorization denied"
            );
            native.owned += 1;
            Ok(Box::new(CaptureSession {
                native: self.0.clone(),
                expected,
                armed: false,
                interactive,
                #[cfg(windows)]
                settings_guard: None,
            }) as Box<dyn Session>)
        })
    }
}

struct CaptureSession {
    native: Arc<Mutex<Native>>,
    expected: Receipt,
    armed: bool,
    interactive: bool,
    #[cfg(windows)]
    settings_guard: Option<std::fs::File>,
}

impl Session for CaptureSession {
    fn activate(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async {
            let mut native = self.native.lock().unwrap();
            assert!(native.active.is_none(), "capture entries overlap");
            self.armed = true;
            let mut receipt = native
                .receipt_override
                .take()
                .unwrap_or_else(|| self.expected.clone());
            if std::mem::take(&mut native.wrong_receipt) {
                receipt.generation = uuid::Uuid::new_v4();
            }
            native.active = Some(receipt);
            #[cfg(windows)]
            if let Some(path) = native.deny_commit.take() {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
                self.settings_guard = Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                        .open(path)?,
                );
            }
            ensure!(
                !std::mem::take(if self.interactive {
                    &mut native.fail_activation
                } else {
                    &mut native.fail_restore
                }),
                "fixture failed after installing the capture entry"
            );
            Ok(())
        })
    }

    fn deactivate(&mut self) -> Result<()> {
        self.armed = false;
        self.native.lock().unwrap().active = None;
        Ok(())
    }

    fn receipt(&self) -> Option<Receipt> {
        self.armed
            .then(|| self.native.lock().unwrap().active.clone())
            .flatten()
    }

    fn finish_deactivation(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async {
            ensure!(
                !self.native.lock().unwrap().close_unconfirmed,
                "fixture close not acknowledged"
            );
            Ok(())
        })
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        if self.armed {
            self.deactivate().unwrap();
        }
        self.native.lock().unwrap().owned -= 1;
    }
}

fn scope(mode: ScopeMode, ids: &[&str]) -> Scope {
    Scope {
        mode,
        app_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
    }
}

fn state(engine: &Engine) -> CaptureState {
    engine.application_capture_state().unwrap()
}

fn change(scope: Scope, expected_revision: u64) -> CaptureChange {
    CaptureChange {
        scope,
        expected_revision,
    }
}

fn native_adapter(engine: &mut Engine) -> Arc<Mutex<Native>> {
    let native = Arc::new(Mutex::new(Native::default()));
    engine.capture.adapter = Some(Box::new(CaptureAdapter(native.clone())));
    native
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_windows_unconfirmed_close_fences_legacy_restore() {
    let (_root, mut engine, id) = fixture();
    let core = attach_with(&mut engine, &id, "rule", true).await;
    engine.windows_tun = true;
    let native = native_adapter(&mut engine);
    native.lock().unwrap().fail_activation = true;
    native.lock().unwrap().close_unconfirmed = true;
    let revision = state(&engine).snapshot.revision;
    let error = engine
        .apply_application_capture(change(scope(ScopeMode::Only, &["A"]), revision))
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("cleanup remains unconfirmed"));
    assert_eq!(
        core.lock().unwrap().yaml["tun"]["enable"].as_bool(),
        Some(false)
    );
    assert!(engine.select_proxy_mode(ProxyMode::Tun).await.is_err());
    assert_eq!(
        core.lock().unwrap().yaml["tun"]["enable"].as_bool(),
        Some(false)
    );

    native.lock().unwrap().close_unconfirmed = false;
    engine.select_proxy_mode(ProxyMode::Tun).await.unwrap();
    assert_eq!(
        core.lock().unwrap().yaml["tun"]["enable"].as_bool(),
        Some(true)
    );
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_failed_activation_and_restart_use_fresh_leases() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let chosen = scope(ScopeMode::Only, &["A"]);
    let revision = state(&engine).snapshot.revision;

    for _ in 0..2 {
        native.lock().unwrap().fail_activation = true;
        assert!(
            engine
                .apply_application_capture(change(chosen.clone(), revision))
                .await
                .is_err()
        );
    }
    {
        let mut native = native.lock().unwrap();
        native.receipt_override = Some(native.prepared[0].0.clone());
    }
    let stale = engine
        .apply_application_capture(change(chosen.clone(), revision))
        .await
        .unwrap_err();
    assert!(format!("{stale:#}").contains("receipt did not match"));
    let active = engine
        .apply_application_capture(change(chosen.clone(), revision))
        .await
        .unwrap();
    {
        let leases = native.lock().unwrap().prepared.clone();
        assert_eq!(leases.len(), 4);
        assert_eq!(
            leases
                .iter()
                .map(|(lease, _)| lease.generation)
                .collect::<BTreeSet<_>>()
                .len(),
            leases.len()
        );
        assert!(leases.iter().all(|(_, interactive)| *interactive));
    }
    let prior_lease = native.lock().unwrap().active.clone().unwrap();
    engine.stop().await.unwrap();
    assert!(native.lock().unwrap().active.is_none());
    engine.restore_proxy_mode().await.unwrap();
    let restored_lease = native.lock().unwrap().active.clone();
    assert_ne!(restored_lease.as_ref(), Some(&prior_lease));
    assert!(
        engine
            .apply_application_capture(change(chosen, active.revision))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn application_capture_startup_rechecks_without_prompting() {
    let (_root, mut engine, id) = fixture();
    let native = native_adapter(&mut engine);
    let revision = state(&engine).snapshot.revision;
    let pending = engine
        .apply_application_capture(change(scope(ScopeMode::Only, &["A"]), revision))
        .await
        .unwrap();
    assert!(pending.applied.is_none());
    attach_with(&mut engine, &id, "rule", false).await;
    native.lock().unwrap().deny_authorization = true;
    engine.restore_proxy_mode().await.unwrap();
    assert!(engine.running());
    let stopped = state(&engine);
    assert!(stopped.selected);
    assert_eq!(stopped.snapshot.saved, pending.saved);
    assert_eq!(stopped.status, CaptureStatus::Stopped);
    assert_eq!(stopped.applied_revision, None);
    let explicit = engine
        .apply_application_capture(change(pending.saved, stopped.snapshot.revision))
        .await
        .unwrap();
    assert!(explicit.applied.is_some());
    let (active, prepared) = {
        let native = native.lock().unwrap();
        (native.active.clone(), native.prepared.clone())
    };
    assert!(active.is_some());
    assert_eq!(prepared.len(), 2);
    assert!(
        !prepared[0].1,
        "automatic startup must not request authorization"
    );
    assert!(prepared[1].1, "explicit apply may request authorization");
}

#[cfg(windows)]
fn startup_resources(root: &std::path::Path) -> PathBuf {
    let resources = root.join("fixture-bundle");
    std::fs::create_dir(&resources).unwrap();
    std::fs::write(
        resources.join(crate::assets::CORE_EXECUTABLE),
        b"not executed",
    )
    .unwrap();
    std::fs::write(
        resources.join("default.yaml"),
        "proxies: []\nrules: ['MATCH,DIRECT']\n",
    )
    .unwrap();
    let files = crate::assets::GEO_FILES
        .iter()
        .map(|name| {
            let file = resources.join(name);
            std::fs::write(&file, b"fixture").unwrap();
            let (sha256, size) = crate::assets::hash_file(&file).unwrap();
            crate::assets::GeoFile {
                name: (*name).into(),
                source: "fixture".into(),
                sha256,
                size,
            }
        })
        .collect();
    let geo = crate::assets::GeoManifest {
        version: "fixture".into(),
        updated: 1,
        installed_at: None,
        source: Default::default(),
        files,
    };
    std::fs::write(
        resources.join(crate::assets::MANIFEST),
        serde_json::to_vec(&geo).unwrap(),
    )
    .unwrap();
    resources
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_startup_preserves_malformed_and_unreadable_preferences() {
    for reason in [
        "capture_preferences_invalid",
        "capture_preferences_unreadable",
    ] {
        let root = tempfile::tempdir().unwrap();
        let resources = startup_resources(root.path());
        let store = Store::at(root.path().join("data")).unwrap();
        let expected = Settings {
            proxy_mode: ProxyMode::System,
            ..Settings::default()
        };
        store.save_settings(&expected).unwrap();
        let sidecar = store.root.join("application-capture.json");
        let source = if reason == "capture_preferences_invalid" {
            sidecar
        } else {
            std::fs::create_dir(&sidecar).unwrap();
            sidecar.join("preserve")
        };
        std::fs::write(&source, b"original damaged data").unwrap();
        let mut owner = Engine::with_resources(store.clone(), resources).unwrap();
        assert_eq!(owner.settings.proxy_mode, ProxyMode::System);
        let native = native_adapter(&mut owner);
        let capture = state(&owner);
        assert_eq!(capture.status, CaptureStatus::Unavailable);
        assert_eq!(capture.capability.reason.as_deref(), Some(reason));
        assert!(!capture.selected);
        assert!(
            owner
                .apply_application_capture(change(
                    scope(ScopeMode::All, &[]),
                    capture.snapshot.revision
                ))
                .await
                .is_err()
        );
        owner.select_proxy_mode(ProxyMode::Off).await.unwrap();
        assert_eq!(store.read_settings().unwrap().proxy_mode, ProxyMode::Off);
        assert!(native.lock().unwrap().prepared.is_empty());
        assert_eq!(std::fs::read(source).unwrap(), b"original damaged data");
    }
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_new_owner_recovers_an_interrupted_two_file_commit() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    let root = tempfile::tempdir().unwrap();
    let resources = startup_resources(root.path());
    let store = Store::at(root.path().join("data")).unwrap();
    let mut owner = Engine::with_resources(store.clone(), resources.clone()).unwrap();
    native_adapter(&mut owner);
    let before = state(&owner).snapshot.revision;
    let chosen = scope(ScopeMode::Only, &["A"]);
    let receipt = owner
        .apply_application_capture(change(chosen.clone(), before))
        .await
        .unwrap();
    let settings = Settings {
        proxy_mode: ProxyMode::System,
        ..owner.settings.clone()
    };
    let sidecar = store.root.join("application-capture.json");
    let original = std::fs::read(&sidecar).unwrap();
    let mut transaction = owner
        .stage_network_settings(&settings, owner.capture.deselect().as_ref())
        .unwrap();
    let denied_replacement = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&sidecar)
        .unwrap();
    assert!(transaction.commit().is_err());
    assert_eq!(store.read_settings().unwrap().proxy_mode, ProxyMode::System);
    assert_eq!(std::fs::read(&sidecar).unwrap(), original);
    assert!(crate::profile_transaction::pending(&store.root).unwrap());
    drop(transaction);
    drop(denied_replacement);
    drop(owner);

    let mut reopened = Engine::with_resources(store.clone(), resources).unwrap();
    assert!(!crate::profile_transaction::pending(&store.root).unwrap());
    assert_eq!(reopened.settings.proxy_mode, ProxyMode::Off);
    assert_eq!(store.read_settings().unwrap().proxy_mode, ProxyMode::Off);
    assert_eq!(std::fs::read(sidecar).unwrap(), original);
    assert!(state(&reopened).selected);
    assert_eq!(state(&reopened).snapshot.saved, chosen);
    assert_eq!(state(&reopened).snapshot.applied, None);
    native_adapter(&mut reopened);
    let error = reopened
        .apply_application_capture(change(scope(ScopeMode::All, &[]), receipt.revision))
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("refresh the scope"));
}

#[tokio::test]
async fn application_capture_switch_rolls_back_on_rejection() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let original = scope(ScopeMode::Only, &["A"]);
    let revision = state(&engine).snapshot.revision;
    let applied = engine
        .apply_application_capture(change(original.clone(), revision))
        .await
        .unwrap();
    assert_eq!(
        applied,
        CaptureSnapshot {
            saved: original.clone(),
            applied: Some(original),
            revision: revision + 1,
        }
    );
    assert_eq!(state(&engine).applied_revision, Some(revision + 1));
    assert_eq!(
        engine.store.read_settings().unwrap().proxy_mode,
        ProxyMode::Off
    );
    let path = engine.store.root.join("application-capture.json");
    let persisted = std::fs::read(&path).unwrap();
    let durable: Value = serde_json::from_slice(&persisted).unwrap();
    assert_eq!(durable["revision"], applied.revision);
    assert_eq!(durable["selected"], true);
    assert_eq!(durable["scope"]["app_ids"], json!(["A"]));

    let next = scope(ScopeMode::Exclude, &["B", "gone"]);
    for (candidate, expected, reason) in [
        (next.clone(), revision, "refresh the scope"),
        (
            scope(ScopeMode::Only, &[]),
            applied.revision,
            "Select at least one",
        ),
        (
            scope(ScopeMode::Exclude, &["unknown"]),
            applied.revision,
            "could not be verified",
        ),
    ] {
        let error = engine
            .apply_application_capture(change(candidate, expected))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(reason), "{error:#}");
        assert_eq!(state(&engine).snapshot, applied);
    }

    for reason in [
        "authorization denied",
        "failed after installing",
        "receipt did not match",
    ] {
        {
            let mut native = native.lock().unwrap();
            match reason {
                "authorization denied" => native.deny_authorization = true,
                "failed after installing" => native.fail_activation = true,
                _ => native.wrong_receipt = true,
            }
        }
        let error = engine
            .apply_application_capture(change(next.clone(), applied.revision))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(reason), "{error:#}");
        assert_eq!(state(&engine).snapshot, applied);
        assert_eq!(state(&engine).applied_revision, Some(applied.revision));
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert_eq!(native.lock().unwrap().owned, 1);
    }

    #[cfg(windows)]
    {
        native.lock().unwrap().deny_commit = Some(path.clone());
        let error = engine
            .apply_application_capture(change(next.clone(), applied.revision))
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("提交配置文件失败"),
            "{error:#}"
        );
        assert_eq!(state(&engine).snapshot, applied);
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert_eq!(native.lock().unwrap().owned, 1);
    }

    {
        let mut native = native.lock().unwrap();
        native.fail_activation = true;
        native.fail_restore = true;
    }
    let error = engine
        .apply_application_capture(change(next.clone(), applied.revision))
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("runtime recovery: Err"),
        "{error:#}"
    );
    let stopped = state(&engine);
    assert_eq!(stopped.snapshot.saved, applied.saved);
    assert_ne!(stopped.snapshot.revision, applied.revision);
    assert_eq!(stopped.snapshot.applied, None);
    assert_eq!(stopped.applied_revision, None);
    assert_eq!(stopped.status, CaptureStatus::Stopped);
    assert_eq!(std::fs::read(&path).unwrap(), persisted);
    assert_eq!(native.lock().unwrap().owned, 0);

    let verified = engine
        .apply_application_capture(change(next.clone(), stopped.snapshot.revision))
        .await
        .unwrap();
    assert_eq!(verified.saved, next);
    assert_eq!(verified.applied, Some(scope(ScopeMode::Exclude, &["B"])));
    assert_eq!(verified.revision, stopped.snapshot.revision + 1);
    assert_eq!(state(&engine).applied_revision, Some(verified.revision));
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_legacy_off_releases_owned_resources() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let revision = state(&engine).snapshot.revision;
    let selected = scope(ScopeMode::Only, &["A"]);
    engine.select_proxy_mode(ProxyMode::System).await.unwrap();
    assert_eq!(
        crate::proxy::Backend::system_mode(&engine).unwrap(),
        ProxyMode::System
    );
    native.lock().unwrap().fail_activation = true;
    assert!(
        engine
            .apply_application_capture(change(selected.clone(), revision + 1))
            .await
            .is_err()
    );
    assert_eq!(
        crate::proxy::Backend::system_mode(&engine).unwrap(),
        ProxyMode::System
    );
    assert_eq!(native.lock().unwrap().owned, 0);
    let applied = engine
        .apply_application_capture(change(selected.clone(), revision + 1))
        .await
        .unwrap();
    assert_eq!(
        crate::proxy::Backend::system_mode(&engine).unwrap(),
        ProxyMode::Off
    );
    assert!(!crate::proxy::Backend::tun_enabled(&engine).await.unwrap());

    let store = engine.store.clone();
    let owner = Arc::new(tokio::sync::Mutex::new(engine));
    serve(&owner, Owner::Daemon).await.unwrap();
    let remote = Remote::discover(&store, Duration::from_secs(5))
        .unwrap()
        .unwrap();
    let old_off: Command = serde_json::from_str(r#"{"command":"proxy","mode":"off"}"#).unwrap();
    let _: Value = remote.request(old_off).await.unwrap();
    let current: Meta = remote.request(Command::Meta).await.unwrap();
    let current = current.application_capture.unwrap();
    assert_eq!(current.snapshot.saved, selected);
    assert_eq!(current.snapshot.applied, None);
    assert_eq!(current.snapshot.revision, applied.revision + 1);
    assert!(!current.selected);
    assert_eq!(native.lock().unwrap().owned, 0);

    let _: CaptureSnapshot = remote
        .request(Command::ApplicationCapture {
            change: change(selected.clone(), current.snapshot.revision),
        })
        .await
        .unwrap();
    native.lock().unwrap().deny_authorization = true;
    let old_sys: Command = serde_json::from_str(r#"{"command":"proxy","mode":"system"}"#).unwrap();
    let _: Value = remote.request(old_sys).await.unwrap();
    {
        let engine = owner.lock().await;
        assert_eq!(
            crate::proxy::Backend::system_mode(&*engine).unwrap(),
            ProxyMode::System
        );
        assert_eq!(state(&engine).snapshot.saved, selected);
        assert!(!state(&engine).selected);
    }
    assert_eq!(native.lock().unwrap().owned, 0);

    {
        let mut engine = owner.lock().await;
        native.lock().unwrap().deny_authorization = false;
        engine.windows_tun = true;
        let revision = state(&engine).snapshot.revision;
        engine
            .apply_application_capture(change(selected.clone(), revision))
            .await
            .unwrap();
        engine.select_proxy_mode(ProxyMode::Tun).await.unwrap();
        assert!(crate::proxy::Backend::tun_enabled(&*engine).await.unwrap());
        assert_eq!(
            crate::proxy::Backend::system_mode(&*engine).unwrap(),
            ProxyMode::Off
        );
        assert_eq!(native.lock().unwrap().owned, 0);
        let revision = state(&engine).snapshot.revision;
        engine
            .apply_application_capture(change(selected, revision))
            .await
            .unwrap();
        assert!(!crate::proxy::Backend::tun_enabled(&*engine).await.unwrap());
        assert_eq!(native.lock().unwrap().owned, 1);
        // The fixture's controller listener is external to the owner.
        engine.windows_tun = false;
    }

    let old_stop: Command = serde_json::from_str(r#"{"command":"stop"}"#).unwrap();
    let _: Value = remote.request(old_stop).await.unwrap();
    assert_eq!(native.lock().unwrap().owned, 0);
}

#[tokio::test]
async fn application_capture_owner_fences_other_windows_and_crashed_sessions() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let store = engine.store.clone();
    let owner = Arc::new(tokio::sync::Mutex::new(engine));
    serve(&owner, Owner::Daemon).await.unwrap();
    let connect = || {
        Remote::discover(&store, Duration::from_secs(5))
            .unwrap()
            .unwrap()
    };
    let first = connect();
    let second = connect();
    let both: Meta = first.request(Command::Meta).await.unwrap();
    let revision = both.application_capture.unwrap().snapshot.revision;
    let command = |id| Command::ApplicationCapture {
        change: change(scope(ScopeMode::Only, &[id]), revision),
    };
    let (a, b) = tokio::join!(
        first.request::<CaptureSnapshot>(command("A")),
        second.request::<CaptureSnapshot>(command("B")),
    );
    let (accepted, rejected) = match (a, b) {
        (Ok(accepted), Err(rejected)) | (Err(rejected), Ok(accepted)) => (accepted, rejected),
        result => panic!("expected one capture update, got {result:?}"),
    };
    assert!(format!("{rejected:#}").contains("refresh the scope"));
    assert_eq!(accepted.revision, revision + 1);
    let old: Meta = first.request(Command::Meta).await.unwrap();
    let previous_capture = old.application_capture.unwrap();
    let expected = serde_json::to_value(&old.settings).unwrap();
    let mut older_settings = expected.clone();
    older_settings["dark"] = json!(!old.settings.dark);
    older_settings["application_capture"] = json!({"scope":{"mode":"all"}});
    let old_write: Command = serde_json::from_value(json!({
        "command":"settings", "settings":older_settings, "expected":expected,
    }))
    .unwrap();
    let _: Value = second.request(old_write).await.unwrap();
    let updated: Meta = second.request(Command::Meta).await.unwrap();
    assert_ne!(updated.settings.dark, old.settings.dark);
    assert_eq!(updated.application_capture.unwrap(), previous_capture);

    let mut generic = updated.settings.clone();
    generic.proxy_mode = ProxyMode::System;
    assert!(
        second
            .request::<Value>(Command::Settings {
                settings: Box::new(generic),
                expected: None,
            })
            .await
            .is_err()
    );

    native.lock().unwrap().active = None;
    let stopped: Meta = second.request(Command::Meta).await.unwrap();
    let stopped = stopped.application_capture.unwrap();
    assert_eq!(stopped.snapshot.saved, accepted.saved);
    assert_eq!(stopped.snapshot.applied, None);
    assert_eq!(stopped.applied_revision, None);
    assert_eq!(stopped.snapshot.revision, accepted.revision + 1);
    assert_eq!(native.lock().unwrap().owned, 0);
    assert!(
        first
            .request::<CaptureSnapshot>(Command::ApplicationCapture {
                change: change(accepted.saved.clone(), accepted.revision)
            })
            .await
            .is_err()
    );

    drop(owner);
    let mut reopened = test_support::fixture(store.clone());
    reopened.settings = store.read_settings().unwrap();
    reopened.capture = crate::engine::application_capture::Capture::load(&store);
    let reopened_native = native_adapter(&mut reopened);
    assert_eq!(state(&reopened).snapshot.saved, accepted.saved);
    assert_eq!(state(&reopened).snapshot.applied, None);
    assert_ne!(
        state(&reopened).snapshot.revision,
        stopped.snapshot.revision
    );
    let failed = reopened
        .apply_application_capture(change(accepted.saved.clone(), stopped.snapshot.revision))
        .await
        .unwrap_err();
    assert!(format!("{failed:#}").contains("refresh the scope"));
    let now = state(&reopened).snapshot.revision;
    let pending = reopened
        .apply_application_capture(change(scope(ScopeMode::Only, &["A"]), now))
        .await
        .unwrap();
    assert_eq!(pending.applied, None);
    assert_eq!(pending.revision, now + 1);
    assert_eq!(reopened_native.lock().unwrap().owned, 0);
    attach_with(&mut reopened, &id, "rule", false).await;
    reopened.restore_proxy_mode().await.unwrap();
    assert_eq!(state(&reopened).snapshot.applied, Some(pending.saved));
    assert_ne!(state(&reopened).snapshot.revision, pending.revision);
    assert_eq!(
        state(&reopened).applied_revision,
        Some(state(&reopened).snapshot.revision)
    );
    assert_eq!(reopened_native.lock().unwrap().owned, 1);
    drop(reopened);
    assert_eq!(reopened_native.lock().unwrap().owned, 0);

    // An older executable can still save its legacy mode. A subsequent
    // explicit Off must also clear the dormant application selection.
    let mut legacy = store.read_settings().unwrap();
    legacy.proxy_mode = ProxyMode::System;
    store.save_settings(&legacy).unwrap();
    let mut switched = test_support::fixture(store.clone());
    switched.settings = legacy;
    switched.capture = crate::engine::application_capture::Capture::load(&store);
    assert!(!state(&switched).selected);
    switched.select_proxy_mode(ProxyMode::Off).await.unwrap();
    switched.capture = crate::engine::application_capture::Capture::load(&store);
    assert!(!state(&switched).selected);
    assert_eq!(
        state(&switched).snapshot.saved,
        scope(ScopeMode::Only, &["A"])
    );
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_failed_protection_rollback_fences_the_retired_scope() {
    use crate::claude_check::protection::{Previous, Protection};

    let (_root, mut engine, id) = fixture();
    let core = attach_with(&mut engine, &id, "rule", false).await;
    engine.windows_tun = true;
    let native = native_adapter(&mut engine);
    let saved = scope(ScopeMode::Only, &["A"]);
    let original = engine
        .apply_application_capture(change(saved.clone(), state(&engine).snapshot.revision))
        .await
        .unwrap();
    let protection = Arc::new(Protection::new(
        id,
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    ));
    let fixture = engine.test_desktop.as_mut().unwrap();
    let validate = fixture.validate;
    fixture.validate =
        |_| anyhow::bail!("fixture rejected the protection candidate before switching");
    let error = engine
        .apply_claude_protection(Some(protection.clone()), None)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("before switching"));
    assert_eq!(state(&engine).snapshot, original);
    assert_eq!(native.lock().unwrap().owned, 1);
    engine.test_desktop.as_mut().unwrap().validate = validate;

    core.lock().unwrap().rejected_reloads = 2;
    let error = engine
        .apply_claude_protection(Some(protection), None)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Claude 保护切换失败"),
        "{error:#}"
    );
    assert_eq!(core.lock().unwrap().rejected_reloads, 0);
    assert_eq!(core.lock().unwrap().reloads, 2);
    assert!(engine.settings.claude_protection.is_none());
    assert!(
        engine
            .store
            .read_settings()
            .unwrap()
            .claude_protection
            .is_none()
    );
    assert_eq!(native.lock().unwrap().owned, 0);
    let stopped = state(&engine);
    assert_eq!(stopped.status, CaptureStatus::Stopped);
    assert_eq!(stopped.snapshot.saved, saved);
    assert_eq!(stopped.snapshot.applied, None);
    assert_eq!(stopped.applied_revision, None);

    let changed = scope(ScopeMode::Only, &["B"]);
    let stale = engine
        .apply_application_capture(change(changed.clone(), original.revision))
        .await
        .expect_err("an editor from the retired capture must refresh");
    assert!(format!("{stale:#}").contains("refresh the scope"));
    assert_eq!(state(&engine), stopped);
    assert_eq!(stopped.snapshot.revision, original.revision + 1);
    let retried = engine
        .apply_application_capture(change(changed.clone(), stopped.snapshot.revision))
        .await
        .unwrap();
    assert_eq!(retried.applied, Some(changed));
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_protection_pauses_and_restores_the_original_scope() {
    use crate::claude_check::protection::{Previous, Protection};

    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    engine.windows_tun = true;
    let native = native_adapter(&mut engine);
    let chosen = scope(ScopeMode::Only, &["A"]);
    let revision = state(&engine).snapshot.revision;
    let original = engine
        .apply_application_capture(change(chosen.clone(), revision))
        .await
        .unwrap();
    let original_lease = native.lock().unwrap().active.clone().unwrap();
    let protection = Protection::new(
        id,
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    );
    engine
        .apply_claude_protection(Some(Arc::new(protection)), None)
        .await
        .unwrap();
    engine.protection_guard = None;
    assert!(crate::proxy::Backend::tun_enabled(&engine).await.unwrap());
    assert_eq!(native.lock().unwrap().owned, 0);
    assert_eq!(state(&engine).status, CaptureStatus::Protected);
    assert_eq!(state(&engine).snapshot.saved, chosen);
    assert!(
        engine
            .apply_application_capture(change(scope(ScopeMode::All, &[]), original.revision))
            .await
            .is_err()
    );

    engine.claude_protection(false).await.unwrap();
    let restored = state(&engine);
    assert_eq!(restored.snapshot.applied, original.applied);
    assert_ne!(restored.snapshot.revision, original.revision);
    assert_eq!(restored.applied_revision, Some(restored.snapshot.revision));
    let resumed_lease = native.lock().unwrap().active.clone();
    assert_ne!(resumed_lease.as_ref(), Some(&original_lease));
    let restored_interactively = native.lock().unwrap().prepared.last().unwrap().1;
    assert!(!restored_interactively);
    let stale = engine
        .apply_application_capture(change(chosen, original.revision))
        .await
        .unwrap_err();
    assert!(format!("{stale:#}").contains("refresh the scope"));
    assert!(!crate::proxy::Backend::tun_enabled(&engine).await.unwrap());
    assert_eq!(native.lock().unwrap().owned, 1);
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_windows_protection_can_exit_when_saved_scope_is_unavailable() {
    use crate::claude_check::protection::{Previous, Protection};

    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    engine.windows_tun = true;
    let native = native_adapter(&mut engine);
    let chosen = scope(ScopeMode::Only, &["A"]);
    let revision = state(&engine).snapshot.revision;
    engine
        .apply_application_capture(change(chosen.clone(), revision))
        .await
        .unwrap();
    let protection = Protection::new(
        id,
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    );
    engine
        .apply_claude_protection(Some(Arc::new(protection)), None)
        .await
        .unwrap();
    assert!(crate::proxy::Backend::tun_enabled(&engine).await.unwrap());
    native.lock().unwrap().identity_unavailable = true;
    let attempts = native.lock().unwrap().prepared.len();

    engine.claude_protection(false).await.unwrap();
    let restored = state(&engine);
    assert_eq!(restored.snapshot.saved, chosen);
    assert!(restored.snapshot.applied.is_none());
    assert_eq!(restored.status, CaptureStatus::Stopped);
    assert!(
        engine
            .store
            .read_settings()
            .unwrap()
            .claude_protection
            .is_none()
    );
    assert!(!crate::proxy::Backend::tun_enabled(&engine).await.unwrap());
    assert_eq!(native.lock().unwrap().prepared.len(), attempts);
}
