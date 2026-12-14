use super::*;
use peko_client_core::config::backup::{
    PortableProfile, PortableSettings, PortableSnapshot, RestoreScope,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

const SOURCE: &str = "proxies: []\nrules: ['MATCH,DIRECT']\n";
const UPDATED: &str =
    "proxies: []\nrules: ['DOMAIN,restored.example.test,DIRECT', 'MATCH,DIRECT']\n";
const INCOMING: &str = "00000000-0000-4000-8000-000000000009";

#[derive(Default)]
struct Host {
    reloads: Mutex<Vec<bool>>,
    reject_ipv4: AtomicBool,
    generation: AtomicU64,
    controller: Option<Arc<Controller>>,
}

impl NativeHost for Host {
    fn request(&self, value: Value) -> Result<Value> {
        if value["op"] == "state" && self.controller.is_some() {
            return Ok(json!({"running":true}));
        }
        if value["op"] == "backup-generation" {
            return Ok(json!({"generation": self.generation.load(Ordering::Relaxed)}));
        }
        if value["op"] == "reload" {
            if value["backup_generation"]
                .as_u64()
                .is_some_and(|generation| generation != self.generation.load(Ordering::Relaxed))
            {
                return Ok(json!({"expired":true}));
            }
            let ipv6 = value["ipv6"].as_bool().unwrap();
            self.reloads.lock().unwrap().push(ipv6);
            if let Some(controller) = &self.controller {
                *controller.selected.lock().unwrap() = "DIRECT".into();
            }
            ensure!(
                ipv6 || !self.reject_ipv4.load(Ordering::Relaxed),
                "native reload rejected"
            );
            return Ok(json!({"generation":self.generation.fetch_add(1, Ordering::Relaxed) + 1}));
        }
        Ok(json!({}))
    }
}

#[derive(Default)]
struct Controller {
    selected: Mutex<String>,
    writes: Mutex<Vec<String>>,
    stop: AtomicBool,
    rejected_writes: AtomicU64,
}

impl Controller {
    fn run(self: Arc<Self>, listener: TcpListener, credential: String) -> thread::JoinHandle<()> {
        listener.set_nonblocking(true).unwrap();
        thread::spawn(move || {
            while !self.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => self.respond(stream, &credential),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("backup controller fixture failed: {error}"),
                }
            }
        })
    }

    fn respond(&self, mut stream: TcpStream, credential: &str) {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = BufReader::new(&stream);
        let mut first = String::new();
        request.read_line(&mut first).unwrap();
        let mut authorized = false;
        let mut length = 0;
        loop {
            let mut line = String::new();
            if request.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.trim().split_once(':') {
                if key.eq_ignore_ascii_case("Authorization") {
                    authorized = value.trim().strip_prefix("Bearer ") == Some(credential);
                }
                if key.eq_ignore_ascii_case("Content-Length") {
                    length = value.trim().parse().unwrap();
                }
            }
        }
        let mut body = vec![0; length];
        request.read_exact(&mut body).unwrap();
        let (status, response) = if !authorized {
            ("401 Unauthorized", String::new())
        } else if first.starts_with("GET /proxies ") {
            let payload = json!({"proxies": {"Keep": {
                "type":"Selector", "now": self.selected.lock().unwrap().as_str(), "all":["DIRECT","REJECT"]
            }}});
            ("200 OK", payload.to_string())
        } else if first.starts_with("PUT /proxies/Keep ") {
            let payload: Value = serde_json::from_slice(&body).unwrap();
            let node = payload["name"].as_str().unwrap().to_owned();
            self.writes.lock().unwrap().push(node.clone());
            if self
                .rejected_writes
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                ("503 Service Unavailable", String::new())
            } else {
                *self.selected.lock().unwrap() = node;
                ("204 No Content", String::new())
            }
        } else {
            ("404 Not Found", String::new())
        };
        write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
    }
}

#[test]
fn mobile_backup_requires_a_new_preview_when_the_core_is_reloaded() {
    let root = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::default());
    let mut session = Session::open(root.path().into(), host.clone()).unwrap();
    session.initialize().unwrap();
    let preview = session
        .prepare_backup_restore(
            archive(&session, INCOMING),
            RestoreScope::PortableSettingsAndProfiles,
        )
        .unwrap();
    host.generation.fetch_add(1, Ordering::Relaxed);

    assert!(
        session
            .apply_backup_restore(preview)
            .unwrap_err()
            .is::<super::backup::PreviewExpired>()
    );
    assert!(host.reloads.lock().unwrap().is_empty());
    assert!(!session.store.profile_path(INCOMING).unwrap().exists());
}

#[test]
fn mobile_backup_tracks_inactive_local_rule_provider_paths() {
    let root = tempfile::tempdir().unwrap();
    let mut session = Session::open(root.path().into(), Arc::new(Host::default())).unwrap();
    let path = session.store.runtime().join("rule-providers");
    std::fs::create_dir(&path).unwrap();
    let provider = path.join("fixture.yaml");
    std::fs::write(&provider, "payload: ['DOMAIN,first.example.test']\n").unwrap();
    let source = "proxies: []\nrule-providers:\n  fixture: {type: file, path: rule-providers/fixture.yaml, behavior: classical}\nrules: ['RULE-SET,fixture,DIRECT', 'MATCH,DIRECT']\n";
    session
        .save_profile_content(None, "Local", "", source.into(), None, None)
        .unwrap();
    let mut snapshot = archive(&session, INCOMING);
    snapshot.profiles.clear();
    let preview = session
        .prepare_backup_restore(snapshot, RestoreScope::PortableSettingsAndProfiles)
        .unwrap();
    std::fs::write(provider, "payload: ['DOMAIN,second.example.test']\n").unwrap();

    assert!(
        session
            .apply_backup_restore(preview)
            .unwrap_err()
            .is::<super::backup::PreviewExpired>()
    );
    assert!(session.store.read_settings().unwrap().ipv6);
}

#[test]
fn mobile_backup_rejects_inactive_profiles_before_issuing_a_restore_preview() {
    struct Validate;
    impl NativeHost for Validate {
        fn request(&self, value: Value) -> Result<Value> {
            assert_ne!(value["op"], "reload");
            Ok(json!({}))
        }

        fn validate_backup_runtime(&self, _: &std::path::Path, config: &str) -> Result<()> {
            ensure!(!config.contains("no-such-proxy"), "unsupported proxy type");
            Ok(())
        }
    }

    let root = tempfile::tempdir().unwrap();
    let session = Session::open(root.path().into(), Arc::new(Validate)).unwrap();
    let profiles_path = session.store.root.join("profiles.json");
    let settings_path = session.store.root.join("settings.json");
    let original_profiles = std::fs::read(&profiles_path).unwrap();
    let original_settings = std::fs::read(&settings_path).unwrap();
    let mut snapshot = archive(&session, INCOMING);
    snapshot.profiles[0].source_yaml =
        "strict: true\nproxies: [{name: offline, type: no-such-proxy}]\nrules: ['MATCH,DIRECT']\n"
            .into();

    let Err(error) = session.prepare_backup_restore(snapshot, RestoreScope::ProfilesOnly) else {
        panic!("An inactive invalid profile received a restore preview");
    };
    assert_eq!(error.to_string(), "unsupported proxy type");
    assert!(!session.store.profile_path(INCOMING).unwrap().exists());
    assert_eq!(std::fs::read(profiles_path).unwrap(), original_profiles);
    assert_eq!(std::fs::read(settings_path).unwrap(), original_settings);
    assert!(!core::profile_transaction::pending(&session.store.root).unwrap());
}

fn archive(session: &Session, profile_id: &str) -> PortableSnapshot {
    let mut settings = PortableSettings::from(&session.settings);
    settings.ipv6 = false;
    PortableSnapshot {
        profiles: vec![PortableProfile {
            profile_id: profile_id.to_owned(),
            name: "Same".to_owned(),
            remote_url: None,
            source_yaml: UPDATED.to_owned(),
            rules: None,
        }],
        settings: Some(settings),
        global_override: None,
    }
}

#[test]
fn mobile_backup_preview_preserves_existing_configuration() {
    let root = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::default());
    let mut session = Session::open(root.path().into(), host.clone()).unwrap();
    session
        .save_profile_content(None, "Same", "", SOURCE.into(), None, None)
        .unwrap();
    let before = session.settings.clone();
    let added = session.store.profile_path(INCOMING).unwrap();
    let snapshot = archive(&session, INCOMING);

    let preview = session
        .prepare_backup_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .unwrap();
    assert_eq!(preview.summary.profiles_to_add, 1);
    assert_eq!(preview.summary.profiles_to_update, 0);
    assert_eq!(preview.summary.renamed, ["Same (2)"]);
    assert!(!added.exists());
    drop(preview);
    assert_eq!(session.store.load_settings().unwrap(), before);
    assert!(!added.exists());

    let preview = session
        .prepare_backup_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .unwrap();
    session.apply_backup_restore(preview).unwrap();
    assert_eq!(session.store.load_settings().unwrap(), before);
    assert_eq!(std::fs::read_to_string(added).unwrap(), UPDATED);
    let count = session.profiles.len();

    let preview = session
        .prepare_backup_restore(snapshot, RestoreScope::PortableSettingsAndProfiles)
        .unwrap();
    assert_eq!(preview.summary.profiles_to_add, 0);
    assert_eq!(preview.summary.profiles_to_update, 1);
    session.apply_backup_restore(preview).unwrap();
    assert_eq!(session.profiles.len(), count);
    let after = session.store.load_settings().unwrap();
    assert!(!after.ipv6);
    assert_eq!(after.active_profile, before.active_profile);
    assert_eq!(after.controller_port, before.controller_port);
    assert!(after.secret == before.secret);
    assert!(host.reloads.lock().unwrap().is_empty());
}

#[test]
fn mobile_backup_requires_a_new_preview_after_preferences_change() {
    let root = tempfile::tempdir().unwrap();
    let mut session = Session::open(root.path().into(), Arc::new(Host::default())).unwrap();
    let preview = session
        .prepare_backup_restore(
            archive(&session, INCOMING),
            RestoreScope::PortableSettingsAndProfiles,
        )
        .unwrap();
    let mut changed = session.settings.clone();
    changed.text_scale = 120;
    session.save_preferences(changed.clone()).unwrap();

    assert!(session.apply_backup_restore(preview).is_err());
    assert_eq!(session.store.load_settings().unwrap(), changed);
    assert!(!session.store.profile_path(INCOMING).unwrap().exists());
}

#[test]
fn mobile_backup_replays_live_selection_after_apply() {
    check_live_selection(false, 0);
}

#[test]
fn mobile_backup_replays_live_selection_after_rollback() {
    check_live_selection(true, 0);
}

#[test]
fn mobile_backup_distinguishes_recovered_and_failed_selection_replay() {
    check_live_selection(false, 1);
    check_live_selection(false, 2);
}

fn check_live_selection(reject: bool, rejected_writes: u64) {
    let root = tempfile::tempdir().unwrap();
    let controller = Arc::new(Controller::default());
    let host = Arc::new(Host {
        controller: Some(controller.clone()),
        ..Default::default()
    });
    let mut session = Session::open(root.path().into(), host.clone()).unwrap();
    let source = "proxies: []\nprofile: {store-selected: false}\nproxy-groups: [{name: Keep, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Keep']\n";
    session
        .save_profile_content(None, "Same", "", source.into(), None, None)
        .unwrap();
    let id = session.profiles.last().unwrap().id.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut settings = session.settings.clone();
    settings.active_profile = Some(id.clone());
    settings.controller_port = listener.local_addr().unwrap().port();
    settings.ipv6 = true;
    session.commit_settings(settings).unwrap();
    session.initialize().unwrap();
    let old_settings = session.settings.clone();
    let profile = session.store.profile_path(&id).unwrap();
    let runtime = session.store.runtime().join("config.yaml");
    let old_runtime = std::fs::read(&runtime).unwrap();
    host.reject_ipv4.store(reject, Ordering::Relaxed);
    controller
        .rejected_writes
        .store(rejected_writes, Ordering::Relaxed);
    *controller.selected.lock().unwrap() = "REJECT".into();
    let server = controller
        .clone()
        .run(listener, session.settings.secret.clone());

    let mut snapshot = archive(&session, &id);
    let new_source = format!("{source}# imported revision\n");
    snapshot.profiles[0].source_yaml = new_source.clone();
    let preview = session
        .prepare_backup_restore(snapshot, RestoreScope::PortableSettingsAndProfiles)
        .unwrap();
    let result = session.apply_backup_restore(preview);
    controller.stop.store(true, Ordering::Relaxed);
    server.join().unwrap();

    if reject || rejected_writes != 0 {
        assert_eq!(
            *result
                .unwrap_err()
                .downcast_ref::<core::config::documents::Recovery>()
                .unwrap(),
            if rejected_writes == 2 {
                core::config::documents::Recovery::RuntimeFailed
            } else {
                core::config::documents::Recovery::Restored
            }
        );
        assert_eq!(session.store.load_settings().unwrap(), old_settings);
        assert_eq!(std::fs::read_to_string(profile).unwrap(), source);
        assert_eq!(std::fs::read(runtime).unwrap(), old_runtime);
        assert_eq!(*host.reloads.lock().unwrap(), [false, true]);
    } else {
        result.unwrap();
        assert!(!session.store.read_settings().unwrap().ipv6);
        assert_eq!(std::fs::read_to_string(profile).unwrap(), new_source);
        assert_eq!(*host.reloads.lock().unwrap(), [false]);
    }
    assert_eq!(
        *controller.selected.lock().unwrap(),
        if rejected_writes == 2 {
            "DIRECT"
        } else {
            "REJECT"
        }
    );
    assert_eq!(
        *controller.writes.lock().unwrap(),
        vec!["REJECT"; if rejected_writes == 0 { 1 } else { 2 }]
    );
    assert!(!core::profile_transaction::pending(&session.store.root).unwrap());
}
