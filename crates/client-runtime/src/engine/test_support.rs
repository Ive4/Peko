use super::*;

pub(crate) fn fixture(store: Store) -> Engine {
    let settings = Settings::default();
    Engine {
        store,
        api: Api::new(&settings).unwrap(),
        settings,
        profiles: Vec::new(),
        geo_manifest: GeoManifest {
            version: "fixture".into(),
            updated: 0,
            installed_at: None,
            source: Default::default(),
            files: Vec::new(),
        },
        geo_updates: Default::default(),
        app_updates: Default::default(),
        subscription_updates: Default::default(),
        unreachable_recovery: Default::default(),
        subscription_failure: None,
        subscription_failure_revision: 0,
        resources: PathBuf::new(),
        child: None,
        launched_at: None,
        core_recovery: None,
        pac_server: Mutex::default(),
        pac_state: Default::default(),
        #[cfg(windows)]
        windows_tun: false,
        #[cfg(windows)]
        windows_tailscale_state: Mutex::default(),
        #[cfg(windows)]
        windows_capture_launch: None,
        #[cfg(target_os = "macos")]
        mac_tun: None,
        #[cfg(target_os = "macos")]
        retained_startup_proxy: false,
        #[cfg(target_os = "macos")]
        mac_dns_error: None,
        logs: Arc::new(Mutex::new(VecDeque::new())),
        readers: Vec::new(),
        log_pump: None,
        last_totals: None,
        version: String::new(),
        node_root: Mutex::new(None),
        rule_shortcut_cache: None,
        private_rule_sets: None,
        restore: Default::default(),
        extension_preview: None,
        backup_transfers: Default::default(),
        protection_guard: None,
        _instance_lock: None,
        remote: None,
        remote_running: false,
        remote_desktop_documents: false,
        runtime_receipt: Default::default(),
        capture: Default::default(),
        test_desktop: None,
        control_server: None,
        external_logs_until: None,
        view_revision: 0,
        request_diagnostics: Default::default(),
        network_monitor: Default::default(),
        last_diagnostic_log: Default::default(),
        controller_timeouts: Default::default(),
        last_unreachable_refresh: None,
    }
}

pub(crate) fn fixture_with_validator(store: Store) -> Engine {
    let mut engine = fixture(store);
    engine.test_desktop = Some(DesktopController {
        qualified: true,
        running: None,
        #[cfg(target_os = "linux")]
        start: None,
        system_proxy: Default::default(),
        validate: |_| Ok(()),
        validate_hook: None,
    });
    engine
}

pub(crate) fn own_diagnostics_fixture_process(engine: &mut Engine, test: &str) {
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    engine.child = Some(
        command
            .args(["--exact", "--ignored", test])
            .kill_on_drop(true)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
}

#[cfg(target_os = "macos")]
pub(crate) async fn stop_diagnostics_fixture_process(engine: &mut Engine) {
    // Stop the fixture without asking the privileged helper to restore system DNS.
    engine.child.take().unwrap().kill().await.unwrap();
    engine.reset_request_diagnostics();
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "Requires MEOW_TEST_RESOURCES pointing to a runnable Meow; uses loopback only"]
async fn daemon_restarts_a_crashed_core_without_a_client_poll() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::at(directory.path().to_path_buf()).unwrap();
    let mut engine = fixture(store.clone());
    engine.resources = std::env::var_os("MEOW_TEST_RESOURCES").unwrap().into();
    let mixed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    engine.settings.mixed_port = mixed.local_addr().unwrap().port();
    engine.settings.controller_port = controller.local_addr().unwrap().port();
    engine.settings.proxy_mode = ProxyMode::Off;
    engine.api = Api::new(&engine.settings).unwrap();
    let profile = uuid::Uuid::new_v4().to_string();
    std::fs::write(
        store.profile_path(&profile).unwrap(),
        "proxies: []\nrules: ['DOMAIN,blocked.fixture.invalid,REJECT', 'MATCH,DIRECT']\n",
    )
    .unwrap();
    engine.settings.active_profile = Some(profile);
    drop((mixed, controller));

    let owner = Arc::new(tokio::sync::Mutex::new(engine));
    crate::control::serve(&owner, crate::control::Owner::Daemon)
        .await
        .unwrap();
    let crashed = {
        let mut engine = owner.lock().await;
        engine.start_with_proxy_mode().await.unwrap();
        let child = engine.child.as_mut().unwrap();
        let pid = child.id().unwrap();
        child.start_kill().unwrap();
        pid
    };

    tokio::time::timeout(Duration::from_secs(16), async {
        loop {
            {
                let engine = owner.lock().await;
                if let Some(pid) = engine.child.as_ref().and_then(Child::id)
                    && pid != crashed
                {
                    let config: Value = engine.api.get("configs").await.unwrap();
                    assert_eq!(config["mixed-port"], engine.settings.mixed_port);
                    assert_eq!(config["tun"]["enable"], false);
                    let rules: Value = engine.api.get("rules").await.unwrap();
                    assert!(rules["rules"].as_array().unwrap().iter().any(|rule| {
                        rule["payload"] == "blocked.fixture.invalid" && rule["proxy"] == "REJECT"
                    }));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the owner must start a replacement core after the original exits");
    owner.lock().await.stop().await.unwrap();
}

pub(super) type ValidateHook = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;

#[derive(Clone)]
pub(super) enum TestValidator {
    Fn(fn(&str) -> Result<()>),
    Hook(ValidateHook),
}

pub(super) struct DesktopController {
    pub qualified: bool,
    pub running: Option<bool>,
    #[cfg(target_os = "linux")]
    pub start: Option<fn(&mut Engine) -> Result<()>>,
    pub system_proxy: Mutex<DesktopSystemProxy>,
    pub validate: fn(&str) -> Result<()>,
    pub validate_hook: Option<ValidateHook>,
}

pub(super) struct DesktopSystemProxy {
    pub mode: ProxyMode,
    pub reject_next_enable: bool,
    #[cfg(windows)]
    pub block_settings_commit: bool,
    #[cfg(windows)]
    settings_guard: Option<std::fs::File>,
}

impl Default for DesktopSystemProxy {
    fn default() -> Self {
        Self {
            mode: ProxyMode::Off,
            reject_next_enable: false,
            #[cfg(windows)]
            block_settings_commit: false,
            #[cfg(windows)]
            settings_guard: None,
        }
    }
}

impl DesktopSystemProxy {
    pub fn set(&mut self, mode: ProxyMode, _store: &Store) -> Result<()> {
        self.mode = mode;
        if mode != ProxyMode::Off && std::mem::take(&mut self.reject_next_enable) {
            bail!("fixture rejected system proxy acquisition after enabling");
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            self.settings_guard = if mode != ProxyMode::Off && self.block_settings_commit {
                Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                        .open(_store.root.join("settings.json"))?,
                )
            } else {
                None
            };
        }
        Ok(())
    }
}
