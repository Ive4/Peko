use crate::args::Args;
use anyhow::{Context, Result, bail, ensure};
use peko_client_core::config::Language;
use peko_client_runtime::{
    config::Store,
    control::{self, Command, Meta, Owner, Poll, Remote},
    engine::{Engine, Scope},
};
use serde::de::DeserializeOwned;
#[cfg(not(windows))]
use std::process::Stdio;
use std::{fs, path::PathBuf, process::Command as Process, sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[derive(Debug)]
pub struct Unavailable(pub String);
impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Unavailable {}

pub(crate) const RUNNING_BACKEND_UNREACHABLE: &str = "存活的后台暂时不可达，请先保留排障现场";
pub(crate) const RUNNING_BACKEND_UNREACHABLE_EN: &str =
    "The running backend is temporarily unreachable; preserve the diagnostic state";

pub fn store(args: &Args) -> Result<Store> {
    Store::at(data_root(args)?)
}
pub fn data_root(args: &Args) -> Result<PathBuf> {
    match args.get("data-dir") {
        Some(path) => absolute(path),
        None => Store::default_root(),
    }
}
pub fn absolute(path: &str) -> Result<PathBuf> {
    let path = PathBuf::from(path);
    Ok(if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    })
}
pub fn timeout(args: &Args) -> Result<Duration> {
    let value = args.number("timeout", 300, 3600)?;
    ensure!(
        value > 0,
        "{}",
        args.language()
            .text("--timeout 必须大于 0", "--timeout must be greater than 0")
    );
    Ok(Duration::from_secs(value as u64))
}

async fn reachable(store: &Store, remote: &Remote, language: Language) -> Result<bool> {
    match remote.request::<Meta>(Command::Meta).await {
        Ok(_) => Ok(true),
        Err(error) if owner_locked(store).await? => Err(error.context(Unavailable(
            language
                .text(RUNNING_BACKEND_UNREACHABLE, RUNNING_BACKEND_UNREACHABLE_EN)
                .into(),
        ))),
        Err(_) => Ok(false),
    }
}

async fn discover_remote(store: &Store, timeout: Duration) -> Result<Option<Remote>> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || Remote::discover(&store, timeout)).await?
}

pub(crate) async fn discover_reachable(
    store: &Store,
    timeout: Duration,
    language: impl FnOnce() -> Language,
) -> Result<Option<Remote>> {
    if let Some(remote) = discover_remote(store, timeout).await?
        && reachable(store, &remote, language()).await?
    {
        return Ok(Some(remote));
    }
    Ok(None)
}

pub async fn observed_snapshot(args: &Args, scope: Scope) -> Result<Option<(Remote, Poll)>> {
    let store = Store {
        root: data_root(args)?,
    };
    let Some(remote) = discover_remote(&store, timeout(args)?).await? else {
        return Ok(None);
    };
    match remote
        .request(Command::Snapshot {
            scope,
            header: true,
        })
        .await
    {
        Ok(snapshot) => Ok(Some((remote, snapshot))),
        Err(error) => {
            if reachable(&store, &remote, args.language()).await? {
                Err(error)
            } else {
                Ok(None)
            }
        }
    }
}

pub async fn connect(args: &Args, spawn: bool) -> Result<Option<Remote>> {
    let root = data_root(args)?;
    let store = if spawn {
        tokio::task::spawn_blocking(move || Store::at(root)).await??
    } else {
        Store { root }
    };
    let timeout = timeout(args)?;
    if let Some(remote) = discover_reachable(&store, timeout, || args.language()).await? {
        return Ok(Some(remote));
    }
    if !spawn {
        return Ok(None);
    }
    let log = store.root.join("daemon.log");
    let file = open_daemon_log(log.clone()).await?;
    let mut process = Process::new(std::env::current_exe()?);
    process
        .args(["run", "--no-core", "--quiet", "--data-dir"])
        .arg(&store.root);
    if let Some(path) = args.get("resources") {
        process.arg("--resources").arg(absolute(path)?);
    }
    #[cfg(not(windows))]
    process
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(file);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        process.process_group(0);
    }
    #[cfg(windows)]
    let mut child = peko_client_runtime::platform::spawn_background_console(
        std::path::Path::new(process.get_program()),
        &process
            .get_args()
            .map(std::ffi::OsStr::to_owned)
            .collect::<Vec<_>>(),
        &file,
    )?;
    #[cfg(not(windows))]
    let mut child = process.spawn().context(
        args.language()
            .text("启动无界面后台失败", "Failed to start the headless backend"),
    )?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(remote) = discover_remote(&store, timeout).await?
            && remote.request::<Meta>(Command::Meta).await.is_ok()
        {
            return Ok(Some(remote));
        }
        if let Some(status) = child.try_wait()? {
            let owner_store = store.clone();
            if tokio::task::spawn_blocking(move || owner_store.instance_lock().is_ok()).await? {
                bail!(Unavailable(match args.language() {
                    Language::SimplifiedChinese =>
                        format!("后台启动失败（{status}）；请查看 {}", log.display()),
                    _ => format!("Backend startup failed ({status}); see {}", log.display()),
                }));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(Unavailable(match args.language() {
                Language::SimplifiedChinese =>
                    format!("等待后台启动超时；请查看 {}", log.display()),
                _ => format!("Timed out waiting for the backend; see {}", log.display()),
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open_daemon_log(log: PathBuf) -> Result<fs::File> {
    tokio::task::spawn_blocking(move || {
        if fs::metadata(&log).is_ok_and(|metadata| metadata.len() > 2 * 1024 * 1024) {
            fs::remove_file(&log)?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Ok(file)
    })
    .await?
}

async fn owner_locked(store: &Store) -> Result<bool> {
    let path = store.root.join("instance.lock");
    tokio::task::spawn_blocking(move || {
        let file = match fs::OpenOptions::new().read(true).open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).context("无法检查后台的占用锁"),
        };
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(fs::TryLockError::WouldBlock) => Ok(true),
            Err(error) => Err(error).context("无法检查后台的占用锁"),
        }
    })
    .await?
}
pub async fn remote(args: &Args) -> Result<Remote> {
    connect(args, true)
        .await?
        .context(args.language().text("后台不可用", "Backend unavailable"))
}
pub async fn request<T: DeserializeOwned + Send + 'static>(
    args: &Args,
    operation: Command,
) -> Result<T> {
    remote(args).await?.request(operation).await
}
pub async fn meta(args: &Args) -> Result<Meta> {
    request(args, Command::Meta).await
}
pub async fn live(args: &Args) -> Result<Meta> {
    prepare_start(args).await?;
    let _: serde_json::Value = request(args, Command::Start).await?;
    meta(args).await
}
pub async fn prepare_start(args: &Args) -> Result<()> {
    let state = meta(args).await?;
    if start_requires_authorization(state.running, args.path == "restart", &state.settings)? {
        authorize_tun(args).await?;
    }
    Ok(())
}

fn start_requires_authorization(
    running: bool,
    restarting: bool,
    settings: &peko_client_runtime::config::Settings,
) -> Result<bool> {
    if restarting {
        settings.require_mutable()?;
    }
    Ok((!running || restarting)
        && (settings.proxy_selection().tun || settings.claude_protection.is_some()))
}
pub async fn authorize_tun(args: &Args) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let resources = match args.get("resources") {
            Some(path) => absolute(path)?,
            None => peko_client_runtime::assets::discover()?,
        };
        let core = peko_client_runtime::assets::core_path(&resources)?;
        tokio::task::spawn_blocking(move || {
            peko_client_runtime::platform::authorize_tun_terminal(&core)
        })
        .await??;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = args;
    Ok(())
}

/// One owner per data directory; the GUI can attach to this owner later.
pub async fn run(args: &Args) -> Result<()> {
    let store = store(args)?;
    if connect(args, false).await?.is_some() {
        bail!(
            "{}",
            args.language().text(
                "这个数据目录已有 GUI 或后台；请使用 peko-cli status/start",
                "This data directory already has a GUI or backend; use peko-cli status/start",
            )
        );
    }
    let resources = args.get("resources").map(absolute).transpose()?;
    let engine = tokio::task::spawn_blocking(move || match resources {
        Some(path) => Engine::with_resources(store, path),
        None => Engine::new(store),
    })
    .await??;
    ensure!(
        !engine.is_remote(),
        "{}",
        args.language().text(
            "已有其他进程先启动后台，请使用 peko-cli status",
            "Another process started the backend first; use peko-cli status"
        )
    );
    let engine = Arc::new(Mutex::new(engine));
    control::serve(&engine, Owner::Daemon).await?;
    let mut shutdown = engine
        .lock()
        .await
        .shutdown_signal()
        .context(args.language().text(
            "后台未创建控制端点",
            "The backend did not create a control endpoint",
        ))?;
    if !args.flag("no-core") {
        let state = engine.lock().await.settings.clone();
        if state.proxy_selection().tun || state.claude_protection.is_some() {
            authorize_tun(args).await?;
        }
        let mut owner = engine.lock().await;
        owner.start_with_proxy_mode().await?;
    }
    if !args.flag("quiet") {
        eprintln!(
            "{}",
            args.language().text(
                "Peko 后台已运行；Ctrl+C 恢复网络后退出",
                "Peko backend is running; press Ctrl+C to restore the network and exit",
            )
        );
    }
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut delay_at = tokio::time::Instant::now();
    let mut delay_job: Option<tokio::task::JoinHandle<()>> = None;
    let interrupt = interrupted();
    tokio::pin!(interrupt);
    loop {
        tokio::select! {
            biased;
            result = &mut interrupt => { result?; break; },
            result = shutdown.changed() => { if result.is_err() || *shutdown.borrow() { break; } },
            _ = tick.tick() => {
                let mut owner = engine.lock().await;
                if let Err(error) = owner.poll(Scope::Other).await { owner.record_failure(&format!("{error:#}")); }
                let minutes = owner.settings.delay_interval_minutes;
                if (!owner.running() || minutes == 0 || owner.settings.claude_protection.is_some())
                    && let Some(job) = delay_job.take() {
                    job.abort();
                }
                if delay_job.as_ref().is_some_and(|job| job.is_finished()) {
                    delay_job = None;
                }
                if owner.running() && minutes > 0 && owner.settings.claude_protection.is_none()
                    && delay_job.is_none()
                    && delay_at.elapsed() >= Duration::from_secs(u64::from(minutes)*60) {
                    // The owning process schedules this once. Network probes must
                    // not hold the engine lock and block an attached GUI or stop.
                    let api = owner.api.clone();
                    let shared = engine.clone();
                    delay_job = Some(tokio::spawn(async move {
                        match peko_client_core::runtime::diagnostics::track(
                            "delay",
                            true,
                            api.delay_all_nodes(),
                        )
                        .await
                        {
                            Ok(delays) => {
                                shared.lock().await.invalidate_views();
                                if !delays.is_empty()
                                    && delays.values().all(|delay| *delay == 0)
                                    && let Err(error) = Engine::recover_unreachable_shared(&shared).await
                                {
                                    shared.lock().await.record_failure(&format!(
                                        "节点状态复测未完成，已保留网络设置：{error:#}"
                                    ));
                                }
                            }
                            Err(error) => shared.lock().await.record_failure(&format!("定时测速失败：{error:#}")),
                        }
                    }));
                    delay_at = tokio::time::Instant::now();
                }
            }
        }
    }
    if let Some(job) = delay_job {
        job.abort();
    }
    let mut owner = engine.lock().await;
    let closing = control::request_gui_exit(&owner.store);
    owner.stop_for_exit().await?;
    closing?;
    Ok(())
}
pub async fn interrupted() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result=tokio::signal::ctrl_c()=>{result?;}, _=terminate.recv()=>{} }
    }
    #[cfg(not(unix))]
    if let Err(error) = tokio::signal::ctrl_c().await {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            return Err(error.into());
        }
        // Windowless Windows login processes have no console control source.
        // Their graceful shutdown comes from the authenticated control endpoint.
        std::future::pending::<()>().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_runtime::{config::Settings, engine::ProxyMode};

    #[test]
    fn inspection_does_not_initialize_a_missing_data_directory() {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let temporary = tempfile::tempdir().unwrap();
                let root = temporary.path().join("absent");
                let args = crate::args::parse([
                    "node".into(),
                    "list".into(),
                    "--data-dir".into(),
                    root.to_string_lossy().into_owned(),
                ])
                .unwrap();

                let (started, ready) = tokio::sync::oneshot::channel();
                let (release, held) = std::sync::mpsc::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    held.recv().unwrap();
                });
                ready.await.unwrap();
                let mut inspection = std::pin::pin!(connect(&args, false));
                let first_poll =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(inspection.as_mut().poll(cx)))
                        .await;
                release.send(()).unwrap();
                blocker.await.unwrap();
                assert!(first_poll.is_pending(), "endpoint inspection must yield");
                assert!(inspection.await.unwrap().is_none());
                assert!(
                    observed_snapshot(&args, Scope::Other)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(!root.exists());
            });
    }

    #[tokio::test]
    async fn daemon_log_appends_at_the_limit_and_replaces_an_oversized_file() {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("daemon.log");
        let limit = 2 * 1024 * 1024;
        let existing = fs::File::create(&path).unwrap();
        existing.set_len(limit).unwrap();
        #[cfg(unix)]
        existing
            .set_permissions(fs::Permissions::from_mode(0o644))
            .unwrap();
        drop(existing);

        let mut log = open_daemon_log(path.clone()).await.unwrap();
        #[cfg(unix)]
        assert_eq!(log.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        log.write_all(b"\n").unwrap();
        assert_eq!(log.metadata().unwrap().len(), limit + 1);
        drop(log);

        let log = open_daemon_log(path).await.unwrap();
        assert_eq!(log.metadata().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn observing_the_owner_lock_neither_creates_it_nor_steals_it() {
        let temporary = tempfile::tempdir().unwrap();
        let store = Store {
            root: temporary.path().to_owned(),
        };
        assert!(!owner_locked(&store).await.unwrap());
        assert!(!store.root.join("instance.lock").exists());
        let owner = store.instance_lock().unwrap();
        assert!(owner_locked(&store).await.unwrap());
        drop(owner);
        assert!(!owner_locked(&store).await.unwrap());
    }

    #[test]
    fn restart_authorizes_before_stopping_a_running_tun_but_start_reuses_it() {
        for mode in [ProxyMode::Off, ProxyMode::System, ProxyMode::Tun] {
            let settings = Settings {
                proxy_mode: mode,
                ..Default::default()
            };
            for (running, restarting) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                assert_eq!(
                    start_requires_authorization(running, restarting, &settings).unwrap(),
                    mode == ProxyMode::Tun && (!running || restarting),
                    "{mode:?}, running={running}, restarting={restarting}"
                );
            }
        }
    }

    #[test]
    fn protected_restart_is_rejected_before_authorization_but_start_can_recover() {
        use peko_client_core::claude_check::protection::{Previous, Protection};
        let settings = Settings {
            claude_protection: Some(Arc::new(Protection::new(
                uuid::Uuid::new_v4().to_string(),
                "protected".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Default::default(),
                },
            ))),
            ..Default::default()
        };
        for running in [false, true] {
            let error = start_requires_authorization(running, true, &settings).unwrap_err();
            assert!(error.to_string().contains("Claude 保护"));
            assert_eq!(
                start_requires_authorization(running, false, &settings).unwrap(),
                !running
            );
        }
    }
}
