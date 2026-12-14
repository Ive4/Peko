//! A demand-start Windows service owns only the fixed, verified Meow core and driver.
//! The GUI and its bridge retain the user's ordinary token across every launch.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{GetProcessId, WaitForSingleObject},
    },
    UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
};
#[path = "../application_capture.rs"]
pub(crate) mod application_capture;
mod capture;
pub(crate) mod capture_launch;
mod cli_path;
mod pipe;
mod reservations;
mod rundown;
mod runtime;
mod scm;
mod security;
#[allow(unused_imports)]
pub(crate) use rundown::pending as pending_capture_rundown;
const NAME: &str = "Peko.Network";
static STOP: AtomicBool = AtomicBool::new(false);
static STOP_WHEN_IDLE: AtomicBool = AtomicBool::new(false);

fn process_exited(handle: &security::Handle) -> bool {
    // SAFETY: Callers own the process handle for the duration of this query.
    unsafe { WaitForSingleObject(handle.raw(), 0) == 0 }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: u8,
    directory: PathBuf,
    config: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture: Option<capture::Request>,
    #[serde(default, skip_serializing_if = "is_false")]
    reserve_capture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_rundown: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserve_config_digest: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "is_false")]
    stop_when_idle: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}
#[derive(Default, Serialize, Deserialize)]
struct Event {
    line: Option<String>,
    exit: Option<i32>,
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture: Option<(uuid::Uuid, u8)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_diagnostics: Option<(uuid::Uuid, capture::Counts)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_prepare_failure: Option<(uuid::Uuid, CapturePrepareFailure)>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CapturePrepareFailure {
    Resources,
    Snapshot,
}

impl CapturePrepareFailure {
    fn message(self) -> &'static str {
        match self {
            Self::Resources => {
                "Windows capture could not reserve authorized identities and resources"
            }
            Self::Snapshot => {
                "Windows capture could not prepare its privileged configuration snapshot"
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureControl {
    generation: uuid::Uuid,
    command: u8,
}

pub fn installed() -> bool {
    scm::exists()
}
pub fn installed_directory() -> Result<PathBuf> {
    security::installed_directory()
}

#[derive(Debug, Default)]
pub(crate) struct ServiceDiagnostic {
    pub(crate) service_state: Option<u32>,
    pub(crate) service_error: Option<String>,
    pub(crate) installed_launcher: bool,
    pub(crate) launcher_matches: Option<bool>,
    pub(crate) bundle_matches: Option<bool>,
    pub(crate) installed_core_valid: Option<bool>,
    pub(crate) resources_core_valid: Option<bool>,
}

pub(crate) fn diagnose(resources: Option<&Path>) -> ServiceDiagnostic {
    let mut diag = ServiceDiagnostic::default();
    match scm::query_state() {
        Ok(state) => diag.service_state = state,
        Err(error) => diag.service_error = Some(format!("{error:#}")),
    }
    if let Some(res) = resources {
        diag.resources_core_valid = Some(runtime::verify_core(res).is_ok());
    }
    let Ok(root) = installed_directory() else {
        return diag;
    };
    let installed = root.join("peko-tun-launcher.exe");
    diag.installed_launcher = installed.is_file();
    diag.installed_core_valid = Some(runtime::verify_core(&root).is_ok());
    if let Some(res) = resources {
        diag.bundle_matches = Some(runtime::matches_bundle(&root, res));
        let source = res.with_file_name("peko-tun-launcher.exe");
        if diag.installed_launcher && source.is_file() {
            diag.launcher_matches = Some(
                crate::file_hash::hash_file(&source)
                    .ok()
                    .zip(crate::file_hash::hash_file(&installed).ok())
                    .is_some_and(|(expected, actual)| expected == actual),
            );
        }
    }
    diag
}

/// Prepare the existing machine service without elevating the GUI. The
/// exceptional install/repair path elevates only the fixed helper executable.
pub fn ensure_available(source: &Path, interactive: bool) -> Result<()> {
    let root = installed_directory()?;
    let installed = root.join("peko-tun-launcher.exe");
    let resources = source
        .parent()
        .context("无法定位 Windows 网络助手安装资源")?
        .join("resources");
    ensure!(
        !resources.join(".meow-update").exists(),
        "Meow 内核更新尚未完成，请检查安装资源"
    );
    let current = scm::exists()
        && installed.is_file()
        && crate::file_hash::hash_file(source).is_ok_and(|source| {
            crate::file_hash::hash_file(&installed).is_ok_and(|installed| source == installed)
        })
        && runtime::matches_bundle(&root, &resources);
    if !current {
        ensure!(
            interactive,
            "Windows TUN 助手需要安装或修复，请打开客户端并点击 TUN 模式授权一次"
        );
        runtime::verify_core(&resources)
            .context("Windows TUN 需要完整的 Meow 和 Wintun 安装资源")?;
        let file = security::wide(source);
        let verb = security::wide("runas");
        let parameters = security::wide("--windows-service-install");
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = 0;
        ensure!(
            unsafe { ShellExecuteExW(&mut info) } != 0,
            "网络助手授权未完成：{}",
            std::io::Error::last_os_error()
        );
        let process = security::Handle::new(info.hProcess)?;
        ensure!(
            unsafe { WaitForSingleObject(process.raw(), 60_000) } == 0,
            "网络助手安装未完成，请稍后重试"
        );
        let mut code = 1;
        unsafe {
            windows_sys::Win32::System::Threading::GetExitCodeProcess(process.raw(), &mut code);
        }
        ensure!(
            code == 0,
            "网络助手安装失败，请运行安装程序修复（错误 {code}）"
        );
    }
    scm::start()
}

pub fn command() -> Result<tokio::process::Command> {
    helper_command("--windows-bridge")
}

fn helper_command(entry: &str) -> Result<tokio::process::Command> {
    let mut command =
        tokio::process::Command::new(installed_directory()?.join("peko-tun-launcher.exe"));
    command
        .arg(entry)
        .kill_on_drop(true)
        .creation_flags(0x08000000);
    Ok(command)
}

fn lines(reader: impl Read, sender: std::sync::mpsc::SyncSender<Event>) {
    let mut reader = std::io::BufReader::new(reader);
    let mut bytes = Vec::with_capacity(4096);
    loop {
        bytes.clear();
        let Ok(count) = reader.by_ref().take(8192).read_until(b'\n', &mut bytes) else {
            break;
        };
        if count == 0 {
            break;
        }
        if bytes.last() != Some(&b'\n') && count == 8192 {
            loop {
                let Ok(chunk) = reader.fill_buf() else {
                    return;
                };
                if chunk.is_empty() {
                    break;
                }
                let end = chunk.iter().position(|&b| b == b'\n');
                let used = end.map_or(chunk.len(), |p| p + 1);
                reader.consume(used);
                if end.is_some() {
                    break;
                }
            }
        }
        let line: String = String::from_utf8_lossy(&bytes)
            .trim_end_matches(['\r', '\n'])
            .chars()
            .take(4096)
            .collect();
        if sender
            .send(Event {
                line: Some(line),
                ..Default::default()
            })
            .is_err()
        {
            break;
        }
    }
}

fn lease(
    pipe: &mut pipe::Pipe,
    core_writer: &Mutex<()>,
    capture_writer: &Mutex<()>,
    reservations: &Mutex<reservations::Reservations>,
) -> Result<()> {
    let mut pid = 0;
    ensure!(
        unsafe { GetNamedPipeClientProcessId(pipe.0.raw(), &mut pid) } != 0,
        "无法验证调用进程"
    );
    let process = security::process(pid)?;
    ensure!(
        security::image(&process)?.canonicalize()?
            == installed_directory()?
                .join("peko-tun-launcher.exe")
                .canonicalize()?,
        "只有已安装的桥接程序可以启动内核"
    );
    let owner = security::parent(pid)?;
    ensure!(
        security::user(owner.raw())? == security::user(process.raw())?,
        "桥接与客户端账户不一致"
    );
    let mut request: Request = pipe.read(Duration::from_secs(5))?;
    ensure!(request.protocol == 1, "网络助手协议不兼容，请修复安装");
    if request.stop_when_idle {
        ensure!(
            request.capture.is_none()
                && !request.reserve_capture
                && request.capture_rundown.is_none()
                && request.reserve_config_digest.is_none(),
            "Invalid Windows service stop request"
        );
        STOP_WHEN_IDLE.store(true, Ordering::SeqCst);
        return pipe.write(&Event {
            exit: Some(0),
            ..Default::default()
        });
    }
    STOP_WHEN_IDLE.store(false, Ordering::SeqCst);
    if let Some(generation) = request.capture_rundown {
        ensure!(
            request.capture.is_none()
                && !request.reserve_capture
                && request.reserve_config_digest.is_none(),
            "Invalid Windows capture rundown request"
        );
        let _lease = capture_writer
            .try_lock()
            .map_err(|_| anyhow::anyhow!("Windows capture owner is still settling"))?;
        ensure!(
            application_capture::QUALIFIED || rundown::pending()? == Some(generation),
            "Windows capture rundown is unavailable"
        );
        reservations
            .lock()
            .expect("Windows capture reservations")
            .cancel(generation, &owner)?;
        rundown::recover(generation)?;
        return pipe.write(&Event {
            capture: Some((generation, capture::CLOSED)),
            ..Default::default()
        });
    }
    // SAFETY: The owner remains pinned while its Windows PID is queried.
    let owner_pid = unsafe { GetProcessId(owner.raw()) };
    if request.reserve_capture {
        let capture = request
            .capture
            .take()
            .context("Missing Windows capture reservation")?;
        let generation = capture.generation;
        ensure!(
            rundown::pending()? != Some(generation),
            "Windows capture generation is already retiring"
        );
        reservations
            .lock()
            .expect("Windows capture reservations")
            .begin(
                capture.clone(),
                owner.try_clone()?,
                process.try_clone()?,
                owner_pid,
                request.directory.clone(),
            )?;
        let resources = match capture::Pending::prepare(
            capture.clone(),
            &installed_directory()?,
            &runtime::windows_directory()?,
            pipe.0.raw(),
        ) {
            Ok(resources) => resources,
            Err(_) => {
                reservations
                    .lock()
                    .expect("Windows capture reservations")
                    .forget(owner_pid, generation);
                return pipe.write(&Event {
                    capture_prepare_failure: Some((generation, CapturePrepareFailure::Resources)),
                    ..Default::default()
                });
            }
        };
        let snapshot = match runtime::snapshot(pipe.0.raw(), &request, Some(generation)) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                reservations
                    .lock()
                    .expect("Windows capture reservations")
                    .forget(owner_pid, generation);
                return pipe.write(&Event {
                    capture_prepare_failure: Some((generation, CapturePrepareFailure::Snapshot)),
                    ..Default::default()
                });
            }
        };
        reservations
            .lock()
            .expect("Windows capture reservations")
            .publish(owner_pid, generation, (resources, snapshot))?;
        let acknowledged = pipe.write(&Event {
            capture: Some((generation, capture::RESERVED)),
            ..Default::default()
        });
        if acknowledged.is_err() {
            reservations
                .lock()
                .expect("Windows capture reservations")
                .forget(owner_pid, generation);
        }
        return acknowledged;
    }
    let _lease = core_writer.lock().expect("Windows core owner");
    let _capture_writer = request
        .capture
        .as_ref()
        .map(|_| {
            capture_writer
                .lock()
                .map_err(|_| anyhow::anyhow!("Windows capture owner is busy"))
        })
        .transpose()?;
    let pending_capture = if let Some(capture) = request.capture.take() {
        let (pending, mut snapshot) = reservations
            .lock()
            .expect("Windows capture reservations")
            .consume(&capture, owner_pid, &request)?;
        snapshot.refresh_cache()?;
        Some((pending, snapshot))
    } else {
        None
    };
    let (snapshot, pending_capture) = match pending_capture {
        Some((pending, snapshot)) => (snapshot, Some(pending)),
        None => (runtime::snapshot(pipe.0.raw(), &request, None)?, None),
    };
    let mut core = runtime::Core::start(
        &snapshot,
        pending_capture
            .as_ref()
            .map(|capture| capture.instance.as_str()),
    )?;
    let mut capture = pending_capture
        .map(|capture| capture::Worker::start(capture, core.pid()))
        .transpose()?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(8);
    let out = core.stdout.take().unwrap();
    let error = core.stderr.take().unwrap();
    let output_sender = sender.clone();
    let output = std::thread::spawn(move || lines(out, output_sender));
    let errors = std::thread::spawn(move || lines(error, sender));
    let result = (|| -> Result<()> {
        loop {
            if STOP.load(Ordering::SeqCst) || process_exited(&owner) || process_exited(&process) {
                break;
            }
            if let Some(worker) = &mut capture {
                if worker.finished() {
                    let (generation, _) = worker.state();
                    let result = worker.close();
                    if worker.state().1 == capture::CLOSED {
                        pipe.write(&Event {
                            capture: Some((generation, capture::CLOSED)),
                            capture_diagnostics: Some(worker.diagnostics()),
                            ..Default::default()
                        })?;
                    }
                    result?;
                    capture.take();
                } else if pipe.pending()? {
                    let command: CaptureControl = pipe.read(Duration::from_millis(500))?;
                    worker.control(command.generation, command.command)?;
                }
            }
            if let Some(code) = core.exit() {
                if let Some(mut worker) = capture.take() {
                    let (generation, _) = worker.state();
                    let result = worker.close();
                    if worker.state().1 == capture::CLOSED {
                        pipe.write(&Event {
                            capture: Some((generation, capture::CLOSED)),
                            capture_diagnostics: Some(worker.diagnostics()),
                            ..Default::default()
                        })?;
                    }
                    result?;
                }
                pipe.write(&Event {
                    exit: Some(code),
                    ..Default::default()
                })?;
                break;
            }
            let mut event = receiver
                .recv_timeout(Duration::from_millis(200))
                .unwrap_or_default();
            if STOP.load(Ordering::SeqCst) || process_exited(&owner) || process_exited(&process) {
                break;
            }
            event.capture = capture.as_ref().map(capture::Worker::state);
            event.capture_diagnostics = capture.as_ref().map(capture::Worker::diagnostics);
            pipe.write(&event)?;
        }
        Ok(())
    })();
    let capture = capture.as_mut().map(capture::Worker::close).transpose();
    drop(receiver);
    core.stop();
    let _ = output.join();
    let _ = errors.join();
    // Restore provider caches as the original user, even after bridge loss.
    let cache = snapshot.save_cache();
    result.and(capture.map(|_| ())).and(cache)
}

fn serve() -> Result<()> {
    STOP_WHEN_IDLE.store(false, Ordering::SeqCst);
    let active = Arc::new(AtomicUsize::new(0));
    let core = Arc::new(Mutex::new(()));
    let capture_writer = Arc::new(Mutex::new(()));
    let reservations = Arc::new(Mutex::new(reservations::Reservations::default()));
    let mut workers = Vec::<std::thread::JoinHandle<()>>::new();
    let mut pipe = pipe::Pipe::server(true)?;
    let mut idle = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        workers.retain(|worker| !worker.is_finished());
        let reserved = reservations
            .lock()
            .expect("Windows capture reservations")
            .reap();
        if active.load(Ordering::SeqCst) > 0 || reserved {
            idle = Instant::now();
        } else if STOP_WHEN_IDLE.load(Ordering::SeqCst) || idle.elapsed() > Duration::from_secs(15)
        {
            break;
        }
        if active.load(Ordering::SeqCst) < 3 && pipe.connected()? {
            let next = pipe::Pipe::server(false)?;
            let mut connected = std::mem::replace(&mut pipe, next);
            let active = active.clone();
            let core = core.clone();
            let capture_writer = capture_writer.clone();
            let reservations = reservations.clone();
            active.fetch_add(1, Ordering::SeqCst);
            workers.push(std::thread::spawn(move || {
                if let Err(error) = lease(&mut connected, &core, &capture_writer, &reservations) {
                    let _ = connected.write(&Event {
                        error: Some(format!("{error:#}")),
                        ..Default::default()
                    });
                }
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    STOP.store(true, Ordering::SeqCst);
    STOP_WHEN_IDLE.store(false, Ordering::SeqCst);
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

fn verify_service_pipe(pipe: pipe::Pipe) -> Result<pipe::Pipe> {
    let mut server_pid = 0;
    // SAFETY: `pipe` owns a live named-pipe client handle and `server_pid` is writable.
    ensure!(
        unsafe { GetNamedPipeServerProcessId(pipe.0.raw(), &mut server_pid) } != 0
            && server_pid == scm::server_pid()?,
        "网络助手身份验证失败"
    );
    Ok(pipe)
}

fn service_pipe() -> Result<pipe::Pipe> {
    // The service can be exiting its idle grace period. Retry a fresh SCM
    // start after a failed connection instead of requiring another UAC grant.
    scm::start()?;
    verify_service_pipe(pipe::Pipe::client()?)
}

fn running_service_pipe() -> Result<pipe::Pipe> {
    use windows_sys::Win32::System::Services::SERVICE_STOPPED;

    let pipe = pipe::Pipe::client_with_timeout(Duration::from_secs(2), || {
        matches!(scm::query_state(), Ok(None | Some(SERVICE_STOPPED)))
    })?;
    verify_service_pipe(pipe)
}

fn stop_service_if_idle() -> Result<i32> {
    use windows_sys::Win32::System::Services::SERVICE_STOPPED;

    if matches!(scm::query_state(), Ok(None | Some(SERVICE_STOPPED))) {
        return Ok(0);
    }
    let mut pipe = match running_service_pipe() {
        Ok(pipe) => pipe,
        Err(_) if matches!(scm::query_state(), Ok(None | Some(SERVICE_STOPPED))) => return Ok(0),
        Err(error) => return Err(error),
    };
    pipe.write(&Request {
        protocol: 1,
        directory: PathBuf::new(),
        config: PathBuf::new(),
        capture: None,
        reserve_capture: false,
        capture_rundown: None,
        reserve_config_digest: None,
        stop_when_idle: true,
    })?;
    let event: Event = pipe.read(Duration::from_secs(5))?;
    if let Some(error) = event.error {
        bail!("{error}");
    }
    ensure!(event.exit == Some(0), "Windows 网络助手未确认空闲停止");
    Ok(0)
}

/// Request the demand-start service to exit immediately once no lease or
/// reservation remains active. Never starts a stopped service.
pub fn stop_if_idle() -> Result<()> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Services::SERVICE_STOPPED;

    let Some(state) = scm::query_state().ok().flatten() else {
        return Ok(());
    };
    if state == SERVICE_STOPPED {
        return Ok(());
    }
    let Ok(installed) = installed_directory() else {
        return Ok(());
    };
    let helper = installed.join("peko-tun-launcher.exe");
    if !helper.is_file() {
        return Ok(());
    }
    let status = std::process::Command::new(helper)
        .arg("--windows-service-stop-if-idle")
        .creation_flags(0x08000000)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if status.is_ok_and(|status| status.success()) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match scm::query_state() {
                Ok(None | Some(SERVICE_STOPPED)) => break,
                Ok(Some(_)) => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => break,
            }
        }
    }
    Ok(())
}

fn bridge(args: &[std::ffi::OsString], capture_request: Option<capture::Request>) -> Result<i32> {
    ensure!(
        args.len() == 4 && args[0] == "-d" && args[2] == "-f",
        "内核桥接参数无效"
    );
    let mut pipe = service_pipe()?;
    let channel = capture_request.as_ref().map(|_| {
        let (sender, receiver) = std::sync::mpsc::sync_channel(2);
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            loop {
                let mut byte = [0];
                if stdin.read_exact(&mut byte).is_err() || sender.send(byte[0]).is_err() {
                    break;
                }
            }
        });
        receiver
    });
    let generation = capture_request.as_ref().map(|request| request.generation);
    pipe.write(&Request {
        protocol: 1,
        directory: PathBuf::from(&args[1]),
        config: PathBuf::from(&args[3]),
        capture: capture_request,
        reserve_capture: false,
        capture_rundown: None,
        reserve_config_digest: None,
        stop_when_idle: false,
    })?;
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    loop {
        if let Some((receiver, generation)) = channel.as_ref().zip(generation) {
            loop {
                match receiver.try_recv() {
                    Ok(command) => pipe.write(&CaptureControl {
                        generation,
                        command,
                    })?,
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        bail!("Windows capture owner closed the bridge")
                    }
                }
            }
        }
        let event: Event = pipe.read(Duration::from_secs(30))?;
        if channel.is_some() {
            serde_json::to_writer(&mut stdout, &event)?;
            writeln!(stdout)?;
            stdout.flush()?;
        }
        if let Some(error) = event.error {
            bail!("{error}");
        }
        if let Some(line) = event.line.filter(|_| channel.is_none()) {
            writeln!(stdout, "{line}")?;
            stdout.flush()?;
        }
        if let Some(code) = event.exit {
            return Ok(code);
        }
    }
}

fn reserve_capture(request: capture::Reserve) -> Result<i32> {
    let generation = request.capture.generation;
    let mut pipe = service_pipe()?;
    pipe.write(&Request {
        protocol: 1,
        directory: request.directory,
        config: request.config,
        capture: Some(request.capture),
        reserve_capture: true,
        capture_rundown: None,
        reserve_config_digest: Some(request.config_digest),
        stop_when_idle: false,
    })?;
    let event: Event = pipe.read(Duration::from_secs(10))?;
    let reserved = event.capture == Some((generation, capture::RESERVED));
    ensure!(
        reserved
            || event
                .capture_prepare_failure
                .is_some_and(|(reported, _)| reported == generation),
        "Windows capture preparation was not acknowledged"
    );
    {
        let mut output = std::io::stdout().lock();
        serde_json::to_writer(&mut output, &event)?;
        writeln!(output)?;
        output.flush()?;
    }
    if !reserved {
        return Ok(1);
    }
    // The service pins this process as the reservation's keeper. It exits
    // as soon as the parent abandons its pipe or consumes the reservation.
    ensure!(
        std::io::stdin().read(&mut [0])? == 0,
        "Unexpected Windows capture reservation input"
    );
    Ok(0)
}

fn capture_rundown(generation: uuid::Uuid) -> Result<i32> {
    ensure!(
        application_capture::QUALIFIED || rundown::pending()? == Some(generation),
        "Windows capture rundown is unavailable"
    );
    let mut pipe = service_pipe()?;
    pipe.write(&Request {
        protocol: 1,
        directory: PathBuf::new(),
        config: PathBuf::new(),
        capture: None,
        reserve_capture: false,
        capture_rundown: Some(generation),
        reserve_config_digest: None,
        stop_when_idle: false,
    })?;
    let event: Event = pipe.read(Duration::from_secs(10))?;
    ensure!(
        event.capture == Some((generation, capture::CLOSED)),
        "Windows capture rundown was not confirmed"
    );
    serde_json::to_writer(std::io::stdout().lock(), &event)?;
    Ok(0)
}

pub fn helper_main() -> Result<i32> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|s| s.to_str()) {
        Some("--windows-service-install") if args.len() == 1 => scm::install()?,
        Some("--windows-service-uninstall") if args.len() == 1 => scm::uninstall()?,
        Some("--windows-cli-path-add") if args.len() == 1 => cli_path::set(true)?,
        Some("--windows-cli-path-remove") if args.len() == 1 => cli_path::set(false)?,
        Some("--windows-stop-cli") if args.len() == 2 => {
            stop_cli_processes_in_dir(Path::new(&args[1]))?;
        }
        Some("--windows-service-stop") if args.len() == 1 => {
            ensure!(security::administrator()?, "停止服务需要管理员权限");
            scm::stop()?;
        }
        Some("--windows-service-stop-if-idle") if args.len() == 1 => {
            return stop_service_if_idle();
        }
        Some("--windows-service") if args.len() == 1 => scm::dispatch()?,
        Some("--windows-bridge") => return bridge(&args[1..], None),
        Some("--windows-capture-rundown") if args.len() == 2 => {
            return capture_rundown(
                args[1]
                    .to_str()
                    .context("Invalid capture generation")?
                    .parse()?,
            );
        }
        Some("--windows-capture-bridge" | "--windows-capture-reserve") => {
            // Scope is passed over the child-control pipe, never through YAML,
            // the ordinary launcher flags, logs, or the controller token.
            ensure!(
                application_capture::QUALIFIED,
                "Windows application capture is unqualified"
            );
            let mut request = Vec::new();
            std::io::stdin()
                .lock()
                .take(64 * 1024 + 1)
                .read_until(b'\n', &mut request)?;
            ensure!(
                request.len() <= 64 * 1024,
                "Windows capture request exceeds the pipe limit"
            );
            if args[0] == "--windows-capture-reserve" {
                ensure!(args.len() == 1, "Invalid Windows capture reservation");
                return reserve_capture(serde_json::from_slice(&request)?);
            }
            return bridge(&args[1..], Some(serde_json::from_slice(&request)?));
        }
        _ => bail!("Windows 网络助手参数无效"),
    }
    Ok(0)
}

fn normalize_win_path_str(raw: &str) -> String {
    let without_verbatim = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    without_verbatim.replace('/', "\\").to_ascii_lowercase()
}

fn cli_target_paths(dir: &Path) -> [String; 2] {
    let base = normalize_win_path_str(&dir.to_string_lossy());
    let base = base.trim_end_matches('\\');
    [format!("{base}\\peko-cli.exe"), format!("{base}\\cor.exe")]
}

fn stop_cli_processes_in_dir(dir: &Path) -> Result<()> {
    use windows_sys::Win32::System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            EVENT_MODIFY_STATE, OpenEventW, OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            SetEvent, TerminateProcess,
        },
    };

    if let Ok(event) = security::Handle::new(unsafe {
        OpenEventW(
            EVENT_MODIFY_STATE,
            0,
            security::wide("Local\\Peko.BrowserHost.Exit").as_ptr(),
        )
    }) {
        unsafe {
            SetEvent(event.raw());
        }
    }
    let targets = cli_target_paths(dir);
    let self_pid = std::process::id();

    let collect_pids = || -> Result<Vec<u32>> {
        let snapshot =
            security::Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
        // SAFETY: `PROCESSENTRY32W` contains plain scalar/char fields; zeroing then
        // setting `dwSize` matches the required Win32 snapshot iteration contract.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        let mut pids = Vec::new();
        let mut ready = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;
        while ready {
            let pid = entry.th32ProcessID;
            if pid != 0
                && pid != self_pid
                && let Ok(proc_handle) = security::process(pid)
                && let Ok(image_path) = security::image(&proc_handle)
            {
                let norm = normalize_win_path_str(&image_path.to_string_lossy());
                if targets.iter().any(|target| target == &norm) {
                    pids.push(pid);
                }
            }
            ready = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
        }
        Ok(pids)
    };

    let pids = collect_pids()?;
    if pids.is_empty() {
        return Ok(());
    }
    // Give any browser-host child woken by `signal_browser_host_exit` a brief window to exit cleanly.
    std::thread::sleep(Duration::from_millis(150));

    for pid in pids {
        // SAFETY: `OpenProcess` with terminate+wait rights returns a handle we wrap immediately
        // in `security::Handle` if still open; failures mean the process already exited.
        let Ok(proc_handle) = security::Handle::new(unsafe {
            OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid)
        }) else {
            continue;
        };
        if unsafe { WaitForSingleObject(proc_handle.raw(), 0) } == 0 {
            continue;
        }
        unsafe {
            TerminateProcess(proc_handle.raw(), 0);
            WaitForSingleObject(proc_handle.raw(), 3000);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_has_no_executable_or_shell_command_parameters() {
        assert!(serde_json::from_str::<Request>(r#"{"protocol":1,"directory":"C:\\data","config":"C:\\data\\config.yaml","executable":"cmd.exe"}"#).is_err());
    }

    #[test]
    fn protocol_defaults_and_roundtrips_stop_when_idle() {
        let legacy: Request = serde_json::from_str(
            r#"{"protocol":1,"directory":"C:\\data","config":"C:\\data\\config.yaml"}"#,
        )
        .unwrap();
        assert!(!legacy.stop_when_idle);

        let stop: Request = serde_json::from_str(
            r#"{"protocol":1,"directory":"","config":"","stop_when_idle":true}"#,
        )
        .unwrap();
        assert!(stop.stop_when_idle);
        assert!(
            serde_json::to_string(&stop)
                .unwrap()
                .contains("stop_when_idle")
        );
    }

    #[test]
    fn cli_process_path_matching_targets_only_specified_install_dir() {
        let targets = cli_target_paths(Path::new(r"C:\Program Files\Peko\"));
        assert_eq!(
            targets,
            [
                r"c:\program files\peko\peko-cli.exe".to_owned(),
                r"c:\program files\peko\cor.exe".to_owned(),
            ]
        );
        assert!(
            targets
                .iter()
                .any(|t| t == &normalize_win_path_str(r"\\?\C:\Program Files\Peko\peko-cli.exe"))
        );
        assert!(!targets.iter().any(
            |t| t == &normalize_win_path_str(r"D:\Projects\Clash-of-Rust\target\peko-cli.exe")
        ));
    }
}
