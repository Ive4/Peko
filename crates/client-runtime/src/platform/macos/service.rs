//! A per-user, root-owned launchd broker for fixed proxy and TUN operations.
//! Installation is the only interactive operation. No caller-supplied executable.
use crate::platform::ProxyState;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const PROTOCOL: u32 = 11;
const PREFIX: &str = "org.peko.network";
const LOG_NAME: &str = "network-service.log";
const LIMIT: u64 = 256 * 1024;
static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Status {},
    Dns {
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    },
    DnsCheck {
        port: u16,
    },
    Adopt {
        original: ProxyState,
        owned: ProxyState,
    },
    Proxy {
        state: ProxyState,
        restore: bool,
    },
    ActivatePac {
        expected_routes: ProxyState,
        url: String,
    },
    ReplacePac {
        state: ProxyState,
    },
    Tun {
        socket: PathBuf,
        token: String,
        short_idle: bool,
    },
}

impl Request {
    fn operation(&self) -> &'static str {
        match self {
            Self::Status {} => "status",
            Self::Dns { enabled: true, .. } => "enable_dns",
            Self::Dns { enabled: false, .. } => "restore_dns",
            Self::DnsCheck { .. } => "check_dns",
            Self::Adopt { .. } => "adopt_proxy",
            Self::Proxy { restore: true, .. } => "restore_proxy",
            Self::Proxy { restore: false, .. } => "set_proxy",
            Self::ActivatePac { .. } => "activate_pac",
            Self::ReplacePac { .. } => "replace_pac",
            Self::Tun { .. } => "open_tun",
        }
    }
}

#[derive(Debug)]
pub(crate) struct ExchangeStage {
    pub(crate) operation: &'static str,
    pub(crate) stage: &'static str,
}

impl std::fmt::Display for ExchangeStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let description = match self.stage {
            "connect" => "无法连接网络助手",
            "verify_peer" => "无法验证网络助手身份",
            "set_timeout" => "无法设置网络助手通信超时",
            "write_request" => "无法发送网络助手请求",
            "read_response" => "无法读取网络助手响应",
            "decode_response" => "无法解析网络助手响应",
            "validate_protocol" => "网络助手协议检查失败",
            "verify_core_digest" => "网络助手内核校验失败",
            "authorize" => "网络助手授权或安装失败",
            _ => "网络助手操作失败",
        };
        write!(formatter, "{description}（{}）", self.operation)
    }
}

#[derive(Deserialize, Serialize)]
struct Response {
    protocol: u32,
    core_sha256: String,
    #[serde(default)]
    pac_replacement: bool,
    #[serde(default)]
    pac_activation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pac_activated: Option<bool>,
    error: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct ProxyLease {
    original: ProxyState,
    owned: ProxyState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_pac: Option<ProxyState>,
    owner: u32,
}

fn adopt_lease(
    lease: &mut Option<ProxyLease>,
    original: ProxyState,
    owned: ProxyState,
    owner: u32,
) {
    if let Some(current) = lease {
        current.owned = owned;
        current.owner = owner;
    } else {
        *lease = Some(ProxyLease {
            original,
            owned,
            previous_pac: None,
            owner,
        });
    }
}

impl ProxyLease {
    fn prepare_pac_replacement(
        &self,
        state: ProxyState,
        current: &ProxyState,
        owner: u32,
    ) -> Result<Self> {
        ensure!(owner == self.owner, "当前网络助手租约属于其他进程");
        ensure!(
            super::proxy_preferences::is_pac(&self.owned)
                && super::proxy_preferences::is_pac(&state),
            "网络助手没有可替换的 PAC 租约"
        );
        let previous = super::proxy_preferences::project_managed(
            current,
            &self.owned,
            self.previous_pac.as_ref(),
        )?;
        ensure!(
            state.keys().all(|service| previous.contains_key(service)),
            "部分网络服务的代理已被其他程序修改，请重新选择代理模式"
        );
        Ok(Self {
            original: self.original.clone(),
            owned: state,
            previous_pac: Some(previous),
            owner,
        })
    }
}

fn peer_pid(stream: &UnixStream) -> Result<u32> {
    use std::os::fd::AsRawFd;
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut length,
            )
        } == 0
            && pid > 1,
        "无法验证网络助手调用进程"
    );
    Ok(pid as u32)
}

fn save_lease(path: &Path, lease: &ProxyLease) -> Result<()> {
    let bytes = serde_json::to_vec(lease)?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "网络助手无法完整保存代理恢复记录，请重新选择代理模式"
    );
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("代理恢复路径无效")?)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn restore_lease(path: &Path, lease: &mut Option<ProxyLease>) -> Result<()> {
    if let Some(owned) = lease {
        super::native_proxy::restore(&owned.original, &owned.owned, owned.previous_pac.as_ref())?;
        fs::remove_file(path)?;
        *lease = None;
    }
    Ok(())
}

fn accepts_protocol(request: &Request, protocol: u32) -> bool {
    protocol == PROTOCOL
        || ((2..PROTOCOL).contains(&protocol)
            && matches!(
                request,
                Request::Proxy { restore: true, .. } | Request::Dns { enabled: false, .. }
            ))
}

fn paths(uid: u32) -> (String, PathBuf, PathBuf) {
    let label = format!("{PREFIX}.{uid}");
    let directory = PathBuf::from(format!("/Library/PrivilegedHelperTools/{label}"));
    let plist = PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist"));
    (label, directory, plist)
}

fn socket_path(uid: u32) -> PathBuf {
    paths(uid).1.join("network.sock")
}

pub(crate) fn diagnostic_log_path() -> PathBuf {
    paths(unsafe { libc::getuid() }).1.join(LOG_NAME)
}

pub(super) fn log_event(event: std::fmt::Arguments<'_>) {
    let _ = writeln!(
        io::stderr(),
        "{} pid={} {event}",
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        std::process::id()
    );
}

fn peer_uid(stream: &UnixStream) -> Result<u32> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    ensure!(
        unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } == 0,
        "无法验证网络助手身份"
    );
    Ok(uid)
}

fn exchange(request: &Request) -> Result<Response> {
    let uid = unsafe { libc::getuid() };
    let context = |stage| ExchangeStage {
        operation: request.operation(),
        stage,
    };
    let mut stream = UnixStream::connect(socket_path(uid)).context(context("connect"))?;
    if peer_uid(&stream).context(context("verify_peer"))? != 0 {
        return Err(anyhow::anyhow!("网络助手不是管理员进程").context(context("verify_peer")));
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .context(context("set_timeout"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .context(context("set_timeout"))?;
    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .context(context("write_request"))?;
    let mut bytes = Vec::new();
    BufReader::new(stream)
        .take(LIMIT)
        .read_until(b'\n', &mut bytes)
        .context(context("read_response"))?;
    if bytes.last() != Some(&b'\n') {
        return Err(anyhow::anyhow!("网络助手响应未完整结束").context(context("read_response")));
    }
    let response: Response = serde_json::from_slice(&bytes).context(context("decode_response"))?;
    if let Some(error) = &response.error {
        return Err(anyhow::anyhow!("{error}").context(context("operation")));
    }
    if !accepts_protocol(request, response.protocol) {
        return Err(anyhow::anyhow!("网络助手版本不兼容，请重新授权安装")
            .context(context("validate_protocol")));
    }
    Ok(response)
}

fn bundled_core() -> Result<(PathBuf, String)> {
    super::tun::core_path()
}

pub(crate) fn probe_status() -> Result<(u32, bool)> {
    let (_, expected) = bundled_core()?;
    let status = exchange(&Request::Status {})?;
    Ok((status.protocol, status.core_sha256 == expected))
}

pub fn ensure_available(interactive: bool) -> Result<()> {
    ensure_available_with(interactive, |_| Ok(())).map(|_| ())
}

pub(crate) fn ensure_pac_available(interactive: bool) -> Result<bool> {
    ensure_available_with(interactive, require_pac_activation)
}

fn ensure_available_with(
    interactive: bool,
    capability: impl Fn(&Response) -> Result<()>,
) -> Result<bool> {
    let (_, expected) = bundled_core()?;
    let check = || -> Result<()> {
        let status = exchange(&Request::Status {})?;
        capability(&status)?;
        if status.core_sha256 != expected {
            return Err(
                anyhow::anyhow!("助手内核快照与当前应用不一致").context(ExchangeStage {
                    operation: "status",
                    stage: "verify_core_digest",
                }),
            );
        }
        Ok(())
    };
    let Err(mut probe_error) = check() else {
        return Ok(false);
    };
    // launchd may still be restoring the installed job during login.
    if paths(unsafe { libc::getuid() }).1.is_dir() {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let Err(error) = check() else {
                return Ok(false);
            };
            probe_error = error;
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    if !interactive {
        return Err(
            probe_error.context("网络助手未就绪，请打开客户端并重新选择系统代理或 TUN 模式")
        );
    }
    let launcher = std::env::current_exe()?
        .canonicalize()?
        .parent()
        .context("无法定位网络助手")?
        .join("peko-tun-launcher");
    ensure!(
        launcher.is_file(),
        "网络助手缺失，请使用完整的 macOS 安装包"
    );
    super::administrator(&format!(
        "{} --macos-install-service {}",
        super::shell_quote(&launcher.to_string_lossy()),
        unsafe { libc::getuid() }
    ))
    .context(ExchangeStage {
        operation: "install",
        stage: "authorize",
    })?;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let Err(error) = check() else {
            return Ok(true);
        };
        if Instant::now() >= deadline {
            return Err(error.context("网络助手安装后未就绪，请检查诊断报告"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn write_proxy(state: &ProxyState) -> Result<()> {
    let pac = super::proxy_preferences::is_pac(state);
    let interactive = !pac && !std::env::args_os().any(|argument| argument == "--background");
    if pac {
        ensure_available_with(false, require_pac_replacement)?;
    } else {
        ensure_available(interactive)?;
    }
    exchange(&Request::Proxy {
        state: state.clone(),
        restore: false,
    })?;
    Ok(())
}

fn require_pac_replacement(response: &Response) -> Result<()> {
    ensure!(
        response.pac_replacement,
        "网络助手需要更新。请关闭并重新启用 PAC 模式，按提示安装新版网络助手"
    );
    Ok(())
}

fn require_pac_activation(response: &Response) -> Result<()> {
    require_pac_replacement(response)?;
    ensure!(
        response.pac_activation,
        "网络助手需要更新。请重新选择 PAC 模式，按提示安装新版网络助手"
    );
    Ok(())
}

pub(crate) fn activate_pac(expected_routes: &ProxyState, url: &str) -> Result<bool> {
    // A different helper can answer after capability negotiation. The
    // dedicated operation still requires it to understand the locked check.
    exchange(&Request::ActivatePac {
        expected_routes: expected_routes.clone(),
        url: url.to_owned(),
    })?
    .pac_activated
    .context("网络助手未确认 PAC 激活结果")
}

pub(super) fn replace_pac(state: &ProxyState) -> Result<()> {
    let status = exchange(&Request::Status {})?;
    require_pac_replacement(&status)?;
    // A helper replaced after the status request still has to recognize this
    // operation before it can write settings. The old Proxy request is unsafe here.
    exchange(&Request::ReplacePac {
        state: state.clone(),
    })?;
    Ok(())
}

pub fn restore_proxy(state: &ProxyState) -> Result<()> {
    // Cleanup must never install a service or open a dialog, including logout.
    exchange(&Request::Proxy {
        state: state.clone(),
        restore: true,
    })?;
    Ok(())
}

pub fn adopt_proxy(original: &ProxyState, owned: &ProxyState) -> Result<()> {
    exchange(&Request::Adopt {
        original: original.clone(),
        owned: owned.clone(),
    })?;
    Ok(())
}

pub fn open_tun(socket: &Path, token: &str) -> Result<()> {
    ensure_available(true)?;
    exchange(&Request::Tun {
        socket: socket.into(),
        token: token.into(),
        // Preserve the existing helper protocol without accepting the removed
        // diagnostic idle override.
        short_idle: false,
    })?;
    Ok(())
}

fn start_tun_session(command: &mut Command, timeout: Duration) -> Result<Child> {
    command.stdout(Stdio::piped());
    let mut child = command.spawn().context("无法创建 TUN 会话进程")?;
    log_event(format_args!(
        "TUN session child started: pid={}",
        child.id()
    ));
    let output = child.stdout.take().context("无法读取 TUN 会话启动状态")?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(output)
            .take(1024)
            .read_line(&mut line)
            .map(|_| line);
        let _ = send.send(result);
    });
    let result = receive.recv_timeout(timeout);
    let ready = matches!(&result, Ok(Ok(line)) if line == "ready\n");
    if !ready {
        let status = child.try_wait();
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        bail!(
            "TUN 会话准备失败：{}；子进程状态：{status:?}；请保留网络助手日志",
            if matches!(result, Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                "准备内核或通信接口超时"
            } else {
                "子进程未返回有效就绪回执"
            }
        );
    }
    let _ = reader.join();
    Ok(child)
}

pub fn protection_dns(enabled: bool) -> Result<()> {
    ensure!(!enabled, "开启保护 DNS 必须指定本机监听端口");
    protection_dns_at(None)
}

pub fn recover_startup_protection_dns() -> Result<()> {
    wait_for_startup_dns(|| protection_dns_at(None), Duration::from_secs(6))
}

fn wait_for_startup_dns(mut recover: impl FnMut() -> Result<()>, grace: Duration) -> Result<()> {
    let deadline = Instant::now() + grace;
    loop {
        let result = recover();
        let waiting_for_socket = result.as_ref().is_err_and(|error| {
            error.downcast_ref::<io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                )
            })
        });
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !waiting_for_socket || remaining.is_zero() {
            return result;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

pub fn protection_dns_at(port: Option<u16>) -> Result<()> {
    // No prompting or helper installation while cleaning up (including old
    // protocol clients which never took ownership of DNS in the first place).
    if port.is_none()
        && !paths(unsafe { libc::getuid() })
            .1
            .join("dns-lease.json")
            .exists()
    {
        return Ok(());
    }
    exchange(&Request::Dns {
        enabled: port.is_some(),
        port,
    })?;
    Ok(())
}

pub fn check_protection_dns(port: u16) -> Result<()> {
    exchange(&Request::DnsCheck { port })?;
    Ok(())
}

fn root_owned(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        !metadata.file_type().is_symlink()
            && metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
            && if directory {
                metadata.is_dir()
            } else {
                metadata.is_file() && metadata.nlink() == 1
            },
        "网络助手安装路径必须由 root 持有且不可由普通用户修改：{}",
        path.display()
    );
    Ok(())
}

fn checked(command: &mut Command, action: &str) -> Result<()> {
    let output = super::run_command(command, action, Duration::from_secs(20))?;
    ensure!(
        output.status.success(),
        "{action}失败：{}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn copy_contents(source: &Path, destination: &Path) -> Result<()> {
    // Darwin copyfile/STAT can retain a user's uid. Create a new root-owned
    // inode and copy bytes only; never inherit source ownership or ACLs.
    let mut source = fs::File::open(source)?;
    let mut destination = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    std::io::copy(&mut source, &mut destination)?;
    destination.sync_all()?;
    Ok(())
}

fn plist(label: &str, launcher: &Path, uid: u32) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array><string>{}</string><string>--macos-network-service</string><string>{uid}</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>3</integer><key>ExitTimeOut</key><integer>10</integer><key>Umask</key><integer>18</integer><key>StandardErrorPath</key><string>{}/{LOG_NAME}</string></dict></plist>\n",
        super::cf::escape(&launcher.to_string_lossy()),
        super::cf::escape(
            &launcher
                .parent()
                .expect("installed helper directory")
                .to_string_lossy()
        )
    )
}

pub fn install(uid: u32) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0 && uid != 0,
        "网络助手安装需要管理员权限及普通用户身份"
    );
    let (label, destination, agent) = paths(uid);
    for parent in [
        Path::new("/Library"),
        Path::new("/Library/PrivilegedHelperTools"),
        Path::new("/Library/LaunchDaemons"),
    ] {
        if !parent.exists() {
            fs::create_dir(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
        }
        root_owned(parent, true)?;
    }
    if destination.exists() {
        root_owned(&destination, true)?;
    }
    if agent.exists() {
        root_owned(&agent, false)?;
    }
    let executable = std::env::current_exe()?;
    let (core, expected) = bundled_core()?;
    let candidate = tempfile::Builder::new()
        .prefix(&format!(".{label}-"))
        .tempdir_in("/Library/PrivilegedHelperTools")?;
    fs::set_permissions(candidate.path(), fs::Permissions::from_mode(0o755))?;
    let launcher = candidate.path().join("peko-tun-launcher");
    let resources = candidate.path().join("resources");
    fs::create_dir(&resources)?;
    fs::set_permissions(&resources, fs::Permissions::from_mode(0o755))?;
    for (source, target) in [
        (&executable, &launcher),
        (&core, &resources.join("meow")),
        (
            &core.parent().context("内核目录无效")?.join("core.json"),
            &resources.join("core.json"),
        ),
    ] {
        copy_contents(source, target)?;
    }
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(resources.join("meow"), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(
        resources.join("core.json"),
        fs::Permissions::from_mode(0o644),
    )?;
    for path in [
        &launcher,
        &resources.join("meow"),
        &resources.join("core.json"),
    ] {
        root_owned(path, false)?;
    }
    ensure!(
        crate::assets::hash_file(&resources.join("meow"))?.0 == expected,
        "安装网络助手期间内核发生变化"
    );
    ensure!(
        crate::assets::hash_file(&launcher)?.0 == crate::assets::hash_file(&executable)?.0,
        "安装网络助手期间程序发生变化"
    );
    checked(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&launcher),
        "校验网络助手签名",
    )?;
    let _ = super::run_command(
        Command::new("/bin/launchctl").args(["bootout", &format!("system/{label}")]),
        "停止旧网络助手",
        Duration::from_secs(15),
    );
    if destination.exists() {
        fs::remove_dir_all(&destination)?;
    }
    fs::rename(candidate.path(), &destination)?;
    let contents = plist(&label, &destination.join("peko-tun-launcher"), uid);
    let staged = tempfile::NamedTempFile::new_in("/Library/LaunchDaemons")?;
    fs::write(staged.path(), contents)?;
    fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o644))?;
    staged.persist(&agent).map_err(|error| error.error)?;
    checked(
        Command::new("/bin/launchctl")
            .args(["bootstrap", "system"])
            .arg(&agent),
        "注册网络助手",
    )
}

extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn serve(uid: u32) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0 && uid != 0,
        "网络助手服务身份无效"
    );
    let (_, directory, _) = paths(uid);
    root_owned(&directory, true)?;
    root_owned(&directory.join("resources"), true)?;
    let executable = std::env::current_exe()?;
    log_event(format_args!("network helper starting protocol={PROTOCOL}"));
    ensure!(
        executable.canonicalize()? == directory.join("peko-tun-launcher").canonicalize()?,
        "请使用已安装的网络助手"
    );
    for path in [
        &executable,
        &directory.join("resources/meow"),
        &directory.join("resources/core.json"),
    ] {
        root_owned(path, false)?;
    }
    let (_, core_sha256) = bundled_core()?;
    let journal = directory.join("proxy-lease.json");
    let dns_journal = directory.join("dns-lease.json");
    if dns_journal.exists() {
        root_owned(&dns_journal, false)?;
    }
    let mut dns_lease = super::dns::load(&dns_journal)?;
    let mut dns_changes = super::dns::Changes::new()?;
    if dns_lease
        .as_ref()
        .is_some_and(super::dns::Lease::owner_exited)
    {
        log_event(format_args!("restoring stale DNS lease"));
        super::dns::restore(&dns_journal, &mut dns_lease)?;
        log_event(format_args!("stale DNS lease restored"));
    }
    let mut lease: Option<ProxyLease> = if journal.exists() {
        root_owned(&journal, false)?;
        let mut bytes = Vec::new();
        fs::File::open(&journal)?
            .take(LIMIT)
            .read_to_end(&mut bytes)?;
        Some(serde_json::from_slice(&bytes)?)
    } else {
        None
    };
    // Preserve a live GUI's lease when launchd restarts only the helper.
    // Recover settings when the owning GUI has already exited.
    if lease
        .as_ref()
        .is_some_and(|owned| unsafe { libc::kill(owned.owner as i32, 0) } != 0)
    {
        restore_lease(&journal, &mut lease)?;
    }
    let socket = socket_path(uid);
    if socket.exists() {
        fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let path = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe { libc::chown(path.as_ptr(), uid, u32::MAX) } == 0,
        "无法设置网络助手通信权限"
    );
    listener.set_nonblocking(true)?;
    log_event(format_args!("network helper socket ready"));
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as usize);
    }
    let mut children: Vec<Child> = Vec::new();
    let mut dns_error: Option<String> = None;
    let mut dns_native_ready = false;
    let mut dns_relay = match dns_lease.as_ref().filter(|lease| lease.port() >= 1024) {
        Some(lease) => match super::dns::Relay::start(lease.port()) {
            Ok(relay) => Some(relay),
            Err(error) => {
                dns_error = Some(format!("保护 DNS 转发恢复失败：{error:#}"));
                None
            }
        },
        None => None,
    };
    let mut dns_refresh = Instant::now();
    let result = (|| -> Result<()> {
        while !STOP.load(Ordering::Relaxed) {
            if dns_lease
                .as_ref()
                .is_some_and(super::dns::Lease::owner_exited)
            {
                let _ = super::dns::restore(&dns_journal, &mut dns_lease);
            }
            if dns_lease.is_none() {
                dns_relay = None;
                dns_native_ready = false;
            }
            let relay_failed = dns_lease.as_ref().is_some_and(|lease| {
                lease.port() >= 1024
                    && !dns_relay
                        .as_ref()
                        .is_some_and(|relay| relay.serving(lease.port()))
            });
            if dns_lease.is_some()
                && (dns_changes.changed()
                    || ((dns_error.is_some() || relay_failed)
                        && dns_refresh.elapsed() >= Duration::from_secs(5)))
            {
                dns_refresh = Instant::now();
                dns_native_ready = false;
                // The same helper thread serializes changes, journal writes
                // and user requests. No competing DNS recovery worker exists.
                let refreshed = (|| -> Result<()> {
                    let port = dns_lease.as_ref().unwrap().port();
                    if port >= 1024 && !dns_relay.as_ref().is_some_and(|relay| relay.serving(port))
                    {
                        dns_relay = None;
                        dns_relay = Some(super::dns::Relay::start(port)?);
                    }
                    let previous_scopes = super::dns::protected_scopes(&dns_lease);
                    let refreshed = super::dns::refresh(&dns_journal, &mut dns_lease);
                    let mut scopes = previous_scopes?;
                    scopes.extend(super::dns::protected_scopes(&dns_lease)?);
                    scopes.sort_unstable();
                    scopes.dedup();
                    // Dynamic-store publication can precede mDNSResponder's
                    // actual switch; a default-path probe alone says nothing
                    // about a conflicting or recently removed split resolver.
                    dns_relay
                        .as_ref()
                        .context("保护 DNS 本机转发不可用")?
                        .verify_native_scopes(&scopes)?;
                    refreshed?;
                    super::dns::verify(&dns_lease, port)?;
                    dns_native_ready = true;
                    Ok(())
                })();
                match refreshed {
                    Ok(()) => dns_error = None,
                    Err(error) => {
                        let message = format!("保护 DNS 自动更新失败：{error:#}");
                        if dns_error.as_ref() != Some(&message) {
                            log_event(format_args!("{message}"));
                        }
                        // Retain the local DNS overlay on failure. Restoring the
                        // VPN default here would silently disable protection.
                        dns_error = Some(message);
                    }
                }
            }
            if lease
                .as_ref()
                .is_some_and(|owned| unsafe { libc::kill(owned.owner as i32, 0) } != 0)
            {
                let _ = restore_lease(&journal, &mut lease);
            }
            children.retain_mut(|child| child.try_wait().ok().flatten().is_none());
            let (mut stream, _) = match listener.accept() {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            if peer_uid(&stream)? != uid {
                continue;
            }
            let started = Instant::now();
            let mut operation = None;
            let mut pac_activated = None;
            let result = (|| -> Result<()> {
                let mut bytes = Vec::new();
                BufReader::new(&stream)
                    .take(LIMIT)
                    .read_until(b'\n', &mut bytes)?;
                ensure!(bytes.last() == Some(&b'\n'), "网络助手请求过大或未完成");
                let request = serde_json::from_slice::<Request>(&bytes)?;
                operation = Some(request.operation());
                match request {
                    Request::Status {} => {}
                    Request::Dns { enabled, port } => {
                        let caller = peer_pid(&stream)?;
                        if enabled {
                            let port = port.context("保护 DNS 本机端口缺失")?;
                            ensure!(port >= 1024, "保护 DNS 本机端口无效");
                            if !dns_relay.as_ref().is_some_and(|relay| relay.serving(port)) {
                                ensure!(
                                    dns_relay.is_none(),
                                    "保护 DNS 转发异常，请先关闭保护后重试"
                                );
                                dns_relay = Some(super::dns::Relay::start(port)?);
                            }
                            dns_native_ready = false;
                            let enabled = super::dns::enable(
                                &dns_journal,
                                &mut dns_lease,
                                caller,
                                uid,
                                port,
                                dns_relay.as_ref().unwrap(),
                            );
                            if dns_lease.is_none() {
                                dns_relay = None;
                            }
                            enabled?;
                            dns_native_ready = true;
                        } else {
                            ensure!(
                                dns_lease
                                    .as_ref()
                                    .is_none_or(|lease| lease.owned_by(caller)),
                                "DNS 正由其他客户端持有"
                            );
                            super::dns::restore(&dns_journal, &mut dns_lease)?;
                            dns_relay = None;
                            dns_native_ready = false;
                        }
                        dns_error = None;
                    }
                    Request::DnsCheck { port } => {
                        ensure!(
                            dns_relay.as_ref().is_some_and(|relay| relay.serving(port)),
                            "保护 DNS 本机转发不可用"
                        );
                        if let Some(error) = &dns_error {
                            bail!("{error}");
                        }
                        ensure!(dns_native_ready, "系统原生 DNS 尚未进入保护入口");
                        super::dns::verify(&dns_lease, port)?;
                    }
                    Request::Adopt { original, owned } => {
                        ensure!(
                            super::proxy_preferences::matches_managed(
                                &super::native_proxy::read()?,
                                &owned
                            )?,
                            "系统代理已被其他程序修改，请重新选择代理模式"
                        );
                        adopt_lease(&mut lease, original, owned, peer_pid(&stream)?);
                        save_lease(&journal, lease.as_ref().unwrap())?;
                    }
                    Request::Proxy { state, restore } => {
                        if restore {
                            if lease.is_some() {
                                restore_lease(&journal, &mut lease)?;
                            } else if !state.is_empty() {
                                super::native_proxy::write(&state)?;
                            }
                            return Ok(());
                        }
                        let owner = peer_pid(&stream)?;
                        let next = match &lease {
                            Some(previous) => {
                                ensure!(
                                    !super::proxy_preferences::is_pac(&previous.owned)
                                        || !super::proxy_preferences::is_pac(&state),
                                    "请使用网络助手的 PAC 替换请求"
                                );
                                ProxyLease {
                                    original: previous.original.clone(),
                                    owned: state.clone(),
                                    previous_pac: None,
                                    owner,
                                }
                            }
                            None => ProxyLease {
                                original: super::native_proxy::read()?,
                                owned: state.clone(),
                                previous_pac: None,
                                owner,
                            },
                        };
                        save_lease(&journal, &next)?;
                        lease = Some(next);
                        super::native_proxy::write(&state)?;
                        if lease.as_ref().is_some_and(|owned| owned.original == state) {
                            fs::remove_file(&journal).or_else(|error| {
                                if error.kind() == std::io::ErrorKind::NotFound {
                                    Ok(())
                                } else {
                                    Err(error)
                                }
                            })?;
                            lease = None;
                        }
                    }
                    Request::ActivatePac {
                        expected_routes,
                        url,
                    } => {
                        let owner = peer_pid(&stream)?;
                        let activated = if lease.is_some() {
                            false
                        } else {
                            super::native_proxy::activate_pac(
                                &expected_routes,
                                &url,
                                |original, owned| {
                                    let recorded = ProxyLease {
                                        original: original.clone(),
                                        owned: owned.clone(),
                                        previous_pac: None,
                                        owner,
                                    };
                                    save_lease(&journal, &recorded)?;
                                    lease = Some(recorded);
                                    Ok(())
                                },
                            )?
                        };
                        pac_activated = Some(activated);
                    }
                    Request::ReplacePac { state } => {
                        let current = super::native_proxy::read()?;
                        let next = lease
                            .as_ref()
                            .context("网络助手没有可替换的 PAC 租约")?
                            .prepare_pac_replacement(state, &current, peer_pid(&stream)?)?;
                        save_lease(&journal, &next)?;
                        lease = Some(next);
                        let saved = lease.as_ref().unwrap();
                        super::native_proxy::replace_pac(
                            &saved.owned,
                            saved.previous_pac.as_ref().unwrap(),
                            None,
                        )?;
                    }
                    Request::Tun {
                        socket,
                        token,
                        short_idle,
                    } => {
                        ensure!(
                            children.len() < 16 && uuid::Uuid::parse_str(&token).is_ok(),
                            "TUN 会话参数无效"
                        );
                        super::tun::validate_session_path(&socket, uid)?;
                        let mut command = Command::new(&executable);
                        command
                            .arg("--macos-serve")
                            .arg(&socket)
                            .arg(uid.to_string())
                            .arg(token)
                            .env_clear()
                            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::inherit());
                        ensure!(!short_idle, "TUN 会话参数无效");
                        children.push(start_tun_session(&mut command, Duration::from_secs(10))?);
                    }
                }
                Ok(())
            })();
            if let Some(operation) = operation
                && (operation == "open_tun"
                    || (!matches!(operation, "status" | "check_dns")
                        && (result.is_err() || started.elapsed() >= Duration::from_secs(1))))
            {
                let elapsed_ms = started.elapsed().as_millis();
                let outcome = if result.is_ok() { "ok" } else { "failed" };
                log_event(format_args!(
                    "{operation} {outcome} elapsed_ms={elapsed_ms}"
                ));
            }
            let response = serde_json::to_writer(
                &mut stream,
                &Response {
                    protocol: PROTOCOL,
                    pac_replacement: true,
                    pac_activation: true,
                    pac_activated,
                    core_sha256: core_sha256.clone(),
                    error: result.err().map(|error| format!("{error:#}")),
                },
            );
            let write = response
                .map_err(anyhow::Error::from)
                .and_then(|()| stream.write_all(b"\n").map_err(anyhow::Error::from));
            if let (Some(operation), Err(_)) = (operation, write)
                && !matches!(operation, "status" | "check_dns")
            {
                let elapsed_ms = started.elapsed().as_millis();
                log_event(format_args!(
                    "{operation} response write failed elapsed_ms={elapsed_ms}"
                ));
            }
        }
        Ok(())
    })();
    let dns_restoration = super::dns::restore(&dns_journal, &mut dns_lease);
    let restoration = restore_lease(&journal, &mut lease);
    for mut child in children {
        super::tun::terminate(&mut child);
    }
    let _ = fs::remove_file(socket);
    result.and(dns_restoration).and(restoration)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_dns_waits_for_the_helper_to_recover_the_lease_before_listening() {
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused] {
            let mut attempts = 0;
            wait_for_startup_dns(
                || {
                    attempts += 1;
                    if attempts == 1 {
                        return Err(io::Error::from(kind)).context("网络助手尚未启动");
                    }
                    Ok(())
                },
                Duration::from_secs(1),
            )
            .unwrap();
            assert_eq!(attempts, 2);
        }
    }

    #[test]
    fn startup_dns_reports_expired_socket_waits_and_real_restore_failures() {
        for (kind, grace) in [
            (io::ErrorKind::ConnectionRefused, Duration::ZERO),
            (io::ErrorKind::PermissionDenied, Duration::from_secs(1)),
        ] {
            let mut attempts = 0;
            let error = wait_for_startup_dns(
                || {
                    attempts += 1;
                    Err(io::Error::from(kind)).context("DNS 恢复失败")
                },
                grace,
            )
            .unwrap_err();
            assert_eq!(attempts, 1);
            assert_eq!(error.downcast_ref::<io::Error>().unwrap().kind(), kind);
        }
    }

    #[test]
    fn tun_session_waits_for_the_child_receipt_not_just_a_successful_spawn() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 0.1; printf 'ready\\n'; exec sleep 5"]);
        let started = Instant::now();
        let mut child = start_tun_session(&mut command, Duration::from_secs(2)).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(80));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn tun_session_rejects_exit_invalid_receipts_and_a_stalled_child() {
        for script in [
            "exit 7",
            "printf 'invalid\\n'; exec sleep 5",
            "exec sleep 5",
        ] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            let started = Instant::now();
            let error = start_tun_session(&mut command, Duration::from_millis(150)).unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(3));
            assert!(error.to_string().contains("TUN 会话准备失败"), "{error:#}");
        }
    }

    #[test]
    fn pac_replacement_requires_capability_and_uses_a_dedicated_request() {
        let mut response = serde_json::from_value::<Response>(serde_json::json!({
            "protocol": PROTOCOL, "core_sha256": "fixture", "error": null,
        }))
        .unwrap();
        assert!(require_pac_replacement(&response).is_err());
        response.pac_replacement = true;
        assert!(require_pac_replacement(&response).is_ok());
        let wire = serde_json::to_value(Request::ReplacePac {
            state: ProxyState::new(),
        })
        .unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"operation":"replace_pac","state":{}})
        );
        #[derive(Deserialize)]
        #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
        enum LegacyRequest {
            Proxy { state: ProxyState, restore: bool },
        }
        let legacy: LegacyRequest = serde_json::from_value(
            serde_json::json!({"operation":"proxy","state":{},"restore":false}),
        )
        .unwrap();
        let LegacyRequest::Proxy { state, restore } = legacy;
        assert!(state.is_empty() && !restore);
        assert!(serde_json::from_value::<LegacyRequest>(wire).is_err());
    }

    #[test]
    fn pac_activation_requires_its_own_capability_and_request() {
        let mut response = serde_json::from_value::<Response>(serde_json::json!({
            "protocol": PROTOCOL, "core_sha256": "fixture", "pac_replacement": true, "error": null,
        }))
        .unwrap();
        assert!(require_pac_activation(&response).is_err());
        response.pac_activation = true;
        assert!(require_pac_activation(&response).is_ok());
        let url = "http://127.0.0.1:17890/abc/proxy.pac";
        let wire = serde_json::to_value(Request::ActivatePac {
            expected_routes: ProxyState::new(),
            url: url.to_owned(),
        })
        .unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"operation":"activate_pac","expected_routes":{},"url":url})
        );
        #[derive(Deserialize)]
        #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
        enum PriorRequest {
            ReplacePac { state: ProxyState },
        }
        let PriorRequest::ReplacePac { state } =
            serde_json::from_value(serde_json::json!({"operation":"replace_pac","state":{}}))
                .unwrap();
        assert!(state.is_empty());
        assert!(serde_json::from_value::<PriorRequest>(wire).is_err());
    }

    #[test]
    fn pac_lease_saved_before_retry_recovers_the_still_native_old_url() {
        use super::super::proxy_preferences::{desired_pac, restore_pac_alternates};
        let original = ProxyState::from([("wifi".into(), None)]);
        let a = desired_pac(&original, "http://127.0.0.1:10000/a/proxy.pac").unwrap();
        let b = desired_pac(&original, "http://127.0.0.1:10001/b/proxy.pac").unwrap();
        let c = desired_pac(&original, "http://127.0.0.1:10002/c/proxy.pac").unwrap();
        let lease = ProxyLease {
            original,
            owned: a.clone(),
            previous_pac: None,
            owner: 42,
        };
        let failed = lease.prepare_pac_replacement(b, &a, 42).unwrap();
        let retry = failed.prepare_pac_replacement(c, &a, 42).unwrap();
        let root = tempfile::tempdir().unwrap();
        let journal = root.path().join("proxy.json");
        save_lease(&journal, &retry).unwrap();
        let persisted: ProxyLease = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
        assert_eq!(persisted.previous_pac.as_ref(), Some(&a));
        let patch = restore_pac_alternates(
            &a,
            &persisted.original,
            &persisted.owned,
            persisted.previous_pac.as_ref(),
        )
        .unwrap();
        assert_eq!(patch["wifi"], None);
    }

    #[test]
    fn older_helpers_can_clean_up_but_must_be_updated_before_new_operations() {
        assert_eq!(
            serde_json::to_value(Request::Dns {
                enabled: false,
                port: None
            })
            .unwrap(),
            serde_json::json!({"operation":"dns","enabled":false}),
            "Old helpers reject unknown fields even during cleanup",
        );
        assert!(accepts_protocol(&Request::Status {}, PROTOCOL));
        for protocol in 2..PROTOCOL {
            assert!(!accepts_protocol(&Request::Status {}, protocol));
            assert!(!accepts_protocol(
                &Request::Dns {
                    enabled: true,
                    port: Some(25353)
                },
                protocol
            ));
            assert!(accepts_protocol(
                &Request::Dns {
                    enabled: false,
                    port: None
                },
                protocol
            ));
            assert!(accepts_protocol(
                &Request::Proxy {
                    state: ProxyState::new(),
                    restore: true,
                },
                protocol
            ));
            assert!(!accepts_protocol(
                &Request::Proxy {
                    state: ProxyState::new(),
                    restore: false,
                },
                protocol
            ));
        }
        assert!(!accepts_protocol(
            &Request::Dns {
                enabled: false,
                port: None
            },
            1
        ));
    }
    #[test]
    fn copying_helper_contents_creates_a_private_inode_without_source_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let destination = directory.path().join("destination");
        fs::write(&source, b"helper bytes").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o777)).unwrap();
        copy_contents(&source, &destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"helper bytes");
        assert_eq!(destination.metadata().unwrap().uid(), unsafe {
            libc::geteuid()
        });
        assert_eq!(destination.metadata().unwrap().mode() & 0o777, 0o600);
        assert_ne!(
            source.metadata().unwrap().ino(),
            destination.metadata().unwrap().ino()
        );
        assert!(
            copy_contents(&source, &destination).is_err(),
            "overwrote an existing helper target"
        );
    }

    #[test]
    fn proxy_adoption_moves_ownership_without_losing_the_original_settings() {
        use crate::platform::ProxyValue;
        let original = ProxyState::from([("original".into(), None)]);
        let owned = ProxyState::from([("owned".into(), Some(ProxyValue::Text("first".into())))]);
        let mut lease = None;
        adopt_lease(&mut lease, original.clone(), owned, 100);
        let next = ProxyState::from([("owned".into(), Some(ProxyValue::Text("second".into())))]);
        adopt_lease(&mut lease, ProxyState::new(), next.clone(), 200);
        let lease = lease.unwrap();
        assert_eq!(lease.original, original);
        assert_eq!(lease.owned, next);
        assert_eq!(lease.owner, 200);
    }
    #[test]
    fn service_protocol_does_not_accept_executables_or_shell_commands() {
        for data in [
            r#"{"operation":"execute","command":"id"}"#,
            r#"{"operation":"status","executable":"/tmp/untrusted"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(data).is_err());
        }
        assert!(serde_json::from_str::<Request>(r#"{"operation":"status"}"#).is_ok());
    }
    #[test]
    fn installed_service_has_fixed_root_paths_and_no_user_loader_environment() {
        let (label, directory, agent) = paths(501);
        assert_eq!(label, "org.peko.network.501");
        assert!(agent.starts_with("/Library/LaunchDaemons"));
        let text = plist(&label, &directory.join("peko-tun-launcher"), 501);
        assert!(text.contains("--macos-network-service"));
        assert!(!text.contains("EnvironmentVariables"));
        assert!(!text.contains("/Applications"));
    }
}
