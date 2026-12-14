use super::{
    NAME, STOP, runtime,
    security::{self, Descriptor, wide},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::atomic::{AtomicPtr, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
        ERROR_SERVICE_NOT_ACTIVE, GetLastError,
    },
    Security::DACL_SECURITY_INFORMATION,
    System::Services::*,
};

struct Service(SC_HANDLE);
impl Service {
    fn new(raw: SC_HANDLE) -> Result<Self> {
        ensure!(
            !raw.is_null(),
            "Windows 服务操作失败：{}",
            std::io::Error::last_os_error()
        );
        Ok(Self(raw))
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn manager(access: u32) -> Result<Service> {
    Service::new(unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) })
}
fn open(access: u32) -> Result<Service> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    Service::new(unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), access) })
}
fn state(service: &Service) -> Result<u32> {
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0;
    ensure!(
        unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of_val(&status) as u32,
                &mut needed,
            )
        } != 0,
        "无法读取网络助手状态"
    );
    Ok(status.dwCurrentState)
}

pub fn start() -> Result<()> {
    let service = open(SERVICE_START | SERVICE_QUERY_STATUS)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match state(&service)? {
            SERVICE_RUNNING => return Ok(()),
            SERVICE_STOPPED => {
                if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
                    ensure!(
                        unsafe { GetLastError() } == ERROR_SERVICE_ALREADY_RUNNING,
                        "无法启动 Windows 网络助手：{}",
                        std::io::Error::last_os_error()
                    );
                }
            }
            SERVICE_START_PENDING | SERVICE_STOP_PENDING => {}
            other => bail!("网络助手状态异常：{other}"),
        }
        ensure!(Instant::now() < deadline, "Windows 网络助手启动超时");
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn exists() -> bool {
    open(SERVICE_QUERY_STATUS).is_ok()
}

pub(crate) fn query_state() -> Result<Option<u32>> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    // SAFETY: `wide(NAME)` creates a live NUL-terminated UTF-16 buffer for OpenServiceW.
    let raw = unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), SERVICE_QUERY_STATUS) };
    if raw.is_null() {
        // SAFETY: `GetLastError` immediately reads the calling thread's last-error slot.
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(None);
        }
        return Err(std::io::Error::last_os_error()).context("无法查询 Windows 网络助手服务");
    }
    let service = Service::new(raw)?;
    Ok(Some(state(&service)?))
}
pub fn server_pid() -> Result<u32> {
    let service = open(SERVICE_QUERY_STATUS)?;
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0;
    ensure!(
        unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of_val(&status) as u32,
                &mut needed,
            )
        } != 0
            && status.dwCurrentState == SERVICE_RUNNING
            && status.dwProcessId != 0,
        "网络助手身份尚未确认"
    );
    Ok(status.dwProcessId)
}

pub fn stop() -> Result<()> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    let raw = unsafe {
        OpenServiceW(
            manager.0,
            wide(NAME).as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        )
    };
    if raw.is_null() && unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST {
        return Ok(());
    }
    let service = Service::new(raw)?;
    if state(&service)? == SERVICE_STOPPED {
        return Ok(());
    }
    let mut status = unsafe { std::mem::zeroed() };
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        ensure!(
            unsafe { GetLastError() } == ERROR_SERVICE_NOT_ACTIVE,
            "无法停止旧网络助手"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while state(&service)? != SERVICE_STOPPED {
        ensure!(
            Instant::now() < deadline,
            "旧网络助手未退出，请关闭 TUN 后重试"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

struct Replacement {
    root: PathBuf,
    backup: Option<tempfile::TempDir>,
    files: Vec<(&'static str, bool)>,
    committed: bool,
    backup_retry_window: Duration,
}

#[derive(Debug)]
struct RollbackFailure {
    preserved_backup: PathBuf,
    failures: Vec<(&'static str, String)>,
}

fn retry_permission_denied(
    window: Duration,
    mut op: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<()> {
    let deadline = Instant::now() + window;
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(error)
                if error.kind() == ErrorKind::PermissionDenied && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
}

fn remove_if_present(path: &Path, window: Duration) -> std::io::Result<()> {
    retry_permission_denied(window, || match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    })
}

fn format_rollback_failure(failure: &RollbackFailure) -> String {
    let details = failure
        .failures
        .iter()
        .map(|(name, reason)| format!("{name}: {reason}"))
        .collect::<Vec<_>>()
        .join("；");
    format!(
        "回滚旧网络助手失败（{details}），旧文件备份已保留在 {}",
        failure.preserved_backup.display()
    )
}

impl Replacement {
    fn new(root: PathBuf, backup: tempfile::TempDir, backup_retry_window: Duration) -> Self {
        Self {
            root,
            backup: Some(backup),
            files: Vec::new(),
            committed: false,
            backup_retry_window,
        }
    }

    fn rollback(&mut self) -> std::result::Result<(), RollbackFailure> {
        let Some(backup) = self.backup.take() else {
            return Ok(());
        };
        let mut failures = Vec::new();
        for &(name, existed) in self.files.iter().rev() {
            let target = self.root.join(name);
            let backup_file = backup.path().join(name);
            if let Err(error) = remove_if_present(&target, self.backup_retry_window) {
                failures.push((
                    name,
                    format!("无法清理新文件 {}: {error}", target.display()),
                ));
                continue;
            }
            if existed
                && let Err(error) = retry_permission_denied(self.backup_retry_window, || {
                    std::fs::rename(&backup_file, &target)
                })
            {
                failures.push((
                    name,
                    format!("无法恢复旧文件 {}: {error}", target.display()),
                ));
            }
        }
        self.files.clear();
        if failures.is_empty() {
            let _ = backup.close();
            Ok(())
        } else {
            // Preserve every un-restored backup file on disk instead of letting TempDir delete it.
            let preserved_backup = backup.keep();
            Err(RollbackFailure {
                preserved_backup,
                failures,
            })
        }
    }

    fn commit(&mut self) {
        self.committed = true;
        if let Some(backup) = self.backup.take() {
            let _ = backup.close();
        }
    }
}

impl Drop for Replacement {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.rollback();
        }
    }
}

fn replace_and_commit(
    root: &Path,
    staged: &Path,
    backup: tempfile::TempDir,
    names: &[&'static str],
    move_retry_window: Duration,
    rollback_retry_window: Duration,
    configure: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut replacement = Replacement::new(root.to_path_buf(), backup, rollback_retry_window);
    let outcome = (|| -> Result<()> {
        let backup_dir = replacement
            .backup
            .as_ref()
            .context("网络助手备份目录不可用")?
            .path()
            .to_path_buf();
        for &name in names {
            let to = root.join(name);
            let existed = std::fs::symlink_metadata(&to).is_ok();
            if existed {
                let deadline = Instant::now() + move_retry_window;
                loop {
                    match std::fs::rename(&to, backup_dir.join(name)) {
                        Ok(()) => break,
                        Err(error)
                            if error.kind() == ErrorKind::PermissionDenied
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(100))
                        }
                        Err(error) => return Err(error).context("无法退出旧网络助手"),
                    }
                }
            }
            replacement.files.push((name, existed));
            std::fs::rename(staged.join(name), to)?;
        }
        configure()
    })();
    match outcome {
        Ok(()) => {
            replacement.commit();
            Ok(())
        }
        Err(install_error) => match replacement.rollback() {
            Ok(()) => Err(install_error),
            Err(rollback_error) => {
                Err(install_error.context(format_rollback_failure(&rollback_error)))
            }
        },
    }
}

fn configure_service(helper: &Path) -> Result<()> {
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let binary = wide(format!("\"{}\" --windows-service", helper.display()));
    let mut raw = unsafe {
        CreateServiceW(
            manager.0,
            wide(NAME).as_ptr(),
            wide("Peko Network").as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            binary.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if raw.is_null() && unsafe { GetLastError() } == ERROR_SERVICE_EXISTS {
        raw = unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), SERVICE_ALL_ACCESS) };
        ensure!(!raw.is_null(), "无法更新网络助手服务");
        if unsafe {
            ChangeServiceConfigW(
                raw,
                SERVICE_NO_CHANGE,
                SERVICE_DEMAND_START,
                SERVICE_NO_CHANGE,
                binary.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        } == 0
        {
            unsafe {
                CloseServiceHandle(raw);
            }
            bail!("无法更新网络助手启动配置");
        }
    }
    let service = Service::new(raw)?;
    // Interactive users can query/start it, but cannot stop, reconfigure or
    // replace the service. Every core lease is independently authenticated.
    let descriptor = Descriptor::new("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRP;;;IU)")?;
    ensure!(
        unsafe { SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, descriptor.raw()) }
            != 0,
        "无法设置网络助手访问权限"
    );
    Ok(())
}

pub fn install() -> Result<()> {
    use runtime::{CORE_EXE, CORE_MANIFEST, WINTUN_DLL};
    ensure!(
        security::administrator()?,
        "安装 Windows 网络助手需要管理员授权"
    );
    let source = std::env::current_exe()?;
    let bundle = source.parent().context("无法定位安装资源")?;
    let root = security::installed_directory()?;
    // This path is inside the real Known Folder, never an environment override.
    std::fs::create_dir_all(&root)?;
    ensure!(
        std::os::windows::fs::MetadataExt::file_attributes(&std::fs::symlink_metadata(&root)?)
            & 0x400
            == 0,
        "网络助手目录不能是链接"
    );
    security::protect(&root, true)?;
    let helper = root.join("peko-tun-launcher.exe");
    ensure!(source != helper, "请从客户端安装目录运行助手安装或修复");
    let staged = tempfile::Builder::new()
        .prefix("install-")
        .tempdir_in(&root)?;
    security::protect(staged.path(), false)?;
    let resources = bundle.join("resources");
    let artifacts = [CORE_EXE, WINTUN_DLL, CORE_MANIFEST];
    for (from, name) in std::iter::once((source.clone(), "peko-tun-launcher.exe"))
        .chain(artifacts.map(|name| (resources.join(name), name)))
    {
        ensure!(from.is_file(), "网络助手安装资源缺失：{}", from.display());
        let to = staged.path().join(name);
        std::fs::copy(from, &to)?;
        security::protect(&to, true)?;
    }
    drop(runtime::verify_core(staged.path())?);
    // Verify every new byte before stopping or replacing the old installation.
    stop()?;
    let backup = tempfile::Builder::new()
        .prefix("backup-")
        .tempdir_in(&root)?;
    security::protect(backup.path(), false)?;
    let names = ["peko-tun-launcher.exe", CORE_EXE, WINTUN_DLL, CORE_MANIFEST];
    replace_and_commit(
        &root,
        staged.path(),
        backup,
        &names,
        Duration::from_secs(10),
        Duration::from_secs(2),
        || configure_service(&helper),
    )
}

pub fn uninstall() -> Result<()> {
    ensure!(
        security::administrator()?,
        "移除 Windows 网络助手需要管理员授权"
    );
    stop()?;
    let manager = manager(SC_MANAGER_CONNECT)?;
    let raw = unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), 0x10000) };
    if !raw.is_null() {
        let service = Service::new(raw)?;
        ensure!(
            unsafe { DeleteService(service.0) } != 0,
            "无法删除网络助手服务"
        );
    } else {
        ensure!(
            unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST,
            "无法访问网络助手服务"
        );
    }
    let root = security::installed_directory()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while root.exists() {
        match std::fs::remove_dir_all(&root) {
            Ok(()) => break,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            Err(error) => return Err(error).context("无法清理网络助手文件"),
        }
    }
    Ok(())
}

static STATUS: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
fn report(state: u32, code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_START_PENDING {
            20_000
        } else {
            0
        },
    };
    unsafe {
        SetServiceStatus(STATUS.load(Ordering::SeqCst), &status);
    }
}
unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    if matches!(code, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        STOP.store(true, Ordering::SeqCst);
    }
    0
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), std::ptr::null())
    };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0);
    let result = std::panic::catch_unwind(|| {
        ensure!(
            security::current_user()? == "S-1-5-18",
            "网络助手服务必须由系统管理器启动"
        );
        let root = security::installed_directory()?;
        ensure!(
            std::env::current_exe()?.canonicalize()?
                == root.join("peko-tun-launcher.exe").canonicalize()?,
            "助手安装路径无效"
        );
        runtime::verify_core(&root)?;
        report(SERVICE_RUNNING, 0);
        super::serve()
    });
    report(
        SERVICE_STOPPED,
        if matches!(result, Ok(Ok(()))) {
            0
        } else {
            1066
        },
    );
}
pub fn dispatch() -> Result<()> {
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    ensure!(
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0,
        "无法接入 Windows 服务管理器：{}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    const TEST_FILES: [&str; 4] = [
        "peko-tun-launcher.exe",
        "meow.exe",
        "wintun.dll",
        "meow.manifest.json",
    ];

    fn write_fixture(directory: &Path, name: &str, bytes: &[u8]) {
        std::fs::write(directory.join(name), bytes).unwrap();
    }

    fn setup_pair(root: &Path, staged: &Path, existing: &[&str], staged_files: &[&str]) {
        for &name in existing {
            write_fixture(root, name, format!("old-{name}").as_bytes());
        }
        for &name in staged_files {
            write_fixture(staged, name, format!("new-{name}").as_bytes());
        }
    }

    fn backup_dirs(root: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(root)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_dir()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("backup-"))
            })
            .collect()
    }

    #[test]
    fn clean_rollback_restores_old_files_removes_new_ones_and_cleans_backup() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let staged = temp.path().join("staged");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&staged).unwrap();
        // Simulate an upgrade where wintun.dll is newly added and the other three existed.
        setup_pair(
            &root,
            &staged,
            &["peko-tun-launcher.exe", "meow.exe", "meow.manifest.json"],
            &TEST_FILES,
        );
        let backup = tempfile::Builder::new()
            .prefix("backup-")
            .tempdir_in(&root)
            .unwrap();

        let err = replace_and_commit(
            &root,
            &staged,
            backup,
            &TEST_FILES,
            Duration::ZERO,
            Duration::ZERO,
            || bail!("simulated scm failure"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("simulated scm failure"));
        assert_eq!(
            std::fs::read(root.join("peko-tun-launcher.exe")).unwrap(),
            b"old-peko-tun-launcher.exe"
        );
        assert_eq!(
            std::fs::read(root.join("meow.exe")).unwrap(),
            b"old-meow.exe"
        );
        assert_eq!(
            std::fs::read(root.join("meow.manifest.json")).unwrap(),
            b"old-meow.manifest.json"
        );
        assert!(!root.join("wintun.dll").exists());
        assert!(backup_dirs(&root).is_empty());
    }

    #[test]
    fn failed_rollback_preserves_backup_reports_location_and_allows_subsequent_repair() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let staged = temp.path().join("staged");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&staged).unwrap();
        setup_pair(&root, &staged, &TEST_FILES, &TEST_FILES);
        let backup = tempfile::Builder::new()
            .prefix("backup-")
            .tempdir_in(&root)
            .unwrap();
        let backup_path = backup.path().to_path_buf();

        // Lock the newly replaced meow.exe inside the configure callback without FILE_SHARE_DELETE
        // so rollback cannot remove it and must keep the backup directory intact.
        let mut locked_handle = None;
        let err = replace_and_commit(
            &root,
            &staged,
            backup,
            &TEST_FILES,
            Duration::ZERO,
            Duration::ZERO,
            || {
                let handle = std::fs::File::options()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(root.join("meow.exe"))?;
                locked_handle = Some(handle);
                bail!("simulated scm failure")
            },
        )
        .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("simulated scm failure"));
        assert!(message.contains("回滚旧网络助手失败"));
        assert!(message.contains("meow.exe"));
        assert!(message.contains(&backup_path.display().to_string()));

        // Other files were still restored, and the old meow.exe survives inside backup_path.
        assert_eq!(
            std::fs::read(root.join("peko-tun-launcher.exe")).unwrap(),
            b"old-peko-tun-launcher.exe"
        );
        assert_eq!(
            std::fs::read(root.join("wintun.dll")).unwrap(),
            b"old-wintun.dll"
        );
        assert_eq!(
            std::fs::read(root.join("meow.manifest.json")).unwrap(),
            b"old-meow.manifest.json"
        );
        assert_eq!(
            std::fs::read(root.join("meow.exe")).unwrap(),
            b"new-meow.exe"
        );
        assert!(backup_path.is_dir());
        assert_eq!(
            std::fs::read(backup_path.join("meow.exe")).unwrap(),
            b"old-meow.exe"
        );

        // Release the lock and verify a subsequent repair installation succeeds cleanly.
        drop(locked_handle);
        let repair_staged = temp.path().join("repair-staged");
        std::fs::create_dir_all(&repair_staged).unwrap();
        for &name in &TEST_FILES {
            write_fixture(&repair_staged, name, format!("repaired-{name}").as_bytes());
        }
        let repair_backup = tempfile::Builder::new()
            .prefix("backup-")
            .tempdir_in(&root)
            .unwrap();
        replace_and_commit(
            &root,
            &repair_staged,
            repair_backup,
            &TEST_FILES,
            Duration::ZERO,
            Duration::ZERO,
            || Ok(()),
        )
        .unwrap();
        for &name in &TEST_FILES {
            assert_eq!(
                std::fs::read(root.join(name)).unwrap(),
                format!("repaired-{name}").as_bytes()
            );
        }
    }

    #[test]
    fn drop_after_panic_preserves_backup_when_rollback_fails() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let staged = temp.path().join("staged");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&staged).unwrap();
        setup_pair(&root, &staged, &TEST_FILES, &TEST_FILES);
        let backup = tempfile::Builder::new()
            .prefix("backup-")
            .tempdir_in(&root)
            .unwrap();
        let backup_path = backup.path().to_path_buf();

        let _locked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut held = None;
            let _ = replace_and_commit(
                &root,
                &staged,
                backup,
                &TEST_FILES,
                Duration::ZERO,
                Duration::ZERO,
                || {
                    held = Some(
                        std::fs::File::options()
                            .read(true)
                            .share_mode(FILE_SHARE_READ)
                            .open(root.join("wintun.dll"))
                            .unwrap(),
                    );
                    panic!("simulated panic during service config");
                },
            );
            held
        }));

        assert!(backup_path.is_dir());
        assert_eq!(
            std::fs::read(backup_path.join("wintun.dll")).unwrap(),
            b"old-wintun.dll"
        );
    }
}
