//! SYSTEM-owned runtime snapshots. User files are opened under impersonation;
//! the privileged core never uses a user-writable working directory or loader path.
use super::{
    Request,
    security::{self, Handle, wide},
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation},
    Security::{
        ImpersonateLoggedOnUser, RevertToSelf, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Pipes::{CreatePipe, ImpersonateNamedPipeClient},
        SystemInformation::GetWindowsDirectoryW,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            GetCurrentThread, GetExitCodeProcess, OpenThreadToken, PROCESS_INFORMATION,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
            WaitForSingleObject,
        },
    },
};

const FILE_LIMIT: u64 = 128 * 1024 * 1024;
const TOTAL_LIMIT: u64 = 512 * 1024 * 1024;
pub struct Impersonation;
impl Impersonation {
    pub fn pipe(pipe: HANDLE) -> Result<Self> {
        ensure!(
            unsafe { ImpersonateNamedPipeClient(pipe) } != 0,
            "无法确认调用用户的文件权限"
        );
        Ok(Self)
    }
    pub fn token(token: &Handle) -> Result<Self> {
        ensure!(
            unsafe { ImpersonateLoggedOnUser(token.raw()) } != 0,
            "无法恢复用户缓存权限"
        );
        Ok(Self)
    }
}
impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: The guard remains on the impersonating thread.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

pub struct Snapshot {
    pub directory: tempfile::TempDir,
    original: PathBuf,
    token: Handle,
    baseline: BTreeMap<PathBuf, [u8; 32]>,
}

fn host_geo_state(relative: &Path) -> bool {
    let Some(name) = relative
        .components()
        .next()
        .and_then(|name| name.as_os_str().to_str())
    else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    name == "geo-transaction.json"
        || [".geo-backup-", ".geo-download-", ".geo-recovery-"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn collect(
    root: &Path,
    relative: &Path,
    files: &mut Vec<(PathBuf, File, u64)>,
    total: &mut u64,
    visited: &mut usize,
) -> Result<()> {
    ensure!(relative.components().count() <= 16, "内核运行目录嵌套过深");
    for entry in std::fs::read_dir(root.join(relative))? {
        *visited += 1;
        ensure!(*visited <= 4096, "内核运行目录项目过多");
        let entry = entry?;
        let child = relative.join(entry.file_name());
        if child.starts_with("temp") || host_geo_state(&child) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(entry.path())?;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "内核运行目录不能包含链接"
        );
        if metadata.is_dir() {
            collect(root, &child, files, total, visited)?;
            continue;
        }
        ensure!(
            metadata.is_file() && metadata.len() <= FILE_LIMIT && files.len() < 4096,
            "内核运行数据超出限制"
        );
        let extension = child
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        ensure!(
            !matches!(
                extension.as_str(),
                "exe" | "dll" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "lnk"
            ),
            "运行目录中不能放置可执行程序"
        );
        let file = File::open(entry.path())?;
        let size = file.metadata()?.len();
        *total = total.checked_add(size).context("内核文件大小无效")?;
        ensure!(*total <= TOTAL_LIMIT, "内核运行数据超过 512 MiB");
        files.push((child, file, size));
    }
    Ok(())
}

pub fn snapshot(
    pipe: HANDLE,
    request: &Request,
    candidate: Option<uuid::Uuid>,
) -> Result<Snapshot> {
    let root = security::installed_directory()?.join("runtime");
    std::fs::create_dir_all(&root)?;
    security::protect(&root, false)?;
    let directory = tempfile::Builder::new().prefix("core-").tempdir_in(&root)?;
    let impersonation = Impersonation::pipe(pipe)?;
    let mut token = std::ptr::null_mut();
    ensure!(
        unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
                1,
                &mut token,
            )
        } != 0,
        "无法保留用户文件权限"
    );
    let token = Handle::new(token)?;
    let original = request.directory.canonicalize()?;
    let config = request.config.canonicalize()?;
    ensure!(original.is_dir(), "内核配置路径无效");
    if let Some(generation) = candidate {
        let prefix = format!("capture-{}-", generation.simple());
        ensure!(
            config.parent() == Some(original.join("temp").as_path())
                && config
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| { name.starts_with(&prefix) && name.ends_with(".yaml") }),
            "Invalid reserved Windows configuration path"
        );
    } else {
        ensure!(config == original.join("config.yaml"), "内核配置路径无效");
    }
    let mut files = Vec::new();
    let mut total = 0;
    collect(&original, Path::new(""), &mut files, &mut total, &mut 0)?;
    if candidate.is_some() {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(config)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && metadata.len() <= 32 * 1024 * 1024,
            "Invalid reserved Windows configuration file"
        );
        files.retain(|(relative, _, size)| {
            if relative == Path::new("config.yaml") {
                total -= *size;
                false
            } else {
                true
            }
        });
        ensure!(
            total + metadata.len() <= TOTAL_LIMIT && files.len() < 4096,
            "Windows snapshot exceeds its limits"
        );
        files.push(("config.yaml".into(), file, metadata.len()));
    }
    drop(impersonation);
    for (relative, source, size) in files {
        let destination = directory.path().join(relative);
        std::fs::create_dir_all(destination.parent().context("运行文件路径无效")?)?;
        let mut destination = File::create(destination)?;
        let count = std::io::copy(&mut source.take(size + 1), &mut destination)?;
        ensure!(count == size, "复制时内核数据发生变化，请重试");
    }
    let config_file = directory.path().join("config.yaml");
    ensure!(
        std::fs::metadata(&config_file)?.len() <= 32 * 1024 * 1024,
        "内核配置过大"
    );
    let bytes = std::fs::read(config_file)?;
    let digest = candidate
        .map(|_| {
            request
                .reserve_config_digest
                .context("Missing Windows capture configuration digest")
        })
        .transpose()?;
    std::fs::write(
        directory.path().join("config.yaml"),
        sanitize_snapshot_config(&bytes, &original, digest)?,
    )?;
    std::fs::create_dir(directory.path().join("temp"))?;
    let baseline = cache_digests(directory.path())?;
    Ok(Snapshot {
        directory,
        original,
        token,
        baseline,
    })
}

fn sanitize_snapshot_config(
    bytes: &[u8],
    original: &Path,
    candidate_digest: Option<[u8; 32]>,
) -> Result<String> {
    ensure!(bytes.len() <= 32 * 1024 * 1024, "内核配置过大");
    if let Some(expected) = candidate_digest {
        ensure!(
            Sha256::digest(bytes).as_slice() == expected.as_slice(),
            "Windows capture's prepared configuration changed"
        );
        let parsed = peko_client_core::config::rule_sets::parse_compiled_payload(
            std::str::from_utf8(bytes)?,
        )?;
        ensure!(
            parsed
                .get("tun")
                .and_then(|tun| tun.get("enable"))
                .and_then(yaml_serde::Value::as_bool)
                == Some(false),
            "Windows capture's prepared configuration requires TUN off"
        );
    }
    peko_client_core::config::rule_sets::private_snapshot_payload(bytes, original)
}

impl Snapshot {
    pub fn refresh_cache(&mut self) -> Result<()> {
        let _impersonation = Impersonation::token(&self.token)?;
        let files = cache_files(&self.original)?;
        drop(_impersonation);
        restore_cache(self.directory.path(), files)?;
        self.baseline = cache_digests(self.directory.path())?;
        Ok(())
    }

    pub fn save_cache(&self) -> Result<()> {
        // Geo/config sources remain owned by the GUI. Mutable provider caches
        // and node selections must survive the transition back to a user core.
        let files = changed_cache_files(self.directory.path(), &self.baseline)?;
        let _impersonation = Impersonation::token(&self.token)?;
        restore_cache(&self.original, files)
    }
}

fn cache_digest(source: &mut File, size: u64) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut remaining = size;
    let mut buffer = [0u8; 8192];
    while remaining > 0 {
        let limit = usize::try_from(remaining)
            .unwrap_or(buffer.len())
            .min(buffer.len());
        let count = source.read(&mut buffer[..limit])?;
        ensure!(count > 0, "缓存数据发生变化");
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    ensure!(source.read(&mut [0u8; 1])? == 0, "缓存数据发生变化");
    Ok(hasher.finalize().into())
}

fn cache_digests(directory: &Path) -> Result<BTreeMap<PathBuf, [u8; 32]>> {
    let mut digests = BTreeMap::new();
    for (relative, mut source, size) in cache_files(directory)? {
        digests.insert(relative, cache_digest(&mut source, size)?);
    }
    Ok(digests)
}

fn changed_cache_files(
    directory: &Path,
    baseline: &BTreeMap<PathBuf, [u8; 32]>,
) -> Result<Vec<(PathBuf, File, u64)>> {
    let mut changed = Vec::new();
    for (relative, mut source, size) in cache_files(directory)? {
        let digest = cache_digest(&mut source, size)?;
        if baseline.get(&relative) != Some(&digest) {
            source.rewind()?;
            changed.push((relative, source, size));
        }
    }
    Ok(changed)
}

#[cfg(test)]
fn save_changed_cache(
    prepared: &Path,
    original: &Path,
    baseline: &BTreeMap<PathBuf, [u8; 32]>,
) -> Result<()> {
    restore_cache(original, changed_cache_files(prepared, baseline)?)
}

fn cache_files(directory: &Path) -> Result<Vec<(PathBuf, File, u64)>> {
    let mut files = Vec::new();
    collect(directory, Path::new(""), &mut files, &mut 0, &mut 0)?;
    files.retain(|(path, _, _)| {
        if peko_client_core::config::rule_sets::is_snapshot_file(path) {
            return false;
        }
        path.components().count() > 1
            || !matches!(
                path.to_str().map(str::to_ascii_lowercase).as_deref(),
                Some(
                    "config.yaml"
                        | "candidate.yaml"
                        | "geoip.dat"
                        | "geosite.dat"
                        | "country.mmdb"
                        | "asn.mmdb"
                        | "geodata.json"
                )
            )
    });
    Ok(files)
}

fn restore_cache(original: &Path, files: Vec<(PathBuf, File, u64)>) -> Result<()> {
    for (relative, source, size) in files {
        let path = original.join(relative);
        std::fs::create_dir_all(path.parent().context("缓存路径无效")?)?;
        let mut staged = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        ensure!(
            std::io::copy(&mut source.take(size + 1), &mut staged)? == size,
            "缓存数据发生变化"
        );
        staged.as_file().sync_all()?;
        staged.persist(path).map_err(|e| e.error)?;
    }
    Ok(())
}

pub(super) const CORE_EXE: &str = "meow.exe";
pub(super) const WINTUN_DLL: &str = "wintun.dll";
pub(super) const CORE_MANIFEST: &str = "core.json";

#[derive(serde::Deserialize, PartialEq, Eq)]
struct CoreManifest {
    engine: String,
    exe_sha256: String,
    wintun_sha256: String,
}

fn core_manifest(root: &Path) -> Result<CoreManifest> {
    let manifest: CoreManifest = serde_json::from_slice(&std::fs::read(root.join(CORE_MANIFEST))?)?;
    ensure!(manifest.engine == "meow", "内核清单需要声明 Meow");
    Ok(manifest)
}

pub(super) fn matches_bundle(installed: &Path, resources: &Path) -> bool {
    core_manifest(installed).is_ok_and(|current| {
        core_manifest(resources).is_ok_and(|bundled| current == bundled)
            && verify_core(installed).is_ok()
    })
}

fn verify_resource(root: &Path, name: &str, expected: &str) -> Result<File> {
    let path = root.join(name);
    let locked = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    let metadata = locked.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && crate::file_hash::hash_file(&path)?.0 == expected,
        "Windows 服务资源 {name} 校验失败，请修复安装"
    );
    Ok(locked)
}

pub(super) fn verify_core(root: &Path) -> Result<[File; 2]> {
    let manifest = core_manifest(root)?;
    Ok([
        verify_resource(root, CORE_EXE, &manifest.exe_sha256)?,
        verify_resource(root, WINTUN_DLL, &manifest.wintun_sha256)?,
    ])
}

pub struct Core {
    process: Handle,
    job: Handle,
    pid: u32,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    lease_input: Option<Handle>,
    _resource_locks: [File; 2],
}

pub(super) fn windows_directory() -> Result<PathBuf> {
    let mut system = vec![0u16; 32768];
    // SAFETY: The DWORD capacity matches the available writable UTF-16
    // units and the API initializes the returned prefix synchronously.
    let length = unsafe { GetWindowsDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    ensure!(length > 0 && length < system.len(), "无法定位系统目录");
    Ok(PathBuf::from(String::from_utf16(&system[..length])?))
}

impl Core {
    pub fn start(snapshot: &Snapshot, capture_instance: Option<&str>) -> Result<Self> {
        let root = security::installed_directory()?;
        let resource_locks = verify_core(&root)?;
        let job = Handle::new(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        ensure!(
            unsafe {
                SetInformationJobObject(
                    job.raw(),
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            } != 0,
            "无法创建内核生命周期隔离"
        );
        let attributes = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        fn child_pipe(
            attributes: &windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
            child_reads: bool,
        ) -> Result<(Handle, Handle)> {
            let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
            // SAFETY: The attributes and two writable handle slots live through the call.
            ensure!(
                unsafe { CreatePipe(&mut read, &mut write, attributes, 4096) } != 0,
                "无法创建内核通道"
            );
            let read = Handle::new(read)?;
            let write = Handle::new(write)?;
            let parent = if child_reads { &write } else { &read };
            // SAFETY: Parent owns this pipe end through the call; only the child end is inheritable.
            ensure!(
                unsafe { SetHandleInformation(parent.raw(), HANDLE_FLAG_INHERIT, 0) } != 0,
                "无法隔离内核通道"
            );
            Ok((read, write))
        }
        let (stdout, stdout_write) = child_pipe(&attributes, false)?;
        let (stderr, stderr_write) = child_pipe(&attributes, false)?;
        let (input, lease_input) = child_pipe(&attributes, true)?;
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of_val(&startup) as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = input.raw();
        startup.hStdOutput = stdout_write.raw();
        startup.hStdError = stderr_write.raw();
        let directory = snapshot.directory.path();
        let image = root.join(CORE_EXE);
        let mut command = wide(format!(
            "\"{}\" -d \"{}\" -f \"{}\" --managed-desktop",
            image.display(),
            directory.display(),
            directory.join("config.yaml").display()
        ));
        let system = windows_directory()?;
        let mut environment = Vec::new();
        if let Some(instance) = capture_instance {
            environment.extend(wide(format!(
                "{}={instance}",
                peko_client_core::capture_wire::ENV_CAPTURE_INSTANCE
            )));
        }
        for (key, value) in [
            ("PATH", system.join("System32")),
            ("SystemRoot", system.clone()),
            ("TEMP", directory.join("temp")),
            ("TMP", directory.join("temp")),
            ("USERPROFILE", directory.to_owned()),
            ("WINDIR", system),
        ] {
            environment.extend(wide(format!("{key}={}", value.display())));
        }
        environment.push(0);
        let mut information: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        ensure!(
            unsafe {
                CreateProcessW(
                    wide(image).as_ptr(),
                    command.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                    environment.as_ptr().cast(),
                    wide(&root).as_ptr(),
                    &startup,
                    &mut information,
                )
            } != 0,
            "服务启动内核失败：{}",
            std::io::Error::last_os_error()
        );
        let process = Handle::new(information.hProcess)?;
        let thread = Handle::new(information.hThread)?;
        if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0
            || unsafe { ResumeThread(thread.raw()) } == u32::MAX
        {
            unsafe {
                TerminateProcess(process.raw(), 1);
            }
            bail!("无法将内核放入受控生命周期");
        }
        Ok(Self {
            process,
            job,
            pid: information.dwProcessId,
            stdout: Some(File::from(stdout.0)),
            stderr: Some(File::from(stderr.0)),
            lease_input: Some(lease_input),
            _resource_locks: resource_locks,
        })
    }
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
    pub fn exit(&self) -> Option<i32> {
        if unsafe { WaitForSingleObject(self.process.raw(), 0) } != 0 {
            return None;
        }
        let mut code = 1;
        unsafe {
            GetExitCodeProcess(self.process.raw(), &mut code);
        }
        Some(code as i32)
    }
    pub fn stop(&mut self) {
        if self.lease_input.take().is_none() {
            return;
        }
        // SAFETY: The process handle stays owned while waiting for Meow to restore its TUN state.
        if unsafe { WaitForSingleObject(self.process.raw(), 10_000) } == 0 {
            return;
        }
        // SAFETY: The job and process handles remain live until this guard drops.
        unsafe {
            TerminateJobObject(self.job.raw(), 0);
            WaitForSingleObject(self.process.raw(), 5000);
        }
    }
}
impl Drop for Core {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(directory: &Path, relative: &str, contents: &[u8]) {
        let path = directory.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    #[test]
    fn application_capture_windows_late_cache_write_survives_successor_stop() {
        let temporary = tempfile::tempdir().unwrap();
        let host = temporary.path().join("host");
        let prepared = temporary.path().join("prepared");
        for relative in ["cache.db", "providers/work.yaml"] {
            fixture(&host, relative, b"old");
        }
        fixture(&prepared, "config.yaml", b"checked static payload");
        restore_cache(&prepared, cache_files(&host).unwrap()).unwrap();
        let baseline = cache_digests(&prepared).unwrap();
        for relative in ["cache.db", "providers/work.yaml"] {
            fixture(&host, relative, b"last writer");
        }
        save_changed_cache(&prepared, &host, &baseline).unwrap();
        for relative in ["cache.db", "providers/work.yaml"] {
            assert_eq!(std::fs::read(host.join(relative)).unwrap(), b"last writer");
        }
        fixture(&prepared, "providers/work.yaml", b"core updated");
        save_changed_cache(&prepared, &host, &baseline).unwrap();
        assert_eq!(
            std::fs::read(host.join("cache.db")).unwrap(),
            b"last writer"
        );
        assert_eq!(
            std::fs::read(host.join("providers/work.yaml")).unwrap(),
            b"core updated"
        );
    }

    #[test]
    fn application_capture_windows_staged_replacement_fails_content_binding() {
        let temporary = tempfile::tempdir().unwrap();
        let host = temporary.path();
        let name = "candidate.yaml";
        let yaml = b"external-controller: '127.0.0.1:9090'\nmixed-port: 7890\nsecret: 'local-secret'\ntun: {enable: false}\nmode: rule\n";
        let digest: [u8; 32] = Sha256::digest(yaml).into();
        fixture(host, name, yaml);
        assert!(
            sanitize_snapshot_config(&std::fs::read(host.join(name)).unwrap(), host, Some(digest))
                .is_ok()
        );
        let changed = String::from_utf8_lossy(yaml).replace("mode: rule", "mode: global");
        fixture(host, name, changed.as_bytes());
        assert!(
            sanitize_snapshot_config(&std::fs::read(host.join(name)).unwrap(), host, Some(digest))
                .is_err()
        );
    }

    #[test]
    fn service_accepts_only_the_verified_meow_and_wintun_pair() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path();
        fixture(directory, "meow.exe", b"test core");
        fixture(directory, "wintun.dll", b"test driver");
        let digest = |name| {
            crate::file_hash::hash_file(&directory.join(name))
                .unwrap()
                .0
        };
        let manifest = serde_json::json!({
            "engine": "meow",
            "exe_sha256": digest("meow.exe"),
            "wintun_sha256": digest("wintun.dll"),
        });
        fixture(
            directory,
            "core.json",
            &serde_json::to_vec(&manifest).unwrap(),
        );

        let locks = verify_core(directory).unwrap();
        assert!(std::fs::write(directory.join("wintun.dll"), b"locked").is_err());
        drop(locks);
        fixture(directory, "wintun.dll", b"bad driver");
        assert!(verify_core(directory).is_err());
        std::fs::remove_file(directory.join("wintun.dll")).unwrap();
        assert!(verify_core(directory).is_err());
    }

    #[test]
    fn service_snapshots_skip_geo_transactions_and_staging_before_opening_files() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path();
        for relative in [
            "GEO-TRANSACTION.JSON",
            ".geo-backup-old/GeoIP.dat",
            ".geo-backup-old.committed",
            ".geo-download-old/rejected.exe",
            ".geo-recovery-old/geo-transaction.json",
        ] {
            fixture(directory, relative, b"host-owned");
        }
        for relative in [
            "GeoIP.dat",
            "cache.db",
            "providers/subscription.yaml",
            "providers/.geo-backup-provider/cache.yaml",
        ] {
            fixture(directory, relative, b"core-input");
        }
        let mut files = Vec::new();
        collect(directory, Path::new(""), &mut files, &mut 0, &mut 0).unwrap();
        let names: Vec<_> = files.into_iter().map(|(name, _, _)| name).collect();
        assert_eq!(names.len(), 4);
        assert!(names.contains(&PathBuf::from("GeoIP.dat")));
        assert!(names.contains(&PathBuf::from("providers/subscription.yaml")));
        assert!(!names.iter().any(|name| host_geo_state(name)));
        assert!(directory.join(".geo-download-old/rejected.exe").exists());
    }

    #[test]
    fn restoring_a_stale_service_snapshot_cannot_resurrect_or_replace_geo_state() {
        for pending in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let original = temporary.path().join("user");
            let snapshot = temporary.path().join("service");
            for relative in [
                "config.yaml",
                "candidate.yaml",
                "GeoIP.dat",
                "GeoSite.dat",
                "Country.mmdb",
                "ASN.mmdb",
                "geodata.json",
            ] {
                fixture(&original, relative, b"current");
                fixture(&snapshot, relative, b"stale");
            }
            for relative in [
                "geo-transaction.json",
                ".geo-backup-old/GeoIP.dat",
                ".geo-backup-old.committed",
                ".geo-download-old/GeoSite.dat",
                ".geo-recovery-old/geo-transaction.json",
            ] {
                fixture(&snapshot, relative, b"stale");
            }
            fixture(&original, ".geo-backup-current/GeoIP.dat", b"current");
            if pending {
                fixture(&original, "geo-transaction.json", b"newer-transaction");
            }
            fixture(&snapshot, "cache.db", b"updated-cache");
            fixture(
                &snapshot,
                "providers/subscription.yaml",
                b"updated-provider",
            );
            restore_cache(&original, cache_files(&snapshot).unwrap()).unwrap();
            for relative in [
                "config.yaml",
                "candidate.yaml",
                "GeoIP.dat",
                "GeoSite.dat",
                "Country.mmdb",
                "ASN.mmdb",
                "geodata.json",
                ".geo-backup-current/GeoIP.dat",
            ] {
                assert_eq!(std::fs::read(original.join(relative)).unwrap(), b"current");
            }
            if pending {
                assert_eq!(
                    std::fs::read(original.join("geo-transaction.json")).unwrap(),
                    b"newer-transaction"
                );
            } else {
                assert!(!original.join("geo-transaction.json").exists());
            }
            for relative in [
                ".geo-backup-old",
                ".geo-backup-old.committed",
                ".geo-download-old",
                ".geo-recovery-old",
            ] {
                assert!(!original.join(relative).exists());
            }
            assert_eq!(
                std::fs::read(original.join("cache.db")).unwrap(),
                b"updated-cache"
            );
            assert_eq!(
                std::fs::read(original.join("providers/subscription.yaml")).unwrap(),
                b"updated-provider"
            );
            assert!(snapshot.join("geo-transaction.json").exists());
        }
    }
}
