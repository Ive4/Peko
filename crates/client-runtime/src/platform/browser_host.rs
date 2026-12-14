//! Native Messaging Host manifest and bundled Chromium extension management.
use crate::config::{Store, atomic_write};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Path, PathBuf},
};

pub const NATIVE_HOST_NAME: &str = "org.peko.browser";
pub const DEFAULT_EXTENSION_ID: &str = "jgonhmgkjekheeflnnfdkajkahhilfbl";

const HOST_DESCRIPTION: &str = "Peko browser companion native messaging host";

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub host_name: &'static str,
    pub executable: String,
    pub manifest_path: String,
    pub extension_ids: Vec<String>,
    pub registered_targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub host_name: &'static str,
    pub removed_manifests: Vec<String>,
    pub removed_targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostStatus {
    pub host_name: &'static str,
    pub default_extension_id: &'static str,
    pub manifest_path: String,
    pub manifest_exists: bool,
    pub registered_targets: Vec<String>,
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenedBrowser {
    pub browser_name: &'static str,
    pub extensions_url: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupOutcome {
    pub install_report: InstallReport,
    pub extension_dir: PathBuf,
    pub opened_browser: Option<OpenedBrowser>,
    pub browser_error: Option<String>,
}

/// Validate a 32-character Chromium extension ID (`a`..`p`).
pub fn validate_extension_id(id: &str) -> Result<()> {
    let trimmed = id.trim();
    ensure!(
        trimmed.len() == 32 && trimmed.bytes().all(|b| matches!(b, b'a'..=b'p')),
        "扩展 ID 必须是 32 位小写字母（a–p）"
    );
    Ok(())
}

pub fn normalize_executable_path(executable: &Path) -> Result<PathBuf> {
    let resolved = if executable.is_absolute() {
        executable.to_path_buf()
    } else {
        std::env::current_dir()?.join(executable)
    };
    let canonical = std::fs::canonicalize(&resolved).unwrap_or(resolved);
    #[cfg(windows)]
    {
        Ok(strip_windows_verbatim_prefix(&canonical))
    }
    #[cfg(not(windows))]
    {
        Ok(canonical)
    }
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

pub fn manifest_value(executable: &Path, extension_ids: &[String]) -> Result<serde_json::Value> {
    let mut unique = BTreeSet::new();
    for id in extension_ids {
        let trimmed = id.trim();
        validate_extension_id(trimmed)?;
        unique.insert(trimmed.to_owned());
    }
    ensure!(!unique.is_empty(), "至少需要一个有效的扩展 ID");
    let origins: Vec<String> = unique
        .into_iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    Ok(serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": HOST_DESCRIPTION,
        "path": executable.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": origins,
    }))
}

pub fn store_manifest_path(store: &Store) -> PathBuf {
    store
        .root
        .join("browser")
        .join(format!("{NATIVE_HOST_NAME}.json"))
}

fn collect_extension_ids(extra: &[String]) -> Result<Vec<String>> {
    let mut ids = BTreeSet::new();
    ids.insert(DEFAULT_EXTENSION_ID.to_owned());
    for id in extra {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            validate_extension_id(trimmed)?;
            ids.insert(trimmed.to_owned());
        }
    }
    Ok(ids.into_iter().collect())
}

fn write_manifest_file(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn read_allowed_origins(path: &Path) -> Vec<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Vec::new();
    };
    value
        .get("allowed_origins")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(windows)]
const WINDOWS_BROWSER_KEYS: [(&str, &str); 4] = [
    (
        "Google Chrome",
        r"Software\Google\Chrome\NativeMessagingHosts",
    ),
    (
        "Microsoft Edge",
        r"Software\Microsoft\Edge\NativeMessagingHosts",
    ),
    (
        "Brave Browser",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    ),
    ("Chromium", r"Software\Chromium\NativeMessagingHosts"),
];

#[cfg(windows)]
pub fn install(
    store: &Store,
    executable: &Path,
    extra_extension_ids: &[String],
) -> Result<InstallReport> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};

    let extension_ids = collect_extension_ids(extra_extension_ids)?;
    let exe_path = normalize_executable_path(executable)?;
    let manifest_path = store_manifest_path(store);
    let manifest = manifest_value(&exe_path, &extension_ids)?;
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    write_manifest_file(&manifest_path, &bytes)?;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let manifest_str = manifest_path.to_string_lossy().into_owned();
    let mut registered_targets = Vec::new();
    for (label, base) in WINDOWS_BROWSER_KEYS {
        let subkey_path = format!(r"{base}\{NATIVE_HOST_NAME}");
        let (key, _) = hkcu
            .create_subkey(&subkey_path)
            .with_context(|| format!("无法写入 {label} Native Messaging 注册表项"))?;
        key.set_value("", &manifest_str)
            .with_context(|| format!("无法设置 {label} Native Messaging 清单路径"))?;
        registered_targets.push(format!(r"HKCU\{subkey_path}"));
    }

    Ok(InstallReport {
        host_name: NATIVE_HOST_NAME,
        executable: exe_path.to_string_lossy().into_owned(),
        manifest_path: manifest_str,
        extension_ids,
        registered_targets,
    })
}

#[cfg(windows)]
pub fn uninstall(store: &Store) -> Result<UninstallReport> {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ},
    };

    let mut removed_manifests = Vec::new();
    let manifest_path = store_manifest_path(store);
    if manifest_path.exists() {
        std::fs::remove_file(&manifest_path)?;
        removed_manifests.push(manifest_path.to_string_lossy().into_owned());
    }

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut removed_targets = Vec::new();
    for (_, base) in WINDOWS_BROWSER_KEYS {
        let subkey_path = format!(r"{base}\{NATIVE_HOST_NAME}");
        if hkcu.open_subkey_with_flags(&subkey_path, KEY_READ).is_ok() {
            let _ = hkcu.delete_subkey_all(&subkey_path);
            removed_targets.push(format!(r"HKCU\{subkey_path}"));
        }
    }

    Ok(UninstallReport {
        host_name: NATIVE_HOST_NAME,
        removed_manifests,
        removed_targets,
    })
}

#[cfg(windows)]
pub fn status(store: &Store) -> Result<HostStatus> {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ},
    };

    let manifest_path = store_manifest_path(store);
    let manifest_str = manifest_path.to_string_lossy().into_owned();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut registered_targets = Vec::new();
    for (label, base) in WINDOWS_BROWSER_KEYS {
        let subkey_path = format!(r"{base}\{NATIVE_HOST_NAME}");
        if let Ok(key) = hkcu.open_subkey_with_flags(&subkey_path, KEY_READ)
            && let Ok(value) = key.get_value::<String, _>("")
        {
            registered_targets.push(format!("{label}: {value}"));
        }
    }

    Ok(HostStatus {
        host_name: NATIVE_HOST_NAME,
        default_extension_id: DEFAULT_EXTENSION_ID,
        manifest_path: manifest_str,
        manifest_exists: manifest_path.is_file(),
        registered_targets,
        allowed_origins: read_allowed_origins(&manifest_path),
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn unix_browser_dirs() -> Vec<(&'static str, PathBuf, bool)> {
    let Some(home) = directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf()) else {
        return Vec::new();
    };
    #[cfg(target_os = "macos")]
    let candidates = [
        (
            "Google Chrome",
            "Library/Application Support/Google/Chrome",
            true,
        ),
        (
            "Microsoft Edge",
            "Library/Application Support/Microsoft Edge",
            false,
        ),
        (
            "Brave Browser",
            "Library/Application Support/BraveSoftware/Brave-Browser",
            false,
        ),
        ("Chromium", "Library/Application Support/Chromium", false),
        ("Arc", "Library/Application Support/Arc/User Data", false),
    ];
    #[cfg(target_os = "linux")]
    let candidates = [
        ("Google Chrome", ".config/google-chrome", true),
        ("Chromium", ".config/chromium", false),
        (
            "Brave Browser",
            ".config/BraveSoftware/Brave-Browser",
            false,
        ),
        ("Microsoft Edge", ".config/microsoft-edge", false),
    ];
    candidates
        .into_iter()
        .map(|(label, rel, always_create)| (label, home.join(rel), always_create))
        .collect()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn install(
    store: &Store,
    executable: &Path,
    extra_extension_ids: &[String],
) -> Result<InstallReport> {
    let extension_ids = collect_extension_ids(extra_extension_ids)?;
    let exe_path = normalize_executable_path(executable)?;
    let manifest_path = store_manifest_path(store);
    let manifest = manifest_value(&exe_path, &extension_ids)?;
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    write_manifest_file(&manifest_path, &bytes)?;

    let mut registered_targets = Vec::new();
    for (label, base, always_create) in unix_browser_dirs() {
        if always_create || base.is_dir() {
            let target = base
                .join("NativeMessagingHosts")
                .join(format!("{NATIVE_HOST_NAME}.json"));
            write_manifest_file(&target, &bytes)?;
            registered_targets.push(format!("{label}: {}", target.display()));
        }
    }

    Ok(InstallReport {
        host_name: NATIVE_HOST_NAME,
        executable: exe_path.to_string_lossy().into_owned(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        extension_ids,
        registered_targets,
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn uninstall(store: &Store) -> Result<UninstallReport> {
    let mut removed_manifests = Vec::new();
    let manifest_path = store_manifest_path(store);
    if manifest_path.exists() {
        std::fs::remove_file(&manifest_path)?;
        removed_manifests.push(manifest_path.to_string_lossy().into_owned());
    }
    let mut removed_targets = Vec::new();
    for (_, base, _) in unix_browser_dirs() {
        let target = base
            .join("NativeMessagingHosts")
            .join(format!("{NATIVE_HOST_NAME}.json"));
        if target.exists() {
            std::fs::remove_file(&target)?;
            removed_targets.push(target.to_string_lossy().into_owned());
        }
    }
    Ok(UninstallReport {
        host_name: NATIVE_HOST_NAME,
        removed_manifests,
        removed_targets,
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn status(store: &Store) -> Result<HostStatus> {
    let manifest_path = store_manifest_path(store);
    let mut registered_targets = Vec::new();
    for (label, base, _) in unix_browser_dirs() {
        let target = base
            .join("NativeMessagingHosts")
            .join(format!("{NATIVE_HOST_NAME}.json"));
        if target.is_file() {
            registered_targets.push(format!("{label}: {}", target.display()));
        }
    }
    Ok(HostStatus {
        host_name: NATIVE_HOST_NAME,
        default_extension_id: DEFAULT_EXTENSION_ID,
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_exists: manifest_path.is_file(),
        registered_targets,
        allowed_origins: read_allowed_origins(&manifest_path),
    })
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn install(
    _store: &Store,
    _executable: &Path,
    _extra_extension_ids: &[String],
) -> Result<InstallReport> {
    anyhow::bail!("当前平台不支持浏览器 Native Messaging 注册")
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn uninstall(_store: &Store) -> Result<UninstallReport> {
    anyhow::bail!("当前平台不支持浏览器 Native Messaging 注销")
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn status(store: &Store) -> Result<HostStatus> {
    let manifest_path = store_manifest_path(store);
    Ok(HostStatus {
        host_name: NATIVE_HOST_NAME,
        default_extension_id: DEFAULT_EXTENSION_ID,
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_exists: manifest_path.is_file(),
        registered_targets: Vec::new(),
        allowed_origins: read_allowed_origins(&manifest_path),
    })
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
const BUNDLED_EXTENSION_FILES: [(&str, &[u8]); 13] = [
    (
        "manifest.json",
        include_bytes!("../../../../apps/browser-extension/manifest.json"),
    ),
    (
        "popup.html",
        include_bytes!("../../../../apps/browser-extension/popup.html"),
    ),
    (
        "background/service_worker.js",
        include_bytes!("../../../../apps/browser-extension/background/service_worker.js"),
    ),
    (
        "popup/popup.js",
        include_bytes!("../../../../apps/browser-extension/popup/popup.js"),
    ),
    (
        "shared/brand.js",
        include_bytes!("../../../../apps/browser-extension/shared/brand.js"),
    ),
    (
        "shared/domain.js",
        include_bytes!("../../../../apps/browser-extension/shared/domain.js"),
    ),
    (
        "shared/i18n.js",
        include_bytes!("../../../../apps/browser-extension/shared/i18n.js"),
    ),
    (
        "styles/tokens.css",
        include_bytes!("../../../../apps/browser-extension/styles/tokens.css"),
    ),
    (
        "styles/popup.css",
        include_bytes!("../../../../apps/browser-extension/styles/popup.css"),
    ),
    (
        "icons/icon-16.png",
        include_bytes!("../../../../apps/browser-extension/icons/icon-16.png"),
    ),
    (
        "icons/icon-32.png",
        include_bytes!("../../../../apps/browser-extension/icons/icon-32.png"),
    ),
    (
        "icons/icon-48.png",
        include_bytes!("../../../../apps/browser-extension/icons/icon-48.png"),
    ),
    (
        "icons/icon-128.png",
        include_bytes!("../../../../apps/browser-extension/icons/icon-128.png"),
    ),
];

pub fn extension_dir_path(store: &Store) -> PathBuf {
    let raw = store.root.join("browser-extension");
    #[cfg(windows)]
    {
        strip_windows_verbatim_prefix(&raw)
    }
    #[cfg(not(windows))]
    {
        raw
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn ensure_extension_dir(store: &Store) -> Result<PathBuf> {
    let dir = extension_dir_path(store);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("无法创建浏览器扩展目录：{}", dir.display()))?;
    for (rel, bytes) in BUNDLED_EXTENSION_FILES {
        let mut target = dir.clone();
        for component in rel.split('/') {
            target.push(component);
        }
        if std::fs::read(&target).ok().as_deref() != Some(bytes) {
            atomic_write(&target, bytes)?;
        }
    }
    Ok(dir)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn ensure_extension_dir(_store: &Store) -> Result<PathBuf> {
    bail!("当前平台不支持浏览器扩展目录释放")
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn resolve_cli_executable_from(current_exe: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let cli_name = if cfg!(windows) {
        "peko-cli.exe"
    } else {
        "peko-cli"
    };

    if let Some(exe_dir) = current_exe.parent() {
        let sibling = exe_dir.join(cli_name);
        if sibling.is_file() {
            return Some(sibling);
        }
        if let Some(parent) = exe_dir.parent() {
            for candidate in [
                parent.join(cli_name),
                parent.join("release").join(cli_name),
                parent.join("debug").join(cli_name),
            ] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(base) = directories::BaseDirs::new() {
        let linked = base.home_dir().join(".local/share/peko/bin").join(cli_name);
        if linked.is_file() {
            return Some(linked);
        }
    }

    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            let candidate = dir.join(cli_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn resolve_cli_executable() -> Result<PathBuf> {
    let current_exe = std::env::current_exe().context("无法确定当前可执行文件路径")?;
    let path_env = std::env::var_os("PATH");
    let found = resolve_cli_executable_from(&current_exe, path_env.as_deref())
        .context("未找到 peko-cli 可执行文件，请先安装完整 Peko 客户端或构建 peko-cli")?;
    normalize_executable_path(&found)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn resolve_cli_executable() -> Result<PathBuf> {
    bail!("当前平台不支持查找 peko-cli")
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowsBrowserSpec {
    browser_name: &'static str,
    exe_name: &'static str,
    extensions_url: &'static str,
    standard_rel_paths: &'static [&'static str],
}

#[cfg(windows)]
const WINDOWS_CHROME: WindowsBrowserSpec = WindowsBrowserSpec {
    browser_name: "Google Chrome",
    exe_name: "chrome.exe",
    extensions_url: "chrome://extensions/",
    standard_rel_paths: &[r"Google\Chrome\Application\chrome.exe"],
};

#[cfg(windows)]
const WINDOWS_EDGE: WindowsBrowserSpec = WindowsBrowserSpec {
    browser_name: "Microsoft Edge",
    exe_name: "msedge.exe",
    extensions_url: "edge://extensions/",
    standard_rel_paths: &[r"Microsoft\Edge\Application\msedge.exe"],
};

#[cfg(windows)]
const WINDOWS_BRAVE: WindowsBrowserSpec = WindowsBrowserSpec {
    browser_name: "Brave Browser",
    exe_name: "brave.exe",
    extensions_url: "brave://extensions/",
    standard_rel_paths: &[r"BraveSoftware\Brave-Browser\Application\brave.exe"],
};

#[cfg(windows)]
const WINDOWS_CHROMIUM: WindowsBrowserSpec = WindowsBrowserSpec {
    browser_name: "Chromium",
    exe_name: "chromium.exe",
    extensions_url: "chrome://extensions/",
    standard_rel_paths: &[r"Chromium\Application\chrome.exe"],
};

#[cfg(windows)]
fn windows_browser_order(default_prog_id: Option<&str>) -> [&'static WindowsBrowserSpec; 4] {
    let prog = default_prog_id.unwrap_or("").to_ascii_lowercase();
    if prog.starts_with("msedge") {
        [
            &WINDOWS_EDGE,
            &WINDOWS_CHROME,
            &WINDOWS_BRAVE,
            &WINDOWS_CHROMIUM,
        ]
    } else if prog.starts_with("brave") {
        [
            &WINDOWS_BRAVE,
            &WINDOWS_CHROME,
            &WINDOWS_EDGE,
            &WINDOWS_CHROMIUM,
        ]
    } else if prog.starts_with("chromium") {
        [
            &WINDOWS_CHROMIUM,
            &WINDOWS_CHROME,
            &WINDOWS_EDGE,
            &WINDOWS_BRAVE,
        ]
    } else {
        [
            &WINDOWS_CHROME,
            &WINDOWS_EDGE,
            &WINDOWS_BRAVE,
            &WINDOWS_CHROMIUM,
        ]
    }
}

#[cfg(windows)]
fn find_windows_browser_exe(spec: &WindowsBrowserSpec) -> Option<PathBuf> {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ},
    };

    let app_path_key = format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{}",
        spec.exe_name
    );
    for root in [
        RegKey::predef(HKEY_CURRENT_USER),
        RegKey::predef(HKEY_LOCAL_MACHINE),
    ] {
        if let Ok(key) = root.open_subkey_with_flags(&app_path_key, KEY_READ)
            && let Ok(raw) = key.get_value::<String, _>("")
        {
            let trimmed = raw.trim().trim_matches('"');
            if !trimmed.is_empty() {
                let candidate = PathBuf::from(trimmed);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
        if let Some(base) = std::env::var_os(env_key) {
            let base = PathBuf::from(base);
            for rel in spec.standard_rel_paths {
                let candidate = base.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

#[cfg(windows)]
pub fn open_extensions_page() -> Result<OpenedBrowser> {
    use std::process::{Command, Stdio};
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ},
    };

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let default_prog_id = hkcu
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            KEY_READ,
        )
        .ok()
        .and_then(|key| key.get_value::<String, _>("ProgId").ok());

    for spec in windows_browser_order(default_prog_id.as_deref()) {
        if let Some(exe) = find_windows_browser_exe(spec) {
            Command::new(&exe)
                .arg(spec.extensions_url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .with_context(|| format!("无法启动 {}", spec.browser_name))?;
            return Ok(OpenedBrowser {
                browser_name: spec.browser_name,
                extensions_url: spec.extensions_url,
            });
        }
    }

    bail!("未检测到已安装的 Chrome / Edge / Brave / Chromium 浏览器")
}

#[cfg(target_os = "macos")]
pub fn open_extensions_page() -> Result<OpenedBrowser> {
    use std::process::{Command, Stdio};

    const CANDIDATES: [(&str, &str); 5] = [
        ("Google Chrome", "chrome://extensions/"),
        ("Microsoft Edge", "edge://extensions/"),
        ("Brave Browser", "brave://extensions/"),
        ("Chromium", "chrome://extensions/"),
        ("Arc", "chrome://extensions/"),
    ];
    let home = directories::BaseDirs::new().map(|base| base.home_dir().to_path_buf());
    for (app_name, url) in CANDIDATES {
        let bundle = format!("{app_name}.app");
        let system_app = Path::new("/Applications").join(&bundle);
        let user_app = home
            .as_ref()
            .map(|h| h.join("Applications").join(&bundle))
            .is_some_and(|p| p.exists());
        if system_app.exists() || user_app {
            Command::new("/usr/bin/open")
                .args(["-a", app_name, url])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .with_context(|| format!("无法通过 {app_name} 打开扩展管理页"))?;
            return Ok(OpenedBrowser {
                browser_name: app_name,
                extensions_url: url,
            });
        }
    }

    bail!("未检测到已安装的 Chrome / Edge / Brave / Chromium 浏览器")
}

#[cfg(target_os = "linux")]
pub fn open_extensions_page() -> Result<OpenedBrowser> {
    use std::process::{Command, Stdio};

    const CANDIDATES: [(&str, &str, &str); 6] = [
        ("google-chrome", "Google Chrome", "chrome://extensions/"),
        (
            "google-chrome-stable",
            "Google Chrome",
            "chrome://extensions/",
        ),
        ("microsoft-edge", "Microsoft Edge", "edge://extensions/"),
        ("brave-browser", "Brave Browser", "brave://extensions/"),
        ("chromium", "Chromium", "chrome://extensions/"),
        ("chromium-browser", "Chromium", "chrome://extensions/"),
    ];
    let path_env = std::env::var_os("PATH");
    if let Some(raw_path) = path_env {
        let dirs: Vec<PathBuf> = std::env::split_paths(&raw_path).collect();
        for (bin, label, url) in CANDIDATES {
            if let Some(exe) = dirs.iter().map(|d| d.join(bin)).find(|p| p.is_file()) {
                Command::new(&exe)
                    .arg(url)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .with_context(|| format!("无法启动 {label}"))?;
                return Ok(OpenedBrowser {
                    browser_name: label,
                    extensions_url: url,
                });
            }
        }
    }

    bail!("未检测到已安装的 Chrome / Edge / Brave / Chromium 浏览器")
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn open_extensions_page() -> Result<OpenedBrowser> {
    bail!("当前平台不支持自动打开浏览器扩展页面")
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn prepare_and_open_extension(store: &Store) -> Result<SetupOutcome> {
    let extension_dir = ensure_extension_dir(store)?;
    let cli_exe = resolve_cli_executable()?;
    let install_report = install(store, &cli_exe, &[])?;
    let (opened_browser, browser_error) = match open_extensions_page() {
        Ok(opened) => (Some(opened), None),
        Err(error) => (None, Some(error.to_string())),
    };
    Ok(SetupOutcome {
        install_report,
        extension_dir,
        opened_browser,
        browser_error,
    })
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn prepare_and_open_extension(_store: &Store) -> Result<SetupOutcome> {
    bail!("当前平台不支持桌面端浏览器扩展配置")
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn open_extension_dir(store: &Store) -> Result<PathBuf> {
    let dir = ensure_extension_dir(store)?;
    crate::platform::open_directory(&dir)?;
    Ok(dir)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn open_extension_dir(_store: &Store) -> Result<PathBuf> {
    bail!("当前平台不支持打开浏览器扩展目录")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_chromium_extension_ids() {
        assert!(validate_extension_id(DEFAULT_EXTENSION_ID).is_ok());
        assert!(validate_extension_id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_ok());
        assert!(validate_extension_id("short").is_err());
        assert!(validate_extension_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
        assert!(validate_extension_id("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
    }

    #[test]
    fn builds_manifest_json_and_writes_atomically_in_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().to_path_buf(),
        };
        let exe = dir.path().join("peko-cli");
        let ids = collect_extension_ids(&["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()]).unwrap();
        let manifest = manifest_value(&exe, &ids).unwrap();
        assert_eq!(manifest["name"], NATIVE_HOST_NAME);
        assert_eq!(manifest["type"], "stdio");
        let origins = manifest["allowed_origins"].as_array().unwrap();
        assert_eq!(origins.len(), 2);
        assert!(
            origins
                .iter()
                .any(|v| v == &format!("chrome-extension://{DEFAULT_EXTENSION_ID}/"))
        );

        let path = store_manifest_path(&store);
        write_manifest_file(&path, &serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        assert!(path.is_file());
        let parsed = read_allowed_origins(&path);
        assert_eq!(parsed.len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn strips_windows_verbatim_path_prefixes() {
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\C:\Program Files\Peko\peko-cli.exe")),
            PathBuf::from(r"C:\Program Files\Peko\peko-cli.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\server\share\peko-cli.exe")),
            PathBuf::from(r"\\server\share\peko-cli.exe")
        );
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    #[test]
    fn materializes_embedded_extension_bundle_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().to_path_buf(),
        };
        let ext_dir = ensure_extension_dir(&store).unwrap();
        assert!(ext_dir.is_dir());
        for (rel, expected_bytes) in BUNDLED_EXTENSION_FILES {
            let mut path = ext_dir.clone();
            for component in rel.split('/') {
                path.push(component);
            }
            assert!(path.is_file(), "missing materialized asset: {rel}");
            assert_eq!(std::fs::read(&path).unwrap(), expected_bytes);
        }
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(ext_dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["manifest_version"], 3);
        let second = ensure_extension_dir(&store).unwrap();
        assert_eq!(second, ext_dir);
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    #[test]
    fn resolves_cli_executable_from_sibling_dev_profile_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let cli_name = if cfg!(windows) {
            "peko-cli.exe"
        } else {
            "peko-cli"
        };

        let target_root = dir.path().join("target");
        let debug_dir = target_root.join("debug");
        let release_dir = target_root.join("release");
        std::fs::create_dir_all(&debug_dir).unwrap();
        std::fs::create_dir_all(&release_dir).unwrap();

        let fake_gui = debug_dir.join("peko.exe");
        std::fs::write(&fake_gui, b"gui").unwrap();

        // Fallback to sibling release profile when only release cli exists.
        let release_cli = release_dir.join(cli_name);
        std::fs::write(&release_cli, b"cli").unwrap();
        assert_eq!(
            resolve_cli_executable_from(&fake_gui, None).unwrap(),
            release_cli
        );

        // Direct sibling next to GUI takes precedence.
        let debug_cli = debug_dir.join(cli_name);
        std::fs::write(&debug_cli, b"cli").unwrap();
        assert_eq!(
            resolve_cli_executable_from(&fake_gui, None).unwrap(),
            debug_cli
        );

        // Falls back to PATH when no sibling binary exists.
        let isolated = dir.path().join("other").join("peko.exe");
        let path_dir = dir.path().join("bin");
        std::fs::create_dir_all(&path_dir).unwrap();
        let path_cli = path_dir.join(cli_name);
        std::fs::write(&path_cli, b"cli").unwrap();
        assert_eq!(
            resolve_cli_executable_from(&isolated, Some(path_dir.as_os_str())).unwrap(),
            path_cli
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_browser_order_prioritizes_default_chromium_prog_id() {
        let edge_first = windows_browser_order(Some("MSEdgeHTM"));
        assert_eq!(edge_first[0].browser_name, "Microsoft Edge");
        assert_eq!(edge_first[0].extensions_url, "edge://extensions/");

        let chrome_first = windows_browser_order(Some("ChromeHTML"));
        assert_eq!(chrome_first[0].browser_name, "Google Chrome");

        let fallback = windows_browser_order(Some("FirefoxURL-308046B0AF4A39CB"));
        assert_eq!(fallback[0].browser_name, "Google Chrome");
        assert_eq!(fallback[1].browser_name, "Microsoft Edge");
    }
}
