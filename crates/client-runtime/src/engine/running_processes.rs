use peko_client_core::desktop_application_rules::{
    absolute_directory_path, image_name, parent_directory,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcess {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_match_dir: Option<String>,
}

/// Returns true if `path` resides under a Windows Store / MSIX `WindowsApps`
/// directory (such as `C:\Program Files\WindowsApps\...` or
/// `C:\Users\<user>\AppData\Local\Microsoft\WindowsApps\...`).
pub fn is_windows_apps_path(path: &str) -> bool {
    let trimmed = path.trim();
    let is_windows_abs = trimmed.starts_with(r"\\")
        || matches!(
            trimmed.as_bytes(),
            [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()
        );
    is_windows_abs
        && trimmed
            .split(['\\', '/'])
            .any(|segment| segment.eq_ignore_ascii_case("windowsapps"))
}

/// Enumerates currently running user-accessible processes with deduplicated
/// executable paths, sorted by executable name (case-insensitive).
pub fn list_running_processes() -> Vec<RunningProcess> {
    let raw_paths = platform_process_paths();
    deduplicate_and_sort(raw_paths)
}

fn deduplicate_and_sort(paths: impl IntoIterator<Item = String>) -> Vec<RunningProcess> {
    let mut seen: BTreeMap<String, RunningProcess> = BTreeMap::new();
    for path in paths {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = image_name(trimmed).to_owned();
        if name.is_empty() {
            continue;
        }
        let key = dedup_key(trimmed);
        seen.entry(key).or_insert_with(|| {
            let suggested_match_dir = detect_suggested_match_dir(trimmed);
            RunningProcess {
                name,
                path: trimmed.to_owned(),
                suggested_match_dir,
            }
        });
    }
    let mut items: Vec<RunningProcess> = seen.into_values().collect();
    items.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });
    items
}

fn dedup_key(path: &str) -> String {
    if cfg!(windows) || path.contains('\\') {
        path.replace('/', r"\").to_lowercase()
    } else {
        path.to_owned()
    }
}

/// Detects whether an executable resides inside a versioned subdirectory
/// (such as `app-1.2.3`, `version-2.0`, `v1.2.3`, or `130.0.6723.92`) and
/// returns the parent directory above that version folder so the UI can
/// suggest `MatchMode::DirectoryImage`.
pub fn detect_suggested_match_dir(path: &str) -> Option<String> {
    let mut current_dir = parent_directory(path)?;
    for depth in 0..2 {
        let segment = directory_leaf(&current_dir);
        if is_versioned_segment(segment) {
            let above = parent_directory(&current_dir)?;
            if absolute_directory_path(&above) {
                return Some(above);
            }
        }
        if depth == 0
            && matches!(
                segment.to_ascii_lowercase().as_str(),
                "bin" | "app" | "macos"
            )
        {
            current_dir = parent_directory(&current_dir)?;
        } else {
            break;
        }
    }
    None
}

fn directory_leaf(dir: &str) -> &str {
    if dir.starts_with('/') {
        dir.trim_end_matches('/').rsplit('/').next().unwrap_or(dir)
    } else {
        dir.trim_end_matches(['\\', '/'])
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(dir)
    }
}

fn is_versioned_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    for prefix in ["app-", "app_", "version-", "version_", "ver-", "ver_"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return starts_with_version_number(rest);
        }
    }
    if let Some(rest) = lower.strip_prefix('v') {
        return starts_with_dotted_version(rest);
    }
    starts_with_dotted_version(&lower)
}

fn starts_with_version_number(rest: &str) -> bool {
    rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

fn starts_with_dotted_version(rest: &str) -> bool {
    let mut parts = rest.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

#[cfg(windows)]
fn platform_process_paths() -> Vec<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS` and PID 0 takes
    // a snapshot of all processes and returns either a valid handle or `INVALID_HANDLE_VALUE`.
    let raw_snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw_snapshot.is_null() || raw_snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let snapshot = HandleGuard(raw_snapshot);

    let mut entry: PROCESSENTRY32W =
        // SAFETY: `PROCESSENTRY32W` is a plain Win32 C struct where all-zero is valid
        // before setting `dwSize`.
        unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    // SAFETY: `snapshot.0` is a valid ToolHelp snapshot handle and `entry` has `dwSize`
    // initialized to `size_of::<PROCESSENTRY32W>()`.
    let mut has_entry = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    let mut results = Vec::new();
    let mut buffer = vec![0u16; 1024];

    while has_entry {
        let pid = entry.th32ProcessID;
        if pid > 4 {
            // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` returns
            // either a valid process handle or null on access denied / exited process.
            let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !raw_proc.is_null() && raw_proc != INVALID_HANDLE_VALUE {
                let proc_handle = HandleGuard(raw_proc);
                let mut len = buffer.len() as u32;
                // SAFETY: `proc_handle.0` is a valid process handle, `buffer` is writable
                // for `len` UTF-16 code units, and `&mut len` is a valid pointer.
                let ok = unsafe {
                    QueryFullProcessImageNameW(proc_handle.0, 0, buffer.as_mut_ptr(), &mut len)
                };
                if ok != 0 && len > 0 {
                    let os = OsString::from_wide(&buffer[..len as usize]);
                    if let Some(raw_path) = os.to_str()
                        && let Some(normalized) = normalize_windows_process_path(raw_path)
                    {
                        results.push(normalized);
                    }
                }
            }
        }
        // SAFETY: `snapshot.0` is a valid ToolHelp snapshot handle and `entry.dwSize`
        // remains initialized.
        has_entry = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }

    results
}

#[cfg(windows)]
fn normalize_windows_process_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if let Some(unc) = trimmed.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{unc}"));
    }
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    if matches!(
        stripped.as_bytes(),
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()
    ) || stripped.starts_with(r"\\")
    {
        Some(stripped.to_owned())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn platform_process_paths() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let exe_link = entry.path().join("exe");
        let Ok(target) = std::fs::read_link(exe_link) else {
            continue;
        };
        let Some(path_str) = target.to_str() else {
            continue;
        };
        let cleaned = path_str.strip_suffix(" (deleted)").unwrap_or(path_str);
        if cleaned.starts_with('/') && !cleaned.ends_with('/') {
            results.push(cleaned.to_owned());
        }
    }
    results
}

#[cfg(target_os = "macos")]
fn platform_process_paths() -> Vec<String> {
    // PROC_PIDPATHINFO_MAXSIZE is 4 * MAXPATHLEN (4096).
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    // SAFETY: Passing null/0 to `proc_listallpids` queries the current number of PIDs.
    let count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Vec::new();
    }
    let capacity = (count as usize).saturating_add(64);
    let mut pids = vec![0i32; capacity];
    let byte_len = (pids.len() * std::mem::size_of::<i32>()) as libc::c_int;
    // SAFETY: `pids` is a valid writable buffer of `byte_len` bytes.
    let filled = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), byte_len) };
    if filled <= 0 {
        return Vec::new();
    }

    let mut results = Vec::new();
    let mut path_buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    for &pid in &pids[..(filled as usize).min(pids.len())] {
        if pid <= 0 {
            continue;
        }
        // SAFETY: `path_buf` is a writable buffer of `PROC_PIDPATHINFO_MAXSIZE` bytes.
        let written =
            unsafe { proc_pidpath(pid, path_buf.as_mut_ptr().cast(), path_buf.len() as u32) };
        if written > 0 {
            let slice = &path_buf[..(written as usize).min(path_buf.len())];
            if let Ok(path) = std::str::from_utf8(slice)
                && path.starts_with('/')
            {
                results.push(path.to_owned());
            }
        }
    }
    results
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn platform_process_paths() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_versioned_subdirectories() {
        assert_eq!(
            detect_suggested_match_dir(
                r"C:\Users\alice\AppData\Local\Discord\app-1.0.9163\Discord.exe"
            ),
            Some(r"C:\Users\alice\AppData\Local\Discord".into())
        );
        assert_eq!(
            detect_suggested_match_dir(
                r"C:\Program Files\Google\Chrome\Application\130.0.6723.92\chrome.exe"
            ),
            Some(r"C:\Program Files\Google\Chrome\Application".into())
        );
        assert_eq!(
            detect_suggested_match_dir("/opt/codex/v1.2.3/bin/codex"),
            Some("/opt/codex".into())
        );
        assert_eq!(
            detect_suggested_match_dir("/opt/tool/version-2.0/tool"),
            Some("/opt/tool".into())
        );
        assert_eq!(
            detect_suggested_match_dir(r"C:\Program Files\Firefox\firefox.exe"),
            None
        );
    }

    #[test]
    fn deduplicates_and_sorts_case_insensitively() {
        let items = deduplicate_and_sort([
            r"C:\Apps\zeta\zeta.exe".to_owned(),
            r"C:\Apps\Alpha\alpha.exe".to_owned(),
            r"c:\apps\alpha\alpha.exe".to_owned(),
        ]);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "alpha.exe");
        assert_eq!(items[1].name, "zeta.exe");
    }

    #[test]
    fn enumerates_running_processes_including_current() {
        let items = list_running_processes();
        assert!(!items.is_empty(), "expected at least one running process");
        if let Ok(exe) = std::env::current_exe()
            && let Some(name) = exe.file_name().and_then(|n| n.to_str())
        {
            assert!(
                items.iter().any(|p| p.name.eq_ignore_ascii_case(name)),
                "current test process {name} should be enumerated"
            );
        }
    }

    #[test]
    fn detects_windows_apps_paths_case_insensitively() {
        assert!(is_windows_apps_path(
            r"C:\Program Files\WindowsApps\Example.App_1.0_x64__abc\App.exe"
        ));
        assert!(is_windows_apps_path(
            r"C:/Users/alice/AppData/Local/Microsoft/windowsapps/wt.exe"
        ));
        assert!(!is_windows_apps_path(r"C:\Apps\WindowsAppsFake\app.exe"));
        assert!(!is_windows_apps_path("/Users/alice/WindowsApps/app"));
    }
}
