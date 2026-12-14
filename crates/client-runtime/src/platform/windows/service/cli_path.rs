use super::security;
use anyhow::{Context, Result, bail, ensure};
use std::{fs, io::ErrorKind, path::Path, ptr};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use winreg::{
    RegKey,
    enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY,
        REG_EXPAND_SZ, REG_SZ,
    },
    types::{FromRegValue, ToRegValue},
};

const PRODUCT: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Peko";
const LEGACY_PRODUCT: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ClashOfRust";
const MACHINE_ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const USER_ENVIRONMENT: &str = "Environment";
const OWNED: &str = "CliPathOwned";
const SCOPE: &str = "CliPathScope";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathScope {
    Machine,
    User,
}

impl PathScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::User => "user",
        }
    }

    fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            // Existing Program Files installations only recorded CliPathOwned.
            None | Some("machine") => Ok(Self::Machine),
            Some("user") => Ok(Self::User),
            Some(_) => bail!("PATH 作用域记录无效"),
        }
    }
}

fn target_scope(directory: &Path, program_files: &Path) -> PathScope {
    if directory != program_files && directory.starts_with(program_files) {
        PathScope::Machine
    } else {
        PathScope::User
    }
}

fn validate_install_directory(
    directory: &Path,
    program_files: &Path,
    display_path: &str,
) -> Result<()> {
    ensure!(
        directory.parent().is_some()
            && directory != program_files
            && directory.join("peko-cli.exe").is_file()
            && !display_path.contains([';', '%', '"', '\r', '\n']),
        "安装目录无效，无法添加到 PATH"
    );
    Ok(())
}

fn delete_optional_value(key: &RegKey, name: &str) -> Result<()> {
    match key.delete_value(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn set(enabled: bool) -> Result<()> {
    ensure!(security::administrator()?, "更新系统 PATH 需要管理员权限");
    let executable = std::env::current_exe()?;
    let directory = executable.parent().context("无法定位客户端目录")?;
    let directory = fs::canonicalize(directory)?;
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let access = KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY;
    let mut matched = None;
    for subkey in [PRODUCT, LEGACY_PRODUCT] {
        let product = match machine.open_subkey_with_flags(subkey, access) {
            Ok(product) => product,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let Ok(installed) = product.get_value::<String, _>("InstallLocation") else {
            continue;
        };
        if fs::canonicalize(&installed).is_ok_and(|path| path == directory) {
            matched = Some(product);
            break;
        }
    }
    let Some(product) = matched else {
        if !enabled {
            return Ok(());
        }
        anyhow::bail!("客户端路径与安装记录不一致");
    };
    let owned: Option<String> = match product.get_value(OWNED) {
        Ok(value) => Some(value),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if !enabled && owned.is_none() {
        return Ok(());
    }
    let program_files = fs::canonicalize(security::program_files()?)?;
    let path = directory.to_str().context("客户端路径不是有效的 Unicode")?;
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let recorded_scope: Option<String> = match product.get_value(SCOPE) {
        Ok(value) => Some(value),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let scope = if enabled {
        validate_install_directory(&directory, &program_files, path)?;
        target_scope(&directory, &program_files)
    } else {
        ensure!(owned.as_deref() == Some(path), "PATH 注册与安装目录不一致");
        PathScope::parse(recorded_scope.as_deref())?
    };
    let environment = match scope {
        PathScope::Machine => machine.open_subkey_with_flags(MACHINE_ENVIRONMENT, access)?,
        PathScope::User => {
            let user = RegKey::predef(HKEY_CURRENT_USER);
            if enabled {
                user.create_subkey_with_flags(USER_ENVIRONMENT, access)?.0
            } else {
                match user.open_subkey_with_flags(USER_ENVIRONMENT, access) {
                    Ok(key) => key,
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        product.delete_value(OWNED)?;
                        delete_optional_value(&product, SCOPE)?;
                        return Ok(());
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    };
    let (current, kind) = match environment.get_raw_value("Path") {
        Ok(value) => {
            ensure!(
                matches!(value.vtype, REG_SZ | REG_EXPAND_SZ),
                "系统 PATH 的注册表类型无效"
            );
            let text = std::ffi::OsString::from_reg_value(&value)?;
            (
                text.into_string()
                    .map_err(|_| anyhow::anyhow!("系统 PATH 不是有效的 Unicode"))?,
                value.vtype,
            )
        }
        Err(error) if error.kind() == ErrorKind::NotFound => (String::new(), REG_EXPAND_SZ),
        Err(error) => return Err(error.into()),
    };
    ensure!(!current.contains('\0'), "系统 PATH 包含无效字符");
    let updated = edit(&current, path, enabled);
    if let Some(updated) = updated {
        ensure!(
            updated.encode_utf16().count() < 32_767,
            "更新后的系统 PATH 超过长度限制"
        );
        let mut wrote_owned = false;
        let mut wrote_scope = false;
        if enabled && owned.is_none() {
            product.set_value(OWNED, &path)?;
            wrote_owned = true;
            if let Err(error) = product.set_value(SCOPE, &scope.as_str()) {
                let _ = product.delete_value(OWNED);
                return Err(error.into());
            }
            wrote_scope = true;
        } else if enabled && recorded_scope.as_deref() != Some(scope.as_str()) {
            product.set_value(SCOPE, &scope.as_str())?;
            wrote_scope = true;
        }
        let mut value = updated.to_reg_value();
        value.vtype = kind;
        if let Err(error) = environment.set_raw_value("Path", &value) {
            if wrote_owned {
                let _ = product.delete_value(OWNED);
            }
            if wrote_scope {
                match recorded_scope.as_deref() {
                    Some(prev) if !wrote_owned => {
                        let _ = product.set_value(SCOPE, &prev);
                    }
                    _ => {
                        let _ = product.delete_value(SCOPE);
                    }
                }
            }
            return Err(error.into());
        }
        let setting = security::wide("Environment");
        // SAFETY: The terminated string is live for the synchronous broadcast;
        // a null result pointer discards receiver-specific return values.
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                setting.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                200,
                ptr::null_mut(),
            );
        }
    }
    if !enabled {
        product.delete_value(OWNED)?;
        delete_optional_value(&product, SCOPE)?;
    }
    Ok(())
}

fn edit(current: &str, directory: &str, enabled: bool) -> Option<String> {
    let mut entries: Vec<_> = current.split(';').collect();
    if enabled {
        let matches = |entry: &str| {
            entry
                .trim()
                .trim_matches('"')
                .trim_end_matches(['\\', '/'])
                .replace('/', "\\")
                .eq_ignore_ascii_case(directory)
        };
        if entries.iter().any(|entry| matches(entry)) {
            return None;
        }
        if current.is_empty() {
            entries.clear();
        }
        entries.push(directory);
    } else {
        let index = entries.iter().rposition(|entry| *entry == directory)?;
        entries.remove(index);
    }
    Some(entries.join(";"))
}

#[cfg(test)]
mod tests {
    use super::{PathScope, edit, target_scope, validate_install_directory};
    use std::path::Path;

    const INSTALLATION: &str = r"C:\Program Files\测试目录";

    #[test]
    fn appends_after_existing_entries_and_keeps_registry_text() {
        let current = r"%SystemRoot%\system32;;C:\tools";
        let updated = format!("{current};{INSTALLATION}");
        assert_eq!(edit(current, INSTALLATION, true), Some(updated.clone()));
        assert_eq!(edit(&updated, INSTALLATION, true), None);
        assert_eq!(
            edit(&updated, INSTALLATION, false).as_deref(),
            Some(current)
        );
        assert_eq!(edit("", INSTALLATION, true).as_deref(), Some(INSTALLATION));
    }

    #[test]
    fn avoids_duplicate_entries_and_removes_only_the_recorded_spelling() {
        let existing = r#""c:/program files/测试目录/";C:\other"#;
        assert_eq!(edit(existing, INSTALLATION, true), None);
        assert_eq!(edit(existing, INSTALLATION, false), None);
        let duplicate = format!("{INSTALLATION};C:\\other;{INSTALLATION}");
        assert_eq!(
            edit(&duplicate, INSTALLATION, false),
            Some(format!("{INSTALLATION};C:\\other"))
        );
    }

    #[test]
    fn selects_machine_scope_only_under_program_files_and_user_scope_elsewhere() {
        let program_files = Path::new(r"C:\Program Files");
        assert_eq!(
            target_scope(Path::new(r"C:\Program Files\Peko"), program_files),
            PathScope::Machine
        );
        assert_eq!(target_scope(program_files, program_files), PathScope::User);
        assert_eq!(
            target_scope(Path::new(r"D:\Java\Peko"), program_files),
            PathScope::User
        );
    }

    #[test]
    fn validates_install_directory_and_parses_recorded_scope() {
        let temp = tempfile::tempdir().unwrap();
        let custom_dir = temp.path().join("Peko");
        std::fs::create_dir_all(&custom_dir).unwrap();
        let program_files = temp.path().join("Program Files");
        std::fs::create_dir_all(&program_files).unwrap();
        let display = custom_dir.to_string_lossy();

        // Missing peko-cli.exe fails.
        assert!(validate_install_directory(&custom_dir, &program_files, &display).is_err());

        std::fs::write(custom_dir.join("peko-cli.exe"), b"fixture").unwrap();
        assert!(validate_install_directory(&custom_dir, &program_files, &display).is_ok());

        // Rejects bare Program Files root, drive roots, and delimiter/percent characters.
        assert!(
            validate_install_directory(
                &program_files,
                &program_files,
                &program_files.to_string_lossy()
            )
            .is_err()
        );
        assert!(validate_install_directory(Path::new(r"D:\"), &program_files, r"D:\").is_err());
        assert!(validate_install_directory(&custom_dir, &program_files, r"D:\Java;Peko").is_err());
        assert!(
            validate_install_directory(&custom_dir, &program_files, r"D:\Java\%TEMP%").is_err()
        );

        assert_eq!(PathScope::parse(None).unwrap(), PathScope::Machine);
        assert_eq!(
            PathScope::parse(Some("machine")).unwrap(),
            PathScope::Machine
        );
        assert_eq!(PathScope::parse(Some("user")).unwrap(), PathScope::User);
        assert!(PathScope::parse(Some("invalid")).is_err());
    }
}
