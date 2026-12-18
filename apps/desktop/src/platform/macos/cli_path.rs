use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{fs::OpenOptionsExt, fs::symlink},
    path::Path,
};

const BIN: &str = ".local/share/peko/bin";
const MARKER: &str = "# >>> Peko CLI >>>";
const SH_CONFIG: &str = r#"
# >>> Peko CLI >>>
if [ -x "$HOME/.local/share/peko/bin/peko-cli" ] && ! command -v peko-cli >/dev/null 2>&1; then
    export PATH="${PATH:+$PATH:}$HOME/.local/share/peko/bin"
fi
# <<< Peko CLI <<<
"#;
const FISH_CONFIG: &str = r#"
# >>> Peko CLI >>>
if test -x "$HOME/.local/share/peko/bin/peko-cli"; and not type -q peko-cli
    set -gx PATH $PATH "$HOME/.local/share/peko/bin"
end
# <<< Peko CLI <<<
"#;

#[cfg(target_os = "macos")]
pub(crate) fn install() {
    let Some(home) = directories::BaseDirs::new() else {
        return;
    };
    let home = home.home_dir();
    let Ok(executable) = std::env::current_exe() else {
        return;
    };
    let Ok(executable) = executable.canonicalize() else {
        return;
    };
    let Some(app) = executable.ancestors().nth(3) else {
        return;
    };
    if app.extension().is_none_or(|extension| extension != "app")
        || !matches!(
            executable.file_name().and_then(|name| name.to_str()),
            Some("peko" | "clash-of-rust")
        )
        || executable.parent() != Some(&app.join("Contents/MacOS"))
        || ![
            Path::new("/Applications").to_path_buf(),
            home.join("Applications"),
        ]
        .into_iter()
        .any(|directory| {
            directory
                .canonicalize()
                .is_ok_and(|directory| app.parent() == Some(directory.as_path()))
        })
    {
        return;
    }
    let shell = std::env::var_os("SHELL").unwrap_or_else(|| "/bin/zsh".into());
    let shell = Path::new(&shell)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("zsh");
    let config_root = match shell {
        "zsh" => std::env::var_os("ZDOTDIR"),
        "fish" => std::env::var_os("XDG_CONFIG_HOME"),
        _ => None,
    };
    let _ = configure(
        home,
        shell,
        config_root.as_deref().map(Path::new),
        &app.join("Contents/MacOS/peko-cli"),
    );
}

fn configure(
    home: &Path,
    shell: &str,
    config_root: Option<&Path>,
    executable: &Path,
) -> io::Result<()> {
    let bin = home.join(BIN);
    let link = bin.join("peko-cli");
    if !executable.is_file() {
        return Ok(());
    }
    let config_root = config_root.filter(|directory| directory.is_absolute());
    let (profile, contents) = match shell {
        "zsh" => (config_root.unwrap_or(home).join(".zprofile"), SH_CONFIG),
        "bash" => (
            [".bash_profile", ".bash_login", ".profile"]
                .iter()
                .map(|name| home.join(name))
                .find(|path| path.exists() || path.is_symlink())
                .unwrap_or_else(|| home.join(".bash_profile")),
            SH_CONFIG,
        ),
        "sh" | "ksh" => (home.join(".profile"), SH_CONFIG),
        "fish" => (
            config_root
                .unwrap_or(&home.join(".config"))
                .join("fish/conf.d/peko.fish"),
            FISH_CONFIG,
        ),
        _ => return Ok(()),
    };
    fs::create_dir_all(&bin)?;
    match symlink(executable, &link) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if fs::read_link(&link).as_deref().ok() != Some(executable) {
                return Ok(());
            }
        }
        Err(error) => return Err(error),
    }
    if let Some(directory) = profile.parent() {
        fs::create_dir_all(directory)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(profile)?;
    if !file.metadata()?.is_file() {
        return Ok(());
    }
    file.lock()?;
    let mut previous = Vec::new();
    const MAX_PROFILE_BYTES: u64 = 1024 * 1024;
    (&mut file)
        .take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut previous)?;
    if previous.len() as u64 <= MAX_PROFILE_BYTES
        && !previous
            .split(|byte| *byte == b'\n')
            .any(|line| line == MARKER.as_bytes())
    {
        file.write_all(contents.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_one_profile_entry_and_preserves_existing_profile() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let home = root.path();
        let executable = home.join("Peko.app/Contents/MacOS/peko-cli");
        fs::create_dir_all(executable.parent().unwrap())?;
        fs::write(&executable, b"fixture")?;
        let profile = home.join(".bash_login");
        fs::write(&profile, "export EXISTING=1")?;
        configure(home, "bash", None, &executable)?;
        configure(home, "bash", None, &executable)?;
        assert_eq!(fs::read_link(home.join(BIN).join("peko-cli"))?, executable);
        assert_eq!(
            fs::read_to_string(profile)?,
            format!("export EXISTING=1{SH_CONFIG}")
        );
        assert!(!home.join(".bash_profile").exists());
        Ok(())
    }

    #[test]
    fn leaves_a_different_cor_and_profile_unchanged() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let home = root.path();
        let executable = home.join("peko-cli");
        fs::write(&executable, b"fixture")?;
        let bin = home.join(BIN);
        fs::create_dir_all(&bin)?;
        let link = bin.join("peko-cli");
        fs::write(&link, b"user command")?;
        configure(home, "zsh", None, &executable)?;
        assert_eq!(fs::read(&link)?, b"user command");
        assert!(!home.join(".zprofile").exists());
        Ok(())
    }

    #[test]
    fn shell_loads_the_link_only_when_no_cor_is_already_available() -> io::Result<()> {
        use std::{os::unix::fs::PermissionsExt, process::Command};

        let root = tempfile::tempdir()?;
        let home = root.path().join("home with spaces");
        fs::create_dir(&home)?;
        let config = home.join("shell config");
        let executable = home.join("original peko-cli");
        fs::write(&executable, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n")?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
        configure(&home, "zsh", Some(&config), &executable)?;
        configure(&home, "zsh", Some(&config), &executable)?;
        assert!(!home.join(".zprofile").exists());
        let shell_with_path = |path: &str, line: &str| {
            Command::new("/bin/sh")
                .env_clear()
                .env("HOME", &home)
                .env("PATH", path)
                .env("ZDOTDIR", &config)
                .args(["-c", line])
                .output()
        };
        let shell = |line: &str| shell_with_path("/usr/bin:/bin", line);
        let launched = shell(r#". "$ZDOTDIR/.zprofile"; peko-cli 'argument with spaces'"#)?;
        assert!(launched.status.success(), "{:?}", launched.stderr);
        assert_eq!(launched.stdout, b"argument with spaces\n");
        let existing_bin = root.path().join("existing bin");
        fs::create_dir(&existing_bin)?;
        let existing_cli = existing_bin.join("peko-cli");
        fs::write(&existing_cli, "#!/bin/sh\nprintf '%s\\n' existing\n")?;
        fs::set_permissions(&existing_cli, fs::Permissions::from_mode(0o755))?;
        let existing_path = format!("{}:/usr/bin:/bin", existing_bin.display());
        let existing = shell_with_path(
            &existing_path,
            r#". "$ZDOTDIR/.zprofile"; peko-cli; printf '%s\n' "$PATH""#,
        )?;
        assert!(existing.status.success(), "{:?}", existing.stderr);
        assert_eq!(
            existing.stdout,
            format!("existing\n{existing_path}\n").as_bytes()
        );
        fs::remove_file(&executable)?;
        let removed = shell(r#". "$ZDOTDIR/.zprofile"; test "$PATH" = /usr/bin:/bin"#)?;
        assert!(removed.status.success(), "{:?}", removed.stderr);
        Ok(())
    }
}
