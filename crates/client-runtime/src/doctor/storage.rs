use peko_client_core::{
    config::{Language, Settings, Store, overrides::GlobalOverride, parse_profile, read_profile},
    doctor::{ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation, Status},
};
use std::{io::ErrorKind, path::Path, time::Instant};

const LOW_SPACE_WARN: u64 = 200 * 1024 * 1024;
const CRITICAL_SPACE_FAIL: u64 = 50 * 1024 * 1024;

#[cfg(windows)]
fn available_disk_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free_to_caller: u64 = 0;
    // SAFETY: `wide` is a live NUL-terminated UTF-16 string and `free_to_caller`
    // is a valid aligned `u64` out-pointer for the synchronous Win32 call.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_to_caller,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(free_to_caller)
}

#[cfg(unix)]
fn available_disk_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "invalid path"))?;
    let mut stat: libc::statvfs = unsafe {
        // SAFETY: `libc::statvfs` is a C POD struct valid when zero-initialized.
        std::mem::zeroed()
    };
    // SAFETY: `c_path` is a live NUL-terminated string and `&mut stat` is valid
    // for the synchronous `statvfs` call.
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    Ok((stat.f_bavail as u64).saturating_mul(block_size))
}

#[cfg(not(any(windows, unix)))]
fn available_disk_bytes(_path: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::new(ErrorKind::Unsupported, "unsupported"))
}

pub(super) async fn check_data_dir(data_root: &Path, language: Language) -> CheckResult {
    let root = data_root.to_path_buf();
    tokio::task::spawn_blocking(move || check_data_dir_sync(&root, language))
        .await
        .unwrap_or_else(|error| {
            CheckResult::issue(
                "storage.data_dir",
                Category::Storage,
                language.text("数据目录与磁盘空间", "Data directory and disk space"),
                Status::Unknown,
                format!("数据目录检查中止：{error}"),
                "data_dir_check_failed",
                0,
            )
        })
}

fn check_data_dir_sync(root: &Path, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("数据目录与磁盘空间", "Data directory and disk space");
    if !root.exists() {
        return CheckResult::pass(
            "storage.data_dir",
            Category::Storage,
            title,
            language.text(
                "数据目录尚未创建；只读体检未创建该目录。",
                "Data directory does not exist yet; read-only doctor did not create it.",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![EvidenceEntry::new("exists", "false")]);
    }
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) => {
            return CheckResult::issue(
                "storage.data_dir",
                Category::Storage,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => format!("无法读取数据目录元数据：{error}"),
                    _ => format!("Could not read data directory metadata: {error}"),
                },
                "data_dir_unreadable",
                started.elapsed().as_millis() as u64,
            );
        }
    };
    if !metadata.is_dir() {
        return CheckResult::issue(
            "storage.data_dir",
            Category::Storage,
            title,
            Status::Fail,
            language.text(
                "数据目录路径不是有效目录。",
                "Data directory path is not a directory.",
            ),
            "data_dir_not_directory",
            started.elapsed().as_millis() as u64,
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe {
            // SAFETY: geteuid takes no pointers and always succeeds on Unix.
            libc::geteuid()
        };
        if metadata.uid() != uid {
            return CheckResult::issue(
                "storage.data_dir",
                Category::Storage,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => format!(
                        "数据目录属主（UID {}）与当前用户（UID {uid}）不一致。",
                        metadata.uid()
                    ),
                    _ => format!(
                        "Data directory owner (UID {}) does not match current user (UID {uid}).",
                        metadata.uid()
                    ),
                },
                "data_dir_owner_mismatch",
                started.elapsed().as_millis() as u64,
            )
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::CopyCommand,
                action_target: None,
                summary: language
                    .text(
                        "请以目录所属用户运行，或检查是否曾误用 root 启动导致权限污染。",
                        "Run as the owning user, or verify whether an earlier root invocation altered directory ownership.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("sudo peko-cli --user <USER> doctor".into()),
                blocked_reason: None,
            });
        }
    }

    if let Err(error) = std::fs::read_dir(root) {
        return CheckResult::issue(
            "storage.data_dir",
            Category::Storage,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => format!("无法读取数据目录内容：{error}"),
                _ => format!("Cannot read data directory entries: {error}"),
            },
            "data_dir_unreadable",
            started.elapsed().as_millis() as u64,
        );
    }

    let mut evidence = vec![EvidenceEntry::new("path", root.display().to_string())];
    match available_disk_bytes(root) {
        Ok(free) => {
            let free_mib = free / (1024 * 1024);
            evidence.push(EvidenceEntry::new("free_mib", free_mib.to_string()));
            if free < CRITICAL_SPACE_FAIL {
                return CheckResult::issue(
                    "storage.data_dir",
                    Category::Storage,
                    title,
                    Status::Fail,
                    match language {
                        Language::SimplifiedChinese => {
                            format!("数据目录所在磁盘可用空间严重不足（剩余 {free_mib} MiB）。")
                        }
                        _ => format!(
                            "Critically low free disk space on data directory volume ({free_mib} MiB left)."
                        ),
                    },
                    "disk_space_critical",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(evidence);
            }
            if free < LOW_SPACE_WARN {
                return CheckResult::issue(
                    "storage.data_dir",
                    Category::Storage,
                    title,
                    Status::Warn,
                    match language {
                        Language::SimplifiedChinese => {
                            format!("数据目录所在磁盘可用空间偏低（剩余 {free_mib} MiB）。")
                        }
                        _ => format!(
                            "Low free disk space on data directory volume ({free_mib} MiB left)."
                        ),
                    },
                    "disk_space_low",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(evidence);
            }
        }
        Err(_) => {
            evidence.push(EvidenceEntry::new("free_mib", "unknown"));
        }
    }

    CheckResult::pass(
        "storage.data_dir",
        Category::Storage,
        title,
        language.text(
            "数据目录读写状态与磁盘可用空间正常。",
            "Data directory access and free disk space look healthy.",
        ),
        started.elapsed().as_millis() as u64,
    )
    .with_evidence(evidence)
}

pub(super) async fn check_effective_config(
    data_root: &Path,
    remote: Option<&crate::control::Remote>,
    settings: Option<&Settings>,
    profiles: Option<&[peko_client_core::config::Profile]>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text(
        "生效配置与覆写校验",
        "Effective configuration and override check",
    );

    if let Some(remote) = remote
        && settings.is_some_and(|s| s.active_profile.is_some())
    {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            remote.request::<serde_json::Value>(crate::control::Command::CheckConfig),
        )
        .await;
        return match result {
            Ok(Ok(_)) => CheckResult::pass(
                "storage.effective_config",
                Category::Storage,
                title,
                language.text(
                    "已通过运行中的后台校验当前合成配置与覆写规则。",
                    "Live backend validated the effective configuration and override rules.",
                ),
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![EvidenceEntry::new("mode", "live_core_check")]),
            Ok(Err(error)) => {
                let message = format!("{error:#}");
                let is_override = message.contains("覆写") || message.contains("override");
                CheckResult::issue(
                    "storage.effective_config",
                    Category::Storage,
                    title,
                    Status::Fail,
                    match language {
                        Language::SimplifiedChinese => format!("当前生效配置校验失败：{message}"),
                        _ => format!("Effective configuration check failed: {message}"),
                    },
                    if is_override {
                        "global_override_invalid"
                    } else {
                        "effective_config_invalid"
                    },
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![EvidenceEntry::new("mode", "live_core_check")])
                .with_remediation(Remediation {
                    tier: FixTier::Manual,
                    fix_id: None,
                    action: if is_override {
                        ActionKind::OpenGlobalOverride
                    } else {
                        ActionKind::OpenSubscriptions
                    },
                    action_target: None,
                    summary: language
                        .text(
                            "检查订阅配置或全局 YAML 覆写中的语法和策略引用。",
                            "Review YAML syntax and policy references in the subscription or global override.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some(
                        if is_override {
                            "peko-cli config override check"
                        } else {
                            "peko-cli config check"
                        }
                        .into(),
                    ),
                    blocked_reason: None,
                })
            }
            Err(_) => CheckResult::issue(
                "storage.effective_config",
                Category::Storage,
                title,
                Status::Unknown,
                language.text(
                    "后台配置校验超过 5 秒未返回结果。",
                    "Live configuration check timed out after 5 seconds.",
                ),
                "config_check_timeout",
                started.elapsed().as_millis() as u64,
            ),
        };
    }

    let root = data_root.to_path_buf();
    let settings = settings.cloned();
    let profiles = profiles.map(|list| list.to_vec());
    tokio::task::spawn_blocking(move || {
        offline_config_check(
            &root,
            settings.as_ref(),
            profiles.as_deref(),
            language,
            started,
        )
    })
    .await
    .unwrap_or_else(|error| {
        CheckResult::issue(
            "storage.effective_config",
            Category::Storage,
            title,
            Status::Unknown,
            format!("离线配置校验中止：{error}"),
            "config_check_aborted",
            started.elapsed().as_millis() as u64,
        )
    })
}

fn offline_config_check(
    root: &Path,
    settings: Option<&Settings>,
    profiles: Option<&[peko_client_core::config::Profile]>,
    language: Language,
    started: Instant,
) -> CheckResult {
    let title = language.text(
        "生效配置与覆写校验",
        "Effective configuration and override check",
    );
    let Some(settings) = settings else {
        if !root.join("settings.json").exists() {
            return CheckResult::pass(
                "storage.effective_config",
                Category::Storage,
                title,
                language.text(
                    "配置尚未初始化，暂无待校验的订阅或覆写。",
                    "Settings are not initialized yet; no active subscription or override to check.",
                ),
                started.elapsed().as_millis() as u64,
            );
        }
        return CheckResult::issue(
            "storage.effective_config",
            Category::Storage,
            title,
            Status::Unknown,
            language.text(
                "settings.json 未能加载，无法离线校验配置。",
                "Could not validate configuration offline because settings.json failed to load.",
            ),
            "effective_config_unverified",
            started.elapsed().as_millis() as u64,
        );
    };
    let Some(active_id) = settings.active_profile.as_deref() else {
        return CheckResult::pass(
            "storage.effective_config",
            Category::Storage,
            title,
            language.text("尚未选择活动订阅。", "No active subscription is selected."),
            started.elapsed().as_millis() as u64,
        );
    };

    let store = Store {
        root: root.to_path_buf(),
    };
    let profile_path = match store.profile_path(active_id) {
        Ok(path) => path,
        Err(error) => {
            return CheckResult::issue(
                "storage.effective_config",
                Category::Storage,
                title,
                Status::Fail,
                format!("活动订阅 ID 无效：{error:#}"),
                "active_profile_id_invalid",
                started.elapsed().as_millis() as u64,
            );
        }
    };
    let raw = match read_profile(&profile_path) {
        Ok(raw) => raw,
        Err(error) => {
            let missing = error.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound)
            });
            return CheckResult::issue(
                "storage.effective_config",
                Category::Storage,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => format!("无法读取活动订阅 YAML：{error:#}"),
                    _ => format!("Could not read active subscription YAML: {error:#}"),
                },
                if missing {
                    "active_profile_file_missing"
                } else {
                    "active_profile_unreadable"
                },
                started.elapsed().as_millis() as u64,
            )
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::OpenSubscriptions,
                action_target: None,
                summary: language
                    .text(
                        "重新更新或切换可用订阅。",
                        "Update the subscription or switch to a valid subscription.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("peko-cli profile list".into()),
                blocked_reason: None,
            });
        }
    };
    if let Err(error) = parse_profile(&raw) {
        return CheckResult::issue(
            "storage.effective_config",
            Category::Storage,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => format!("活动订阅 YAML 解析失败：{error:#}"),
                _ => format!("Active subscription YAML failed syntax validation: {error:#}"),
            },
            "active_profile_yaml_invalid",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenSubscriptions,
            action_target: None,
            summary: language
                .text(
                    "检查或重新更新订阅源文件格式。",
                    "Inspect or re-update the subscription YAML source.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli profile update".into()),
            blocked_reason: None,
        });
    }

    let builtin = profiles
        .and_then(|list| list.iter().find(|p| p.id == active_id))
        .is_some_and(|p| p.builtin);
    if settings.global_override_enabled
        && !builtin
        && let Err(error) = GlobalOverride::applied(&store, true, false)
    {
        return CheckResult::issue(
            "storage.effective_config",
            Category::Storage,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => format!("已启用的全局覆写校验失败：{error:#}"),
                _ => format!("Enabled global YAML override failed validation: {error:#}"),
            },
            "global_override_invalid",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenGlobalOverride,
            action_target: None,
            summary: language
                .text(
                    "修正或停用全局覆写规则后再启动内核。",
                    "Fix or disable the global override before starting the core.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli config override check".into()),
            blocked_reason: None,
        });
    }

    CheckResult::pass(
        "storage.effective_config",
        Category::Storage,
        title,
        language.text(
            "离线 YAML 语法与已启用覆写校验通过（完整内核预检需在后台运行时执行）。",
            "Offline YAML syntax and enabled override validation passed (full core validation requires a running backend).",
        ),
        started.elapsed().as_millis() as u64,
    )
    .with_evidence(vec![EvidenceEntry::new("mode", "offline_syntax_only")])
}
