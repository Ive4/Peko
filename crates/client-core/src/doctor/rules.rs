use super::advice::{UpdateInstallRecord, startup_stage_guidance, update_failure_summary};
use super::model::{
    ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation, Status,
};
use crate::{
    api::{MeasurementCode, MeasurementDiagnostic},
    config::{FakeIpFilterPreset, Language, Profile, Settings, Store, fake_ip_preset_path},
    geodata::{GEO_FILES, verify_geo},
    support::{open_regular, read_json},
};
use serde::Deserialize;
use serde_json::Value;
use std::{io::ErrorKind, path::Path, time::Instant};

const MAX_DIR_SCAN: usize = 256;

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == ErrorKind::NotFound)
    })
}

pub fn check_geodata(runtime_dir: &Path, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("Geo 数据与恢复记录", "Geo data and recovery records");
    if !runtime_dir.exists() {
        return CheckResult::pass(
            "install.geodata",
            Category::Install,
            title,
            language.text(
                "运行目录尚未初始化，首次启动时将自动复制随包 Geo 数据。",
                "Runtime directory is not initialized yet; bundled Geo data will be seeded on first launch.",
            ),
            elapsed_ms(started),
        );
    }

    let entries = match std::fs::read_dir(runtime_dir) {
        Ok(entries) => entries,
        Err(error) => {
            return CheckResult::issue(
                "install.geodata",
                Category::Install,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => {
                        format!("无法读取运行目录中的 Geo 状态：{error}")
                    }
                    _ => format!("Could not read Geo state in runtime directory: {error}"),
                },
                "geo_runtime_unreadable",
                elapsed_ms(started),
            );
        }
    };

    let mut has_transaction = false;
    let mut recovery_dirs = Vec::new();
    let mut backup_markers = 0usize;
    let mut download_dirs = 0usize;
    let mut has_config_yaml = false;
    let mut has_manifest = false;
    let mut present_geo_files = 0usize;

    for entry in entries.take(MAX_DIR_SCAN).flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_dir =
            std::fs::symlink_metadata(entry.path()).is_ok_and(|metadata| metadata.is_dir());
        if name == "geo-transaction.json" {
            has_transaction = true;
        } else if name == "geodata.json" {
            has_manifest = true;
        } else if name == "config.yaml" {
            has_config_yaml = true;
        } else if GEO_FILES.iter().any(|geo| *geo == name.as_ref()) {
            present_geo_files += 1;
        } else if name.starts_with(".geo-recovery-") && is_dir {
            recovery_dirs.push(name.into_owned());
        } else if name.starts_with(".geo-backup-") && name.ends_with(".committed") {
            backup_markers += 1;
        } else if name.starts_with(".geo-download-") && is_dir {
            download_dirs += 1;
        }
    }

    if has_transaction || !recovery_dirs.is_empty() {
        let mut evidence = vec![
            EvidenceEntry::new(
                "geo-transaction.json",
                if has_transaction { "present" } else { "absent" },
            ),
            EvidenceEntry::new("recovery_dirs", recovery_dirs.len().to_string()),
        ];
        if backup_markers > 0 {
            evidence.push(EvidenceEntry::new(
                "committed_backups",
                backup_markers.to_string(),
            ));
        }
        if download_dirs > 0 {
            evidence.push(EvidenceEntry::new(
                "incomplete_downloads",
                download_dirs.to_string(),
            ));
        }
        return CheckResult::issue(
            "install.geodata",
            Category::Install,
            title,
            Status::Warn,
            language.text(
                "检测到未完成的 Geo 事务或恢复现场；已保留现场文件以便排查，不会自动删除。",
                "Found an interrupted Geo transaction or recovery snapshot; evidence is preserved untouched.",
            ),
            "geo_recovery_pending",
            elapsed_ms(started),
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenSettingsUpdates,
            action_target: None,
            summary: language
                .text(
                    "保留恢复记录的同时查看日志，或使用 Geo 更新重新下载并提交整组数据。",
                    "Review logs while keeping recovery evidence, or run a Geo update to commit a verified set.",
                )
                .to_owned(),
            steps: vec![
                language
                    .text(
                        "先运行 peko-cli diagnose --offline 保存现有 Geo 恢复证据。",
                        "Preserve current Geo recovery evidence first with peko-cli diagnose --offline.",
                    )
                    .to_owned(),
                language
                    .text(
                        "再执行 peko-cli geo update 或在「设置 → 更新与数据」中更新 Geo。",
                        "Then run peko-cli geo update or update Geo in Settings -> Updates & Data.",
                    )
                    .to_owned(),
            ],
            command: Some("peko-cli geo status".into()),
            blocked_reason: None,
        });
    }

    if !has_manifest && present_geo_files == 0 && !has_config_yaml {
        return CheckResult::pass(
            "install.geodata",
            Category::Install,
            title,
            language.text(
                "运行目录尚未初始化 Geo 数据，将在首次启动内核时自动写入。",
                "Geo data has not been seeded yet; it will be initialized when the core first starts.",
            ),
            elapsed_ms(started),
        );
    }

    match verify_geo(runtime_dir) {
        Ok(manifest) => CheckResult::pass(
            "install.geodata",
            Category::Install,
            title,
            language.text(
                "Geo 清单与全部数据文件 SHA256 校验通过。",
                "Geo manifest and all data files passed SHA256 verification.",
            ),
            elapsed_ms(started),
        )
        .with_evidence(vec![
            EvidenceEntry::new("source", manifest.source.as_str()),
            EvidenceEntry::new("version", manifest.version),
            EvidenceEntry::new("files", manifest.files.len().to_string()),
        ]),
        Err(error) => {
            let code = if !has_manifest || present_geo_files < GEO_FILES.len() {
                "geo_files_missing"
            } else {
                "geo_manifest_invalid"
            };
            CheckResult::issue(
                "install.geodata",
                Category::Install,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => format!("Geo 数据校验未通过：{error:#}"),
                    _ => format!("Geo data verification failed: {error:#}"),
                },
                code,
                elapsed_ms(started),
            )
            .with_evidence(vec![
                EvidenceEntry::new(
                    "geodata.json",
                    if has_manifest { "present" } else { "missing" },
                ),
                EvidenceEntry::new(
                    "geo_files_present",
                    format!("{present_geo_files}/{}", GEO_FILES.len()),
                ),
            ])
            .with_remediation(Remediation {
                tier: FixTier::SafeAuto,
                fix_id: Some("install.refresh_geo".into()),
                action: ActionKind::Fix,
                action_target: None,
                summary: language
                    .text(
                        "重新校验或从已选源下载并原子替换完整 Geo 数据。",
                        "Re-seed or download and verify the full Geo data set.",
                    )
                    .to_owned(),
                steps: vec![
                    language
                        .text(
                            "运行 peko-cli geo update 或在「设置 → 更新与数据」更新 Geo 数据。",
                            "Run peko-cli geo update or update Geo data in Settings -> Updates & Data.",
                        )
                        .to_owned(),
                ],
                command: Some("peko-cli geo update".into()),
                blocked_reason: None,
            })
        }
    }
}

pub fn check_update_failure(root: &Path, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("更新安装记录", "Update installation record");
    let path = root.join("update-install.json");
    let value = match read_json(&path) {
        Ok(value) => value,
        Err(error) if is_not_found(&error) => {
            return CheckResult::pass(
                "install.update_failure",
                Category::Install,
                title,
                language.text(
                    "没有未处理的更新安装失败记录。",
                    "No unresolved update installation failures.",
                ),
                elapsed_ms(started),
            );
        }
        Err(error) => {
            return CheckResult::issue(
                "install.update_failure",
                Category::Install,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => format!("无法读取更新安装记录：{error:#}"),
                    _ => format!("Could not read update installation record: {error:#}"),
                },
                "update_record_unreadable",
                elapsed_ms(started),
            );
        }
    };

    let Ok(record) = serde_json::from_value::<UpdateInstallRecord>(value) else {
        return CheckResult::issue(
            "install.update_failure",
            Category::Install,
            title,
            Status::Unknown,
            language.text(
                "更新安装记录格式未知或已损坏。",
                "Update installation record has an unknown or invalid format.",
            ),
            "update_record_invalid",
            elapsed_ms(started),
        );
    };

    if record.state == "failed" || (record.error && record.state != "succeeded") {
        let mut evidence = vec![
            EvidenceEntry::new(
                "version",
                if record.version.is_empty() {
                    "unknown"
                } else {
                    &record.version
                },
            ),
            EvidenceEntry::new("state", &record.state),
            EvidenceEntry::new("acknowledged", record.acknowledged.to_string()),
        ];
        if let Some(failure) = record
            .installer_failure
            .as_ref()
            .filter(|failure| failure.schema == 1)
        {
            evidence.push(EvidenceEntry::new("stage", &failure.stage));
            evidence.push(EvidenceEntry::new("file", &failure.file));
            evidence.push(EvidenceEntry::new(
                "win32_error",
                failure.win32_error.to_string(),
            ));
            evidence.push(EvidenceEntry::new(
                "exit_code",
                failure.exit_code.to_string(),
            ));
        }
        let (summary, remediation) = update_failure_summary(&record, language);
        return CheckResult::issue(
            "install.update_failure",
            Category::Install,
            title,
            Status::Warn,
            summary,
            "update_install_failed",
            elapsed_ms(started),
        )
        .with_evidence(evidence)
        .with_remediation(remediation);
    }

    CheckResult::pass(
        "install.update_failure",
        Category::Install,
        title,
        match language {
            Language::SimplifiedChinese => format!("最近更新记录状态正常（{}）。", record.state),
            _ => format!(
                "Latest update installation state is healthy ({}).",
                record.state
            ),
        },
        elapsed_ms(started),
    )
    .with_evidence(vec![
        EvidenceEntry::new("version", record.version),
        EvidenceEntry::new("state", record.state),
    ])
}

pub fn check_core_files(
    root: &Path,
    language: Language,
) -> (CheckResult, Option<Settings>, Option<Vec<Profile>>) {
    let started = Instant::now();
    let title = language.text("核心配置文件与权限", "Core config files and permissions");
    let store = Store {
        root: root.to_path_buf(),
    };
    let settings_path = root.join("settings.json");
    let profiles_path = root.join("profiles.json");

    let settings = match std::fs::symlink_metadata(&settings_path) {
        Ok(metadata) if !metadata.is_file() => {
            return (
                CheckResult::issue(
                    "storage.core_files",
                    Category::Storage,
                    title,
                    Status::Fail,
                    language.text(
                        "settings.json 不是普通文件（可能是链接或目录）。",
                        "settings.json is not a regular file (may be a symlink or directory).",
                    ),
                    "settings_not_regular_file",
                    elapsed_ms(started),
                ),
                None,
                None,
            );
        }
        Ok(_) => match store.read_settings() {
            Ok(settings) => Some(settings),
            Err(error) => {
                return (
                    CheckResult::issue(
                        "storage.core_files",
                        Category::Storage,
                        title,
                        Status::Fail,
                        match language {
                            Language::SimplifiedChinese => {
                                format!("设置文件 settings.json 无法解析或校验失败：{error:#}")
                            }
                            _ => format!(
                                "settings.json could not be parsed or validated: {error:#}"
                            ),
                        },
                        "settings_corrupted",
                        elapsed_ms(started),
                    )
                    .with_remediation(Remediation {
                        tier: FixTier::DestructiveManual,
                        fix_id: None,
                        action: ActionKind::CopyCommand,
                        action_target: None,
                        summary: language
                            .text(
                                "请先备份损坏的 settings.json 并手动修正 JSON，不要直接删除目录。",
                                "Back up the corrupted settings.json and fix its JSON manually instead of deleting the data directory.",
                            )
                            .to_owned(),
                        steps: vec![
                            language
                                .text(
                                    "运行 peko-cli diagnose --offline --output peko-diagnose.json 留存现场。",
                                    "Preserve diagnostics with peko-cli diagnose --offline --output peko-diagnose.json.",
                                )
                                .to_owned(),
                            language
                                .text(
                                    "检查 settings.json 语法或备份后移走该文件再重新配置。",
                                    "Fix settings.json syntax or move a backup copy aside before reconfiguring.",
                                )
                                .to_owned(),
                        ],
                        command: Some("peko-cli diagnose --offline --output peko-diagnose.json".into()),
                        blocked_reason: None,
                    }),
                    None,
                    None,
                );
            }
        },
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return (
                CheckResult::issue(
                    "storage.core_files",
                    Category::Storage,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => format!("无法检查 settings.json：{error}"),
                        _ => format!("Could not inspect settings.json: {error}"),
                    },
                    "settings_unreadable",
                    elapsed_ms(started),
                ),
                None,
                None,
            );
        }
    };

    let profiles = match std::fs::symlink_metadata(&profiles_path) {
        Ok(metadata) if !metadata.is_file() => {
            return (
                CheckResult::issue(
                    "storage.core_files",
                    Category::Storage,
                    title,
                    Status::Fail,
                    language.text(
                        "profiles.json 不是普通文件（可能是链接或目录）。",
                        "profiles.json is not a regular file (may be a symlink or directory).",
                    ),
                    "profiles_not_regular_file",
                    elapsed_ms(started),
                ),
                settings,
                None,
            );
        }
        Ok(_) => match store.profiles() {
            Ok(profiles) => Some(profiles),
            Err(error) => {
                return (
                    CheckResult::issue(
                        "storage.core_files",
                        Category::Storage,
                        title,
                        Status::Fail,
                        match language {
                            Language::SimplifiedChinese => {
                                format!("订阅索引 profiles.json 无法解析：{error:#}")
                            }
                            _ => format!("profiles.json could not be parsed: {error:#}"),
                        },
                        "profiles_corrupted",
                        elapsed_ms(started),
                    )
                    .with_remediation(Remediation {
                        tier: FixTier::DestructiveManual,
                        fix_id: None,
                        action: ActionKind::CopyCommand,
                        action_target: None,
                        summary: language
                            .text(
                                "请先备份 profiles.json 与 profiles/ 目录后手动检查索引格式。",
                                "Back up profiles.json and profiles/ before repairing the index format manually.",
                            )
                            .to_owned(),
                        steps: vec![
                            language
                                .text(
                                    "保留现有 profiles/*.yaml 源文件，修正损坏的 profiles.json。",
                                    "Keep existing profiles/*.yaml files and repair the malformed JSON in profiles.json.",
                                )
                                .to_owned(),
                        ],
                        command: Some("peko-cli diagnose --offline --output peko-diagnose.json".into()),
                        blocked_reason: None,
                    }),
                    settings,
                    None,
                );
            }
        },
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return (
                CheckResult::issue(
                    "storage.core_files",
                    Category::Storage,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => format!("无法检查 profiles.json：{error}"),
                        _ => format!("Could not inspect profiles.json: {error}"),
                    },
                    "profiles_unreadable",
                    elapsed_ms(started),
                ),
                settings,
                None,
            );
        }
    };

    #[cfg(unix)]
    if let Some(warning) = check_unix_sensitive_permissions(root, language, started) {
        return (warning, settings, profiles);
    }

    let summary = if settings.is_none() && profiles.is_none() {
        language.text(
            "尚无配置文件（全新或未初始化的数据目录）。",
            "No configuration files yet (fresh or uninitialized data directory).",
        )
    } else {
        language.text(
            "settings.json 与 profiles.json 格式及校验正常。",
            "settings.json and profiles.json passed parsing and validation.",
        )
    };
    let mut evidence = Vec::new();
    evidence.push(EvidenceEntry::new(
        "settings.json",
        if settings.is_some() {
            "valid"
        } else {
            "absent"
        },
    ));
    evidence.push(EvidenceEntry::new(
        "profiles.json",
        match &profiles {
            Some(list) => format!("{} profiles", list.len()),
            None => "absent".into(),
        },
    ));
    (
        CheckResult::pass(
            "storage.core_files",
            Category::Storage,
            title,
            summary,
            elapsed_ms(started),
        )
        .with_evidence(evidence),
        settings,
        profiles,
    )
}

#[cfg(unix)]
fn check_unix_sensitive_permissions(
    root: &Path,
    language: Language,
    started: Instant,
) -> Option<CheckResult> {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe {
        // SAFETY: geteuid takes no pointers and always succeeds on Unix.
        libc::geteuid()
    };
    let mut bad = Vec::new();
    for name in ["settings.json", "profiles.json", "control.json"] {
        let path = root.join(name);
        if let Ok(metadata) = std::fs::symlink_metadata(&path)
            && metadata.is_file()
            && (metadata.uid() != uid || metadata.mode() & 0o077 != 0)
        {
            bad.push(format!(
                "{name} (mode {:03o}, uid {})",
                metadata.mode() & 0o777,
                metadata.uid()
            ));
        }
    }
    if bad.is_empty() {
        return None;
    }
    let title = language.text("核心配置文件与权限", "Core config files and permissions");
    Some(
        CheckResult::issue(
            "storage.core_files",
            Category::Storage,
            title,
            Status::Warn,
            language.text(
                "部分敏感配置文件属主或权限过宽（Unix 建议仅当前用户可读写 0600）。",
                "Sensitive configuration files have mismatched ownership or overly broad permissions (0600 recommended).",
            ),
            "insecure_file_permissions",
            elapsed_ms(started),
        )
        .with_evidence(vec![EvidenceEntry::new("files", bad.join(", "))])
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::CopyCommand,
            action_target: None,
            summary: language
                .text(
                    "确认文件归当前用户所有，并收紧为仅当前用户可读写。",
                    "Ensure the files belong to the current user and restrict permissions to 0600.",
                )
                .to_owned(),
            steps: vec![
                language
                    .text(
                        "避免直接以 root 修改普通用户数据目录，必要时使用 sudo peko-cli --user USER。",
                        "Avoid running bare root commands on a user data directory; use sudo peko-cli --user USER when needed.",
                    )
                    .to_owned(),
            ],
            command: Some("chmod 600 ~/.local/share/peko/{settings,profiles,control}.json".into()),
            blocked_reason: None,
        }),
    )
}

pub fn check_profile_state(
    root: &Path,
    settings: Option<&Settings>,
    profiles: Option<&[Profile]>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("订阅与预设状态", "Subscription and preset state");
    let (Some(settings), profiles) = (settings, profiles.unwrap_or(&[])) else {
        if !root.join("settings.json").exists() {
            return CheckResult::pass(
                "storage.profile_state",
                Category::Storage,
                title,
                language.text(
                    "尚未初始化订阅配置。",
                    "Subscription configuration has not been initialized yet.",
                ),
                elapsed_ms(started),
            );
        }
        return CheckResult::issue(
            "storage.profile_state",
            Category::Storage,
            title,
            Status::Unknown,
            language.text(
                "配置文件未能读取，无法核对当前激活订阅与预设。",
                "Could not verify active subscription or presets because settings/profiles failed to load.",
            ),
            "profile_state_unavailable",
            elapsed_ms(started),
        );
    };

    if let Some(active_id) = settings.active_profile.as_deref() {
        let active = profiles.iter().find(|profile| profile.id == active_id);
        match active {
            None if !profiles.is_empty() => {
                return CheckResult::issue(
                    "storage.profile_state",
                    Category::Storage,
                    title,
                    Status::Fail,
                    language.text(
                        "settings.json 指向的当前订阅在索引中不存在。",
                        "The active profile referenced by settings.json is missing from profiles.json.",
                    ),
                    "active_profile_missing",
                    elapsed_ms(started),
                )
                .with_remediation(Remediation {
                    tier: FixTier::Manual,
                    fix_id: None,
                    action: ActionKind::OpenSubscriptions,
                    action_target: None,
                    summary: language
                        .text(
                            "在订阅页重新选择一个可用订阅。",
                            "Select an available subscription on the Subscriptions page.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli profile list".into()),
                    blocked_reason: None,
                });
            }
            Some(profile) if profile.builtin && profiles.iter().any(|item| !item.builtin) => {
                return CheckResult::issue(
                    "storage.profile_state",
                    Category::Storage,
                    title,
                    Status::Warn,
                    language.text(
                        "已导入自定义订阅，但当前仍在使用内置「默认直连」。",
                        "Custom subscriptions exist, but the built-in Default Direct profile is still active.",
                    ),
                    "builtin_profile_active",
                    elapsed_ms(started),
                )
                .with_evidence(vec![EvidenceEntry::new(
                    "profiles_count",
                    profiles.len().to_string(),
                )])
                .with_remediation(Remediation {
                    tier: FixTier::Manual,
                    fix_id: None,
                    action: ActionKind::OpenSubscriptions,
                    action_target: None,
                    summary: language
                        .text(
                            "切换到你导入的订阅后流量才会按节点规则转发。",
                            "Activate one of your imported subscriptions to route traffic through proxy nodes.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli profile list".into()),
                    blocked_reason: None,
                });
            }
            _ => {}
        }
    }

    if settings.fake_ip_filter_preset != FakeIpFilterPreset::None {
        if !settings.dns_override {
            return CheckResult::issue(
                "storage.profile_state",
                Category::Storage,
                title,
                Status::Warn,
                language.text(
                    "已选择 Fake-IP 过滤预设，但 DNS 覆盖当前处于关闭状态，预设未生效。",
                    "A Fake-IP filter preset is selected, but DNS override is off so the preset is inactive.",
                ),
                "fake_ip_preset_inactive",
                elapsed_ms(started),
            )
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::OpenSettingsNetwork,
                action_target: None,
                summary: language
                    .text(
                        "如需要使用 Fake-IP 预设，请在「设置 → 网络」开启 DNS 覆盖。",
                        "Enable DNS override in Settings -> Network if you want the Fake-IP preset applied.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("peko-cli config set dns_override true".into()),
                blocked_reason: None,
            });
        }
        if let Some(path) =
            fake_ip_preset_path(&root.join("runtime"), settings.fake_ip_filter_preset)
            && !path.is_file()
        {
            return CheckResult::issue(
                "storage.profile_state",
                Category::Storage,
                title,
                Status::Warn,
                language.text(
                    "已配置 Fake-IP 过滤预设，但本地预设 .mrs 缓存文件缺失。",
                    "Fake-IP filter preset is configured, but its local .mrs cache file is missing.",
                ),
                "fake_ip_preset_missing",
                elapsed_ms(started),
            )
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::OpenSettingsNetwork,
                action_target: None,
                summary: language
                    .text(
                        "重新拉取 Fake-IP 预设文件以恢复规则缓存。",
                        "Re-fetch the Fake-IP preset file to restore its rule cache.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some(format!(
                    "peko-cli fake-ip preset {}",
                    settings.fake_ip_filter_preset.as_str()
                )),
                blocked_reason: None,
            });
        }
    }

    CheckResult::pass(
        "storage.profile_state",
        Category::Storage,
        title,
        language.text(
            "订阅选择与预设状态正常。",
            "Subscription selection and preset state are healthy.",
        ),
        elapsed_ms(started),
    )
}

#[derive(Deserialize)]
struct StartupRecord {
    #[serde(default)]
    started_at: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    failed_stage: Option<String>,
    #[serde(default)]
    cause: Option<StartupCause>,
    #[serde(default)]
    process_exit: Option<ProcessExit>,
    #[serde(default)]
    cleanup: Option<CleanupRecord>,
}

#[derive(Deserialize)]
struct StartupCause {
    #[serde(default)]
    io_kind: Option<String>,
    #[serde(default)]
    os_code: Option<i64>,
    #[serde(default)]
    http_status: Option<u16>,
    #[serde(default)]
    explicit_timeout: bool,
    #[serde(default)]
    network_stage: Option<String>,
    #[serde(default)]
    helper_operation: Option<String>,
    #[serde(default)]
    helper_stage: Option<String>,
}

#[derive(Deserialize)]
struct ProcessExit {
    #[serde(default)]
    code: Option<i32>,
    #[serde(default)]
    signal: Option<i32>,
}

#[derive(Deserialize)]
struct CleanupRecord {
    #[serde(default)]
    state: String,
}

pub fn check_startup_failure(
    root: &Path,
    core_running: Option<bool>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("最近内核启动记录", "Recent core startup record");
    let latest_path = root.join("core-startup.json");
    let failure_path = root.join("core-startup.failure.json");

    let latest = match read_json(&latest_path) {
        Ok(value) => serde_json::from_value::<StartupRecord>(value).ok(),
        Err(error) if is_not_found(&error) => None,
        Err(error) => {
            return CheckResult::issue(
                "runtime.startup_failure",
                Category::Runtime,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => format!("无法读取最近内核启动记录：{error:#}"),
                    _ => format!("Could not read recent core startup record: {error:#}"),
                },
                "startup_record_unreadable",
                elapsed_ms(started),
            );
        }
    };

    let failure = match read_json(&failure_path) {
        Ok(value) => serde_json::from_value::<StartupRecord>(value).ok(),
        Err(error) if is_not_found(&error) => None,
        Err(error) => {
            return CheckResult::issue(
                "runtime.startup_failure",
                Category::Runtime,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => format!("无法读取最近启动失败记录：{error:#}"),
                    _ => format!("Could not read last startup failure record: {error:#}"),
                },
                "startup_failure_record_unreadable",
                elapsed_ms(started),
            );
        }
    };

    let active_failure = match (latest.as_ref(), failure.as_ref()) {
        (Some(latest_rec), Some(fail_rec)) => {
            if latest_rec.state == "succeeded" && latest_rec.started_at > fail_rec.started_at {
                None
            } else {
                Some(fail_rec)
            }
        }
        (Some(latest_rec), None) if latest_rec.state == "failed" => Some(latest_rec),
        (None, Some(fail_rec)) => Some(fail_rec),
        _ => None,
    };

    let Some(record) = active_failure else {
        return CheckResult::pass(
            "runtime.startup_failure",
            Category::Runtime,
            title,
            language.text(
                "最近一次本机内核启动无未解决故障。",
                "No unresolved failures in recent local core startup records.",
            ),
            elapsed_ms(started),
        );
    };

    let status = if core_running == Some(true) {
        Status::Warn
    } else {
        Status::Fail
    };
    let mut evidence = Vec::new();
    if !record.started_at.is_empty() {
        evidence.push(EvidenceEntry::new("started_at", &record.started_at));
    }
    if let Some(stage) = record.failed_stage.as_deref() {
        evidence.push(EvidenceEntry::new("failed_stage", stage));
    }
    let mut explicit_timeout = false;
    let mut os_code = None;
    if let Some(cause) = &record.cause {
        explicit_timeout = cause.explicit_timeout;
        os_code = cause.os_code;
        if let Some(kind) = cause.io_kind.as_deref() {
            evidence.push(EvidenceEntry::new("io_kind", kind));
        }
        if let Some(code) = cause.os_code {
            evidence.push(EvidenceEntry::new("os_code", code.to_string()));
        }
        if let Some(status_code) = cause.http_status {
            evidence.push(EvidenceEntry::new("http_status", status_code.to_string()));
        }
        if let Some(net) = cause.network_stage.as_deref() {
            evidence.push(EvidenceEntry::new("network_stage", net));
        }
        if let Some(op) = cause.helper_operation.as_deref() {
            evidence.push(EvidenceEntry::new("helper_operation", op));
        }
        if let Some(helper_stage) = cause.helper_stage.as_deref() {
            evidence.push(EvidenceEntry::new("helper_stage", helper_stage));
        }
        if explicit_timeout {
            evidence.push(EvidenceEntry::new("explicit_timeout", "true"));
        }
    }
    if let Some(exit) = &record.process_exit {
        if let Some(code) = exit.code {
            evidence.push(EvidenceEntry::new("exit_code", code.to_string()));
        }
        if let Some(signal) = exit.signal {
            evidence.push(EvidenceEntry::new("signal", signal.to_string()));
        }
    }
    if let Some(cleanup) = &record.cleanup
        && !cleanup.state.is_empty()
    {
        evidence.push(EvidenceEntry::new("cleanup", &cleanup.state));
    }

    let (summary, remediation) = startup_stage_guidance(
        record.failed_stage.as_deref(),
        explicit_timeout,
        os_code,
        language,
    );
    let summary = if status == Status::Warn {
        match language {
            Language::SimplifiedChinese => {
                format!("内核当前已运行，但最近启动失败记录仍在：{summary}")
            }
            _ => format!(
                "Core is currently running, though a recent startup failure was recorded: {summary}"
            ),
        }
    } else {
        summary
    };

    CheckResult::issue(
        "runtime.startup_failure",
        Category::Runtime,
        title,
        status,
        summary,
        "core_startup_failed",
        elapsed_ms(started),
    )
    .with_evidence(evidence)
    .with_remediation(remediation)
}

pub fn check_protection_state(settings: Option<&Settings>, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("Claude 保护状态", "Claude protection status");
    match settings.and_then(|s| s.claude_protection.as_ref()) {
        Some(protection) => CheckResult::pass(
            "runtime.protection",
            Category::Runtime,
            title,
            language.text(
                "Claude 保护已启用；代理模式、节点切换与网络/更新写操作已按保护策略锁定。",
                "Claude protection is enabled; proxy mode, node switching, and network/update mutations are locked.",
            ),
            elapsed_ms(started),
        )
        .with_evidence(vec![
            EvidenceEntry::new("protected", "true"),
            EvidenceEntry::new("pinned_node", &protection.node),
        ])
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenProtection,
            action_target: None,
            summary: language
                .text(
                    "如需执行网络配置变更或客户端更新，请先确认并关闭 Claude 保护。",
                    "Disable Claude protection first if you need to change network settings or install updates.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli claude watch".into()),
            blocked_reason: None,
        }),
        None => CheckResult::pass(
            "runtime.protection",
            Category::Runtime,
            title,
            language.text("Claude 保护未启用。", "Claude protection is off."),
            elapsed_ms(started),
        ),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let normalized = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    normalized == "localhost"
        || normalized
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub fn check_env_proxy_conflict(
    mixed_port: Option<u16>,
    env_reader: impl Fn(&str) -> Option<String>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("终端代理环境变量", "Terminal proxy environment variables");
    let mut evidence = Vec::new();
    let mut mismatch = false;
    let mut invalid = false;

    for key in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        let Some(raw) = env_reader(key).filter(|value| !value.trim().is_empty()) else {
            continue;
        };
        let trimmed = raw.trim();
        let parsed = reqwest::Url::parse(trimmed).or_else(|error| {
            if !trimmed.contains("://") {
                reqwest::Url::parse(&format!("http://{trimmed}"))
            } else {
                Err(error)
            }
        });
        match parsed {
            Ok(url) if url.host_str().is_some() => {
                let host = url.host_str().unwrap_or_default();
                if is_loopback_host(host) {
                    let port = url.port_or_known_default();
                    let label =
                        port.map_or_else(|| "loopback".to_owned(), |p| format!("loopback:{p}"));
                    if let (Some(expected), Some(actual)) = (mixed_port, port)
                        && actual != expected
                    {
                        mismatch = true;
                        evidence.push(EvidenceEntry::new(
                            key,
                            format!("{label} (expected {expected})"),
                        ));
                    } else {
                        evidence.push(EvidenceEntry::new(key, label));
                    }
                } else {
                    evidence.push(EvidenceEntry::new(key, "non-loopback (redacted)"));
                }
            }
            _ => {
                invalid = true;
                evidence.push(EvidenceEntry::new(key, "invalid_format"));
            }
        }
    }

    for key in ["no_proxy", "NO_PROXY"] {
        if env_reader(key).is_some_and(|value| !value.trim().is_empty()) {
            evidence.push(EvidenceEntry::new(key, "set"));
        }
    }

    let shell_cmd = if cfg!(windows) {
        "peko-cli env --shell powershell"
    } else {
        "eval \"$(peko-cli env --shell bash)\""
    };

    if invalid {
        return CheckResult::issue(
            "network.env_conflict",
            Category::Network,
            title,
            Status::Warn,
            language.text(
                "检测到格式无效的终端代理环境变量。",
                "Detected an invalid proxy URL format in terminal environment variables.",
            ),
            "env_proxy_invalid",
            elapsed_ms(started),
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::CopyCommand,
            action_target: None,
            summary: language
                .text(
                    "使用 peko-cli env 输出的规范格式重新设置或清除终端代理变量。",
                    "Reset or unset proxy environment variables using peko-cli env.",
                )
                .to_owned(),
            steps: vec![],
            command: Some(shell_cmd.into()),
            blocked_reason: None,
        });
    }

    if mismatch {
        return CheckResult::issue(
            "network.env_conflict",
            Category::Network,
            title,
            Status::Warn,
            match language {
                Language::SimplifiedChinese => format!(
                    "当前终端本机代理环境变量端口与 mixed_port ({}) 不一致。",
                    mixed_port.unwrap_or_default()
                ),
                _ => format!(
                    "Terminal loopback proxy environment variable port does not match mixed_port ({}).",
                    mixed_port.unwrap_or_default()
                ),
            },
            "env_proxy_port_mismatch",
            elapsed_ms(started),
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::CopyCommand,
            action_target: None,
            summary: language
                .text(
                    "在当前终端重新加载与配置一致的代理环境变量。",
                    "Reload proxy environment variables in the current shell to match the configured port.",
                )
                .to_owned(),
            steps: vec![],
            command: Some(shell_cmd.into()),
            blocked_reason: None,
        });
    }

    let summary = if evidence.is_empty() {
        language.text(
            "当前进程未设置代理环境变量冲突。",
            "No conflicting proxy environment variables detected in this process.",
        )
    } else {
        language.text(
            "终端代理环境变量与当前端口设置一致。",
            "Terminal proxy environment variables are consistent with the configured port.",
        )
    };
    CheckResult::pass(
        "network.env_conflict",
        Category::Network,
        title,
        summary,
        elapsed_ms(started),
    )
    .with_evidence(evidence)
}

pub fn check_measurements(
    measurements: &[MeasurementDiagnostic],
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("最近测速摘要", "Recent speed test summary");
    let Some(latest) = measurements.last() else {
        return CheckResult::pass(
            "online.measurements",
            Category::Online,
            title,
            language.text(
                "当前后台会话尚未产生测速记录。",
                "No speed test measurements recorded in the current backend session.",
            ),
            elapsed_ms(started),
        );
    };

    let controller_error = latest.codes.keys().any(|code| {
        !matches!(
            code,
            MeasurementCode::NodeTimeout | MeasurementCode::NodeFailed
        )
    }) || latest.failure.is_some_and(|failure| {
        !matches!(
            failure.code,
            MeasurementCode::NodeTimeout | MeasurementCode::NodeFailed
        )
    });

    let evidence = vec![
        EvidenceEntry::new("scope", &latest.scope),
        EvidenceEntry::new("phase", &latest.phase),
        EvidenceEntry::new("attempted", latest.attempted.to_string()),
        EvidenceEntry::new("succeeded", latest.succeeded.to_string()),
        EvidenceEntry::new("node_failures", latest.node_failures.to_string()),
        EvidenceEntry::new("request_failures", latest.request_failures.to_string()),
    ];

    if controller_error {
        return CheckResult::issue(
            "online.measurements",
            Category::Online,
            title,
            Status::Fail,
            language.text(
                "最近一次测速因控制接口或准备阶段异常中止，不代表节点服务器离线。",
                "The latest speed test failed due to a controller or preparation error, not necessarily node outage.",
            ),
            "measurement_controller_error",
            elapsed_ms(started),
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenNetworkTool,
            action_target: None,
            summary: language
                .text(
                    "请先核对内核控制接口状态与日志，再重新测速。",
                    "Verify the core controller interface and logs before retesting nodes.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli logs --level warning".into()),
            blocked_reason: None,
        });
    }

    if latest.attempted > 0 && latest.succeeded == 0 {
        return CheckResult::issue(
            "online.measurements",
            Category::Online,
            title,
            Status::Warn,
            language.text(
                "最近一次测速全部节点均未返回有效延迟，请检查上游网络、订阅有效性或系统时间。",
                "All attempted nodes failed in the latest speed test; verify upstream network, subscription, or clock.",
            ),
            "all_nodes_unreachable",
            elapsed_ms(started),
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenSubscriptions,
            action_target: None,
            summary: language
                .text(
                    "更新订阅或使用「网络诊断」检查基础连通性。",
                    "Update your subscription or use Network Tools to verify basic connectivity.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli node test --all".into()),
            blocked_reason: None,
        });
    }

    CheckResult::pass(
        "online.measurements",
        Category::Online,
        title,
        match language {
            Language::SimplifiedChinese => format!(
                "最近一次测速成功 {}/{} 个节点。",
                latest.succeeded, latest.attempted
            ),
            _ => format!(
                "Latest speed test succeeded for {}/{} nodes.",
                latest.succeeded, latest.attempted
            ),
        },
        elapsed_ms(started),
    )
    .with_evidence(evidence)
}

pub fn check_regular_file(path: &Path) -> anyhow::Result<Value> {
    let _ = open_regular(path)?;
    read_json(path)
}
