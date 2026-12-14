use anyhow::Result;
use serde_json::Value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub(super) async fn check_resources(
    explicit_resources: Option<&Path>,
    language: peko_client_core::config::Language,
) -> (
    peko_client_core::doctor::CheckResult,
    Result<std::path::PathBuf>,
) {
    let started = Instant::now();
    let title = language.text("安装与资源目录", "Installation and resources directory");
    let explicit = explicit_resources.map(Path::to_path_buf);
    let discovered = tokio::task::spawn_blocking(move || match explicit {
        Some(path) => {
            if path.is_dir() {
                Ok(path)
            } else {
                Err(anyhow::anyhow!("指定的资源目录不存在：{}", path.display()))
            }
        }
        None => crate::assets::discover(),
    })
    .await
    .unwrap_or_else(|error| Err(anyhow::anyhow!("资源目录探测失败：{error}")));

    let check = match &discovered {
        Ok(path) => peko_client_core::doctor::CheckResult::pass(
            "install.resources",
            peko_client_core::doctor::Category::Install,
            title,
            language.text(
                "已定位客户端资源目录。",
                "Located client resources directory.",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![peko_client_core::doctor::EvidenceEntry::new(
            "resources",
            path.display().to_string(),
        )]),
        Err(error) => peko_client_core::doctor::CheckResult::issue(
            "install.resources",
            peko_client_core::doctor::Category::Install,
            title,
            peko_client_core::doctor::Status::Fail,
            match language {
                peko_client_core::config::Language::SimplifiedChinese => {
                    format!("未找到完整的资源目录：{error:#}")
                }
                _ => format!("Could not locate a complete resources directory: {error:#}"),
            },
            "resources_missing",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(peko_client_core::doctor::Remediation {
            tier: peko_client_core::doctor::FixTier::Manual,
            fix_id: None,
            action: peko_client_core::doctor::ActionKind::OpenSettingsUpdates,
            action_target: None,
            summary: language
                .text(
                    "请从完整安装目录启动，或通过 --resources PATH 指定包含 meow 与 Geo 数据的目录。",
                    "Run from a complete installation directory or pass --resources PATH.",
                )
                .to_owned(),
            steps: vec![],
            command: None,
            blocked_reason: None,
        }),
    };
    (check, discovered)
}

pub(super) async fn check_core_binary(
    resources: Result<&Path, &anyhow::Error>,
    language: peko_client_core::config::Language,
) -> peko_client_core::doctor::CheckResult {
    use peko_client_core::doctor::{
        ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation, Status,
    };
    let started = Instant::now();
    let title = language.text("Meow 内核程序校验", "Meow core executable check");
    let Ok(dir) = resources else {
        return CheckResult::issue(
            "install.core_binary",
            Category::Install,
            title,
            Status::Unknown,
            language.text(
                "由于资源目录不可用，无法校验 Meow 内核可执行文件。",
                "Could not verify the Meow core executable because the resources directory is unavailable.",
            ),
            "core_binary_unverified",
            started.elapsed().as_millis() as u64,
        );
    };
    let dir = dir.to_path_buf();
    let probe = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || verify_core_bundle(&dir)),
    )
    .await;

    match probe {
        Ok(Ok(Ok((engine, size)))) => CheckResult::pass(
            "install.core_binary",
            Category::Install,
            title,
            language.text(
                "Meow 内核可执行文件存在且 SHA256 校验通过。",
                "Meow core executable is present and passed SHA256 verification.",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![
            EvidenceEntry::new("engine", engine),
            EvidenceEntry::new("bytes", size.to_string()),
        ]),
        Ok(Ok(Err((code, message)))) => CheckResult::issue(
            "install.core_binary",
            Category::Install,
            title,
            Status::Fail,
            message,
            code,
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenSettingsUpdates,
            action_target: None,
            summary: language
                .text(
                    "重新安装客户端或检查安全软件是否隔离了内核文件。",
                    "Reinstall the client or check whether security software quarantined the core binary.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli update check".into()),
            blocked_reason: None,
        }),
        _ => CheckResult::issue(
            "install.core_binary",
            Category::Install,
            title,
            Status::Unknown,
            language.text("内核文件校验超时或任务中断。", "Core binary verification timed out."),
            "core_binary_check_timeout",
            started.elapsed().as_millis() as u64,
        ),
    }
}

fn verify_core_bundle(dir: &Path) -> std::result::Result<(String, u64), (&'static str, String)> {
    if dir.join(".meow-update").exists() {
        return Err((
            "core_update_incomplete",
            "检测到未完成的 Meow 内核更新标记 (.meow-update)，请检查安装资源或重新安装".into(),
        ));
    }
    let core_path = crate::assets::core_path(dir).map_err(|error| {
        (
            "core_binary_missing",
            format!("找不到或无法打开 Meow 内核：{error:#}"),
        )
    })?;
    let manifest: Value = peko_client_core::doctor::rules::check_regular_file(
        &dir.join("core.json"),
    )
    .map_err(|error| {
        (
            "core_manifest_invalid",
            format!("core.json 无效或缺失：{error:#}"),
        )
    })?;
    let engine = manifest["engine"]
        .as_str()
        .filter(|value| *value == "meow")
        .ok_or_else(|| {
            (
                "core_manifest_invalid",
                "core.json 未声明 meow 内核".to_owned(),
            )
        })?
        .to_owned();
    let expected = manifest["exe_sha256"].as_str().ok_or_else(|| {
        (
            "core_manifest_invalid",
            "core.json 缺少 exe_sha256".to_owned(),
        )
    })?;
    let (actual, size) = crate::file_hash::hash_file(&core_path).map_err(|error| {
        (
            "core_checksum_error",
            format!("计算内核哈希失败：{error:#}"),
        )
    })?;
    if actual != expected {
        return Err((
            "core_checksum_mismatch",
            "Meow 内核 SHA256 与 core.json 清单不一致，可能被损坏或替换".into(),
        ));
    }
    Ok((engine, size))
}
