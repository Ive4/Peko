use super::*;
use peko_client_core::config::profile_extensions::ProfileExtension;
use peko_client_runtime::engine::{ProfileExtensionDocument, ProfileExtensionPreviewResult};
use std::fs::File;

pub(super) async fn execute(args: &Args) -> Result<()> {
    let language = args.language();
    let draft = args
        .positional
        .get(1)
        .map(|path| read_draft(path, language))
        .transpose()?;
    let remote = backend::remote(args).await?;
    let meta = remote.request(Command::Meta).await?;
    let profile = crate::commands::profile(&meta, Some(&args.positional[0]), language)?;
    let profile_id = profile.id.clone();
    let document: ProfileExtensionDocument = remote
        .request(Command::ProfileExtensionShow {
            profile_id: profile_id.clone(),
        })
        .await?;
    let Some(draft) = draft else {
        let mut value = serde_json::to_value(document)?;
        if !args.flag("show-secrets") {
            redact_urls(&mut value["draft"]);
        }
        return output::emit(args, value);
    };

    let preview: ProfileExtensionPreviewResult = remote
        .request(Command::ProfileExtensionPreview {
            profile_id: profile_id.clone(),
            draft: draft.clone(),
            expected: document.base_revision,
        })
        .await?;
    if args.path == "profile extension preview" {
        let result = output::emit(args, serde_json::to_value(&preview)?);
        let _ = remote
            .request::<Value>(Command::ProfileExtensionCancel {
                preview_sha256: preview.sha256,
            })
            .await;
        return result;
    }

    let prompt = format!(
        "{}\n{}",
        output::extension_preview_summary(&preview.diff, language),
        language.text(
            "应用此订阅扩展预览？",
            "Apply this subscription extension preview?"
        )
    );
    if let Err(error) = output::confirm(args, &prompt).await {
        let _ = remote
            .request::<Value>(Command::ProfileExtensionCancel {
                preview_sha256: preview.sha256,
            })
            .await;
        return Err(error);
    }
    let _: Value = remote
        .request(Command::ProfileExtensionApply {
            profile_id: profile_id.clone(),
            draft,
            expected: preview.base_revision,
            preview_sha256: preview.sha256.clone(),
        })
        .await?;
    output::emit(
        args,
        json!({"profile_id":profile_id,"sha256":preview.sha256,"applied":true}),
    )
}

fn read_draft(path: &str, language: config::Language) -> Result<ProfileExtension> {
    const LIMIT: u64 = 1024 * 1024;
    let path = backend::absolute(path)?;
    let file = File::open(&path).with_context(|| {
        language.text(
            "无法打开扩展配置文件",
            "Could not open the extension policy file",
        )
    })?;
    ensure!(
        file.metadata()?.is_file(),
        "{}",
        language.text("请选择扩展配置文件", "Choose an extension policy file")
    );
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "{}",
        language.text(
            "扩展配置文件超过 1 MiB",
            "The extension policy file exceeds 1 MiB"
        )
    );
    let value =
        config::rule_sets::parse_managed_yaml(std::str::from_utf8(&bytes)?).map_err(|_| {
            anyhow::anyhow!(
                "{}",
                language.text(
                    "扩展配置不是有效的 YAML 或 JSON",
                    "The extension policy is not valid YAML or JSON"
                )
            )
        })?;
    ensure!(
        value.is_mapping(),
        "{}",
        language.text("扩展配置需要映射", "The extension policy must be a mapping")
    );
    yaml_serde::from_value(value).map_err(|_| {
        anyhow::anyhow!(
            "{}",
            language.text(
                "扩展配置的字段或类型无效",
                "The extension policy has an invalid field or type"
            )
        )
    })
}

fn redact_urls(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                if key == "url" {
                    *value = "[redacted]".into();
                } else {
                    redact_urls(value);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_urls(value);
            }
        }
        _ => {}
    }
}
