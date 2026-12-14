use crate::{args::Args, backend, output};
use anyhow::Result;
use peko_client_runtime::{config::backup::RestoreScope, control::Command, engine::RestorePreview};
use serde_json::{Value, json};

pub(super) async fn execute(args: &Args) -> Result<()> {
    let language = args.language();
    let path = backend::absolute(&args.positional[0])?;
    let remote = backend::connect(args, false).await?.ok_or_else(|| {
        backend::Unavailable(
            language
                .text(
                    "备份需要正在运行的后台。请打开桌面客户端，或执行 peko-cli run --no-core",
                    "Backups require a running backend. Open the desktop client, or run peko-cli run --no-core",
                )
                .into(),
        )
    })?;
    if args.path == "backup export" {
        let _: Value = remote
            .request(Command::BackupCreate { path: path.clone() })
            .await?;
        return output::emit(
            args,
            json!({"path": path, "may_contain_node_credentials": true}),
        );
    }

    let scope_name = args.get("scope").expect("backup scope was validated");
    let scope = match scope_name {
        "profiles" => RestoreScope::ProfilesOnly,
        "portable" => RestoreScope::PortableSettingsAndProfiles,
        _ => unreachable!("backup scope was validated"),
    };
    let preview: RestorePreview = remote
        .request(Command::BackupPreview { path, scope })
        .await?;
    let restoring = args.path == "backup restore";
    if restoring {
        let description = preview.describe(scope, language);
        let question = language.text("恢复所选内容？", "Restore the selected contents?");
        output::confirm(args, &format!("{description}\n{question}")).await?;
        let _: Value = remote
            .request(Command::BackupApply {
                ticket: preview.ticket,
                expected: preview.base_revision,
            })
            .await?;
    }
    output::emit(
        args,
        json!({
            "scope": scope_name,
            "profiles_to_add": preview.profiles_to_add,
            "profiles_to_update": preview.profiles_to_update,
            "renamed": preview.renamed,
            "warnings": preview.warnings,
            "restored": restoring,
        }),
    )
}
