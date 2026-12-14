use super::*;
use peko_client_runtime::{config::Store, platform::browser_host};

pub(super) async fn execute(args: &Args) -> Result<()> {
    match args.path.as_str() {
        "browser install" => {
            let store = backend::store(args)?;
            let executable = std::env::current_exe()?;
            let mut extra_ids = Vec::new();
            if let Some(raw) = args.get("extension-id") {
                for token in raw.split(',') {
                    let trimmed = token.trim();
                    if !trimmed.is_empty() {
                        browser_host::validate_extension_id(trimmed)?;
                        extra_ids.push(trimmed.to_owned());
                    }
                }
            }
            let report = browser_host::install(&store, &executable, &extra_ids)?;
            output::emit(args, serde_json::to_value(report)?)
        }
        "browser uninstall" => {
            let store = backend::store(args)?;
            let report = browser_host::uninstall(&store)?;
            output::emit(args, serde_json::to_value(report)?)
        }
        "browser status" => {
            let store = Store {
                root: backend::data_root(args)?,
            };
            let status = browser_host::status(&store)?;
            output::emit(args, serde_json::to_value(status)?)
        }
        "browser host" => {
            let data_dir = args.get("data-dir").map(backend::absolute).transpose()?;
            crate::browser_host::serve_stdio_async(data_dir).await
        }
        _ => unreachable!(),
    }
}
