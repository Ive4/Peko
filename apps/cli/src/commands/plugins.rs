use super::*;
use peko_client_core::import_plugins::{
    PluginEvent, PluginOutcome, PluginRunInput, SessionUpdate, install_import_plugin_from_source,
    load_plugin_from_dir, run_plugin,
};
use std::{collections::BTreeMap, path::Path};

pub(super) async fn execute(args: &Args) -> Result<()> {
    match args.path.as_str() {
        "plugin list" => {
            let store = backend::store(args)?;
            let plugins: Vec<_> = store
                .list_import_plugins()?
                .into_iter()
                .map(|plugin| plugin.summary())
                .collect();
            output::emit(args, serde_json::to_value(plugins)?)
        }
        "plugin install" => {
            let store = backend::store(args)?;
            let installed =
                install_import_plugin_from_source(&store, &args.positional[0], &[]).await?;
            output::emit(args, serde_json::to_value(installed.summary())?)
        }
        "plugin approve" | "plugin enable" => {
            let store = backend::store(args)?;
            let enabled = store.set_import_plugin_enabled(&args.positional[0], true)?;
            output::emit(args, serde_json::to_value(enabled.summary())?)
        }
        "plugin disable" => {
            let store = backend::store(args)?;
            let disabled = store.set_import_plugin_enabled(&args.positional[0], false)?;
            output::emit(args, serde_json::to_value(disabled.summary())?)
        }
        "plugin remove" => {
            let store = backend::store(args)?;
            let id = &args.positional[0];
            store.remove_import_plugin(id)?;
            output::emit(args, json!({ "removed": id }))
        }
        "plugin import" => {
            let plugin_id = args.positional[0].clone();
            let name = args.get("name").unwrap_or("").to_owned();
            let raw_input = args.get("input").map(ToOwned::to_owned);
            let fields = parse_fields_json(args.get("fields-json"))?;
            let receipt: Value = backend::request(
                args,
                Command::ImportWithPlugin {
                    plugin_id,
                    name,
                    raw_input,
                    fields,
                },
            )
            .await?;
            output::emit(args, receipt)
        }
        "plugin binding" => {
            let meta = backend::meta(args).await?;
            let p = super::profile(
                &meta,
                args.positional.first().map(String::as_str),
                args.language(),
            )?;
            let view: Value = backend::request(
                args,
                Command::ProfilePluginBindingShow {
                    profile_id: p.id.clone(),
                },
            )
            .await?;
            output::emit(
                args,
                json!({
                    "profile_id": p.id,
                    "profile_name": p.name,
                    "binding": view,
                }),
            )
        }
        "plugin edit" | "plugin reauth" => {
            let reauth = args.path == "plugin reauth";
            let meta = backend::meta(args).await?;
            let p = super::profile(&meta, Some(&args.positional[0]), args.language())?;
            ensure!(
                p.is_plugin(),
                "{}",
                args.language().text(
                    "当前订阅不是插件订阅",
                    "This subscription is not managed by an import plugin"
                )
            );
            let name = args.get("name").unwrap_or(&p.name).to_owned();
            let raw_input = if args.flag("clear-input") {
                Some(String::new())
            } else {
                args.get("input").map(ToOwned::to_owned)
            };
            let fields = parse_fields_json(args.get("fields-json"))?;
            let cleared_secrets = parse_csv_keys(args.get("clear-secret"));
            let clear_session = args.flag("clear-session");
            let refresh = reauth || args.flag("refresh");
            let receipt: Value = backend::request(
                args,
                Command::EditProfilePlugin {
                    id: p.id.clone(),
                    name,
                    raw_input,
                    fields,
                    cleared_secrets,
                    clear_session,
                    refresh,
                    reauth,
                },
            )
            .await?;
            output::emit(args, receipt)
        }
        "plugin test" => {
            let dir = Path::new(&args.positional[0]);
            let (manifest, entry_source, _, digest) = load_plugin_from_dir(dir)?;
            let event = parse_event(args.get("event"))?;
            let raw_input = args.get("input").map(ToOwned::to_owned);
            let fields = parse_fields_json(args.get("fields-json"))?;
            let outcome = run_plugin(
                &manifest,
                &entry_source,
                PluginRunInput {
                    event,
                    raw_input,
                    fields,
                    session: None,
                },
                &[],
            )
            .await?;

            let report = match outcome {
                PluginOutcome::Yaml {
                    yaml,
                    name,
                    usage,
                    warnings,
                    session,
                    trace,
                } => {
                    let yaml_valid = peko_client_core::config::parse_profile(&yaml).is_ok();
                    json!({
                        "plugin_id": manifest.id,
                        "digest": digest,
                        "event": event,
                        "outcome": "yaml",
                        "name": name,
                        "usage": usage,
                        "yaml_bytes": yaml.len(),
                        "yaml_valid": yaml_valid,
                        "warnings": warnings,
                        "session_keys": redact_session_keys(&session),
                        "trace": trace,
                    })
                }
                PluginOutcome::SubscriptionUrl {
                    url,
                    name,
                    warnings,
                    session,
                    trace,
                } => json!({
                    "plugin_id": manifest.id,
                    "digest": digest,
                    "event": event,
                    "outcome": "subscription_url",
                    "name": name,
                    "subscription_host": url.host_str(),
                    "warnings": warnings,
                    "session_keys": redact_session_keys(&session),
                    "trace": trace,
                }),
                PluginOutcome::ReauthRequired {
                    message,
                    clear_session,
                    trace,
                } => json!({
                    "plugin_id": manifest.id,
                    "digest": digest,
                    "event": event,
                    "outcome": "reauth_required",
                    "message": message,
                    "clear_session": clear_session,
                    "trace": trace,
                }),
            };
            output::emit(args, report)
        }
        _ => unreachable!(),
    }
}

fn parse_fields_json(raw: Option<&str>) -> Result<BTreeMap<String, String>> {
    let Some(raw) = raw else {
        return Ok(BTreeMap::new());
    };
    let value: Value = serde_json::from_str(raw).context("--fields-json 必须是合法的 JSON 对象")?;
    let obj = value
        .as_object()
        .context("--fields-json 必须是 JSON 对象（键值均为字符串）")?;
    let mut fields = BTreeMap::new();
    for (key, val) in obj {
        let text = match val {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => bail!("--fields-json 字段 {key} 的值必须是字符串、布尔值或数字"),
        };
        fields.insert(key.clone(), text);
    }
    Ok(fields)
}

fn parse_csv_keys(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_event(raw: Option<&str>) -> Result<PluginEvent> {
    match raw.unwrap_or("import") {
        "import" => Ok(PluginEvent::Import),
        "refresh" => Ok(PluginEvent::Refresh),
        "before_activate" => Ok(PluginEvent::BeforeActivate),
        "reauth" => Ok(PluginEvent::Reauth),
        other => {
            bail!("--event 仅支持 import、refresh、before_activate 或 reauth（收到：{other}）")
        }
    }
}

fn redact_session_keys(update: &SessionUpdate) -> Value {
    match update {
        SessionUpdate::Keep => Value::Null,
        SessionUpdate::Clear => json!([]),
        SessionUpdate::Replace(Value::Object(map)) => {
            json!(map.keys().cloned().collect::<Vec<_>>())
        }
        SessionUpdate::Replace(_) => json!([]),
    }
}
