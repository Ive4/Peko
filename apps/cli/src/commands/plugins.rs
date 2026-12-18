use super::*;
use peko_client_core::{
    import_plugins::{
        PluginEvent, PluginOutcome, PluginRunInput, SessionUpdate, load_plugin_from_dir, run_plugin,
    },
    plugins::{
        InstallPluginOptions, PluginKind, VersionTrack, check_all_plugin_updates,
        check_plugin_update, classify_requested_ref, install_plugin_from_source,
        list_plugin_remote_refs, refresh_plugin_store_catalog, switch_plugin_ref,
        update_all_plugins, update_plugin,
    },
};
use std::{collections::BTreeMap, path::Path};

fn cli_plugin_routes() -> Vec<peko_client_core::network::Route> {
    let proxy = std::env::var("HTTPS_PROXY")
        .ok()
        .or_else(|| std::env::var("https_proxy").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    peko_client_core::network::routes(None, proxy)
}

fn parse_kind_filter(raw: Option<&str>) -> Option<PluginKind> {
    match raw {
        Some("import") => Some(PluginKind::ImportPlugin),
        Some("browser") => Some(PluginKind::BrowserExtension),
        Some("generic") => Some(PluginKind::Generic),
        _ => None,
    }
}

fn parse_explicit_track(
    track: Option<&str>,
    ref_value: Option<&str>,
) -> Result<Option<VersionTrack>> {
    let Some(track) = track else {
        return Ok(None);
    };
    Ok(Some(match track {
        "latest" => VersionTrack::Latest,
        "branch" => VersionTrack::Branch {
            name: ref_value.context("缺少分支名称")?.to_owned(),
        },
        "tag" => VersionTrack::Tag {
            name: ref_value.context("缺少标签名称")?.to_owned(),
        },
        "commit" => VersionTrack::Commit {
            sha: ref_value.context("缺少提交哈希")?.to_owned(),
        },
        other => bail!("不支持的 --track 值：{other}"),
    }))
}

pub(super) async fn execute(args: &Args) -> Result<()> {
    match args.path.as_str() {
        "plugin list" => {
            let store = backend::store(args)?;
            let kind_filter = parse_kind_filter(args.get("kind"));
            let plugins: Vec<_> = store
                .list_managed_plugins()?
                .into_iter()
                .filter(|plugin| kind_filter.is_none_or(|kind| plugin.kind == kind))
                .collect();
            output::emit(args, serde_json::to_value(plugins)?)
        }
        "plugin store list" => {
            let store = backend::store(args)?;
            let kind_filter = parse_kind_filter(args.get("kind"));
            let cache = store.load_plugin_store_catalog()?;
            let entries: Vec<_> = cache
                .entries
                .into_iter()
                .filter(|entry| kind_filter.is_none_or(|kind| entry.kind == kind))
                .collect();
            output::emit(
                args,
                json!({
                    "updated_at": cache.updated_at,
                    "sources": cache.sources,
                    "entries": entries,
                    "warnings": cache.warnings,
                }),
            )
        }
        "plugin store refresh" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let cache = refresh_plugin_store_catalog(&store, &cli_plugin_routes()).await?;
            output::emit(args, serde_json::to_value(cache)?)
        }
        "plugin store sources" => {
            let store = backend::store(args)?;
            let sources = store.load_plugin_store_sources()?;
            output::emit(args, json!({ "sources": sources }))
        }
        "plugin store add-source" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let sources = store.add_plugin_store_source(&args.positional[0])?;
            output::emit(args, json!({ "sources": sources }))
        }
        "plugin store remove-source" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let sources = store.remove_plugin_store_source(&args.positional[0])?;
            output::emit(args, json!({ "sources": sources }))
        }
        "plugin install" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let source = &args.positional[0];
            let explicit_kind = parse_kind_filter(args.get("kind"));
            let requested_ref = args.get("ref").map(ToOwned::to_owned);
            let inline_ref = (!source.contains("://") && !Path::new(source).exists())
                .then(|| source.split_once('@'))
                .flatten()
                .map(|(_, right)| right.trim())
                .filter(|r| !r.is_empty());
            let track =
                parse_explicit_track(args.get("track"), requested_ref.as_deref().or(inline_ref))?;
            let installed = install_plugin_from_source(
                &store,
                source,
                InstallPluginOptions {
                    requested_ref,
                    track,
                    explicit_kind,
                    explicit_id: args.get("id").map(ToOwned::to_owned),
                    enable_import_plugin: args.flag("enable"),
                },
                &cli_plugin_routes(),
            )
            .await?;
            output::emit(args, serde_json::to_value(installed)?)
        }
        "plugin check" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let routes = cli_plugin_routes();
            if let Some(id) = args.positional.first() {
                let report = check_plugin_update(&store, id, &routes).await?;
                output::emit(args, serde_json::to_value(report)?)
            } else {
                let reports = check_all_plugin_updates(&store, &routes).await?;
                output::emit(args, serde_json::to_value(reports)?)
            }
        }
        "plugin update" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let routes = cli_plugin_routes();
            let force = args.flag("force");
            let enable = args.flag("enable");
            if args.flag("all") || args.positional.is_empty() {
                let reports = update_all_plugins(&store, force, enable, &routes).await?;
                output::emit(args, serde_json::to_value(reports)?)
            } else {
                let report =
                    update_plugin(&store, &args.positional[0], force, enable, &routes).await?;
                output::emit(args, serde_json::to_value(report)?)
            }
        }
        "plugin refs" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let refs =
                list_plugin_remote_refs(&store, &args.positional[0], &cli_plugin_routes()).await?;
            output::emit(args, serde_json::to_value(refs)?)
        }
        "plugin switch" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let routes = cli_plugin_routes();
            let id = &args.positional[0];
            let enable = args.flag("enable");
            let track = if let Some(track) = parse_explicit_track(
                args.get("track"),
                args.positional.get(1).map(String::as_str),
            )? {
                track
            } else {
                let target_ref = args.positional[1].trim();
                if target_ref.eq_ignore_ascii_case("latest") {
                    VersionTrack::Latest
                } else {
                    let refs = list_plugin_remote_refs(&store, id, &routes).await?;
                    classify_requested_ref(&refs, target_ref)?
                }
            };
            let switched = switch_plugin_ref(&store, id, track, enable, &routes).await?;
            output::emit(args, serde_json::to_value(switched)?)
        }
        "plugin approve" | "plugin enable" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let enabled = store.set_import_plugin_enabled(&args.positional[0], true)?;
            output::emit(args, serde_json::to_value(enabled.summary())?)
        }
        "plugin disable" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let disabled = store.set_import_plugin_enabled(&args.positional[0], false)?;
            output::emit(args, serde_json::to_value(disabled.summary())?)
        }
        "plugin remove" => {
            let store = backend::store(args)?;
            store.load_settings()?.require_mutable()?;
            let id = &args.positional[0];
            store.remove_managed_plugin(id)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse;
    use peko_client_runtime::config::Store;
    use std::fs;

    #[tokio::test]
    async fn cli_plugin_install_list_and_remove_local_browser_extension_strips_git() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let ext_src = temp.path().join("chrome-ext-src");
        fs::create_dir_all(ext_src.join(".git")).unwrap();
        fs::write(ext_src.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(
            ext_src.join("manifest.json"),
            br#"{"manifest_version":3,"name":"Peko Test Ext","version":"1.2.3"}"#,
        )
        .unwrap();
        fs::write(ext_src.join("popup.js"), b"console.log('hi');").unwrap();

        let install_args = parse([
            "plugin".to_owned(),
            "install".to_owned(),
            ext_src.to_string_lossy().into_owned(),
            "--id".to_owned(),
            "test.chrome-ext".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ])
        .unwrap();
        execute(&install_args).await.unwrap();

        let store = Store::at(data_dir.clone()).unwrap();
        let list = store.list_managed_plugins().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "test.chrome-ext");
        assert_eq!(list[0].kind, PluginKind::BrowserExtension);
        let installed_path = std::path::PathBuf::from(list[0].install_path.as_ref().unwrap());
        assert!(installed_path.join("manifest.json").is_file());
        assert!(!installed_path.join(".git").exists());

        let list_args = parse([
            "plugin".to_owned(),
            "list".to_owned(),
            "--kind".to_owned(),
            "browser".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ])
        .unwrap();
        execute(&list_args).await.unwrap();

        let remove_args = parse([
            "plugin".to_owned(),
            "remove".to_owned(),
            "test.chrome-ext".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ])
        .unwrap();
        execute(&remove_args).await.unwrap();
        assert!(store.list_managed_plugins().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cli_plugin_install_preserves_at_sign_in_local_directory_path() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let ext_src = temp.path().join("@scope").join("my-ext");
        fs::create_dir_all(ext_src.join(".git")).unwrap();
        fs::write(ext_src.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(
            ext_src.join("manifest.json"),
            br#"{"manifest_version":3,"name":"Scoped Ext","version":"0.1.0"}"#,
        )
        .unwrap();

        let install_args = parse([
            "plugin".to_owned(),
            "install".to_owned(),
            ext_src.to_string_lossy().into_owned(),
            "--id".to_owned(),
            "test.scoped-ext".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ])
        .unwrap();
        execute(&install_args).await.unwrap();

        let store = Store::at(data_dir).unwrap();
        let list = store.list_managed_plugins().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "test.scoped-ext");
        assert!(list[0].git.is_none());
        let installed_path = std::path::PathBuf::from(list[0].install_path.as_ref().unwrap());
        assert!(!installed_path.join(".git").exists());
    }

    #[tokio::test]
    async fn cli_plugin_mutations_respect_claude_protection_while_list_stays_readable() {
        use peko_client_core::claude_check::protection::{Previous, Protection};
        use peko_client_runtime::engine::ProxyMode;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let store = Store::at(data_dir.clone()).unwrap();
        let profile = uuid::Uuid::new_v4().to_string();
        let mut settings = store.load_settings().unwrap();
        settings.active_profile = Some(profile.clone());
        settings.claude_protection = Some(Arc::new(Protection::new(
            profile,
            "node".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Vec::new(),
            },
        )));
        store.save_settings(&settings).unwrap();

        let data_str = data_dir.to_string_lossy().into_owned();
        let list_args = parse([
            "plugin".to_owned(),
            "list".to_owned(),
            "--data-dir".to_owned(),
            data_str.clone(),
            "--json".to_owned(),
        ])
        .unwrap();
        execute(&list_args).await.unwrap();

        for argv in [
            vec!["plugin", "install", "chrome"],
            vec!["plugin", "check", "peko.chrome-extension"],
            vec!["plugin", "update", "--all"],
            vec!["plugin", "refs", "peko.chrome-extension"],
            vec!["plugin", "switch", "peko.chrome-extension", "main"],
            vec!["plugin", "enable", "peko.chrome-extension"],
            vec!["plugin", "disable", "peko.chrome-extension"],
            vec!["plugin", "remove", "peko.chrome-extension"],
            vec!["plugin", "store", "refresh"],
            vec!["plugin", "store", "add-source", "owner/repo"],
            vec!["plugin", "store", "remove-source", "owner/repo"],
        ] {
            let mut full: Vec<String> = argv.into_iter().map(str::to_owned).collect();
            full.push("--data-dir".to_owned());
            full.push(data_str.clone());
            full.push("--json".to_owned());
            let parsed = parse(full).unwrap();
            let err = execute(&parsed).await.unwrap_err();
            assert!(
                err.to_string().contains("Claude 保护"),
                "expected protection refusal for {}, got {err}",
                parsed.path
            );
        }

        for readonly in [
            vec!["plugin", "store", "list"],
            vec!["plugin", "store", "sources"],
        ] {
            let mut full: Vec<String> = readonly.into_iter().map(str::to_owned).collect();
            full.push("--data-dir".to_owned());
            full.push(data_str.clone());
            full.push("--json".to_owned());
            let parsed = parse(full).unwrap();
            execute(&parsed).await.unwrap();
        }
    }
}
