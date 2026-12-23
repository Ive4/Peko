//! HarmonyOS native import plugin host for the single `"imported"` profile slot.

use crate::profile::{IMPORTED_PROFILE, lock_profile, prepare_profile_yaml, profile_settings};
use anyhow::{Context, Result, bail, ensure};
use peko_client_core::{
    config::{self, Language, Store},
    import_plugins::{
        FieldSpec, FieldType, InstalledPlugin, MatchSpec, PluginEvent, PluginManifest,
        PluginOutcome, PluginRunInput, ProfilePluginBinding, ProfilePluginBindingView,
        RawInputSpec, SessionUpdate, apply_session_update, install_import_plugin_from_source,
        reauth_error_message, run_plugin, split_fields,
    },
    network::{Route, download_routes as build_routes},
    subscription::download_routes,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const HARMONY_PROFILE_ID: &str = "imported";

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum PluginRequest {
    List,
    Install {
        source: String,
    },
    Toggle {
        id: String,
        enabled: bool,
    },
    Remove {
        id: String,
    },
    Binding,
    Import {
        plugin_id: String,
        #[serde(default)]
        raw_input: Option<String>,
        #[serde(default)]
        fields: BTreeMap<String, String>,
    },
    EditReauth {
        #[serde(default)]
        raw_input: Option<String>,
        #[serde(default)]
        public_fields: BTreeMap<String, String>,
        #[serde(default)]
        secret_updates: BTreeMap<String, String>,
        #[serde(default)]
        clear_secrets: Vec<String>,
        #[serde(default)]
        refresh: bool,
        #[serde(default)]
        reauth: bool,
    },
    BeforeActivate,
}

#[derive(Debug, Serialize)]
struct PluginView {
    id: String,
    name: String,
    version: String,
    description: String,
    enabled: bool,
    approved: bool,
    before_activate: bool,
    #[serde(rename = "match")]
    matcher: MatchSpec,
    input: Option<RawInputSpec>,
    fields: Vec<FieldSpec>,
    error: String,
}

impl PluginView {
    fn from_installed(plugin: &InstalledPlugin, language: Language) -> Self {
        Self {
            id: plugin.manifest.id.clone(),
            name: plugin.manifest.name.clone(),
            version: plugin.manifest.version.clone(),
            description: plugin.manifest.description.clone(),
            enabled: plugin.enabled,
            approved: plugin.approved,
            before_activate: plugin.manifest.lifecycle.before_activate,
            matcher: plugin.manifest.matcher.clone(),
            input: plugin.manifest.input.clone(),
            fields: plugin.manifest.fields.clone(),
            error: if plugin.approved {
                String::new()
            } else {
                language
                    .text(
                        "插件签名或内容已变化，请停用后重新启用",
                        "Plugin files changed; re-enable to approve",
                    )
                    .to_owned()
            },
        }
    }
}

/// Dispatch one JSON plugin request against `root` and return a JSON response envelope.
pub fn handle_plugin_action(root: &Path, request_json: &str) -> String {
    let language = parse_language(request_json);
    match execute_request(root, request_json, language) {
        Ok(mut payload) => {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("ok".into(), Value::Bool(true));
            }
            payload.to_string()
        }
        Err(error) => {
            let reauth = reauth_error_message(&error);
            let message =
                peko_client_core::error_message::localize(&format!("{error:#}"), language)
                    .into_owned();
            json!({
                "ok": false,
                "reauth_required": reauth.is_some(),
                "error": message,
            })
            .to_string()
        }
    }
}

fn parse_language(request_json: &str) -> Language {
    let Ok(value) = serde_json::from_str::<Value>(request_json) else {
        return Language::SimplifiedChinese;
    };
    match value.get("language").and_then(Value::as_str) {
        Some("en") => Language::English,
        _ => Language::SimplifiedChinese,
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Unable to initialize async runtime for import plugins")
}

fn execute_request(root: &Path, request_json: &str, language: Language) -> Result<Value> {
    ensure!(
        root.is_absolute(),
        "Expected an absolute application files directory"
    );
    let request: PluginRequest =
        serde_json::from_str(request_json).context("Invalid plugin action JSON")?;
    let store = Store::at(root.to_path_buf())?;
    let routes = build_routes(None, None);

    match request {
        PluginRequest::List => {
            let plugins = store
                .list_import_plugins()?
                .iter()
                .map(|plugin| PluginView::from_installed(plugin, language))
                .collect::<Vec<_>>();
            Ok(json!({ "plugins": plugins }))
        }
        PluginRequest::Install { source } => {
            let runtime = build_runtime()?;
            let installed = runtime.block_on(async {
                let installed = install_import_plugin_from_source(&store, &source, &routes).await?;
                store.set_import_plugin_enabled(&installed.manifest.id, true)
            })?;
            Ok(json!({ "plugin": PluginView::from_installed(&installed, language) }))
        }
        PluginRequest::Toggle { id, enabled } => {
            let updated = store.set_import_plugin_enabled(&id, enabled)?;
            Ok(json!({ "plugin": PluginView::from_installed(&updated, language) }))
        }
        PluginRequest::Remove { id } => {
            store.remove_import_plugin(&id)?;
            Ok(json!({}))
        }
        PluginRequest::Binding => {
            if !store.root.join(IMPORTED_PROFILE).exists() {
                return Ok(json!({
                    "binding": Value::Null,
                    "plugin": Value::Null,
                    "plugin_missing": false,
                }));
            }
            let Some(binding) = store.load_profile_plugin_binding(HARMONY_PROFILE_ID)? else {
                return Ok(json!({
                    "binding": Value::Null,
                    "plugin": Value::Null,
                    "plugin_missing": false,
                }));
            };
            let plugin = store.load_import_plugin(&binding.plugin_id).ok();
            let plugin_missing = plugin.as_ref().is_none_or(|item| !item.is_active());
            let redacted: ProfilePluginBindingView = binding.redacted_view();
            Ok(json!({
                "binding": redacted,
                "plugin": plugin.map(|item| PluginView::from_installed(&item, language)),
                "plugin_missing": plugin_missing,
            }))
        }
        PluginRequest::Import {
            plugin_id,
            raw_input,
            fields,
        } => {
            let plugin = store.load_import_plugin(&plugin_id)?;
            ensure!(
                plugin.is_active(),
                "导入插件 {} 未启用或完整性校验未通过",
                plugin.manifest.id
            );
            let cleaned_raw = raw_input
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let effective_fields = if fields.is_empty() {
                plugin.manifest.default_field_values()
            } else {
                fields
            };
            let prepared_fields = plugin.manifest.filter_visible_fields(&effective_fields);
            plugin.manifest.validate_submission(
                cleaned_raw.as_deref(),
                &prepared_fields,
                &BTreeSet::new(),
            )?;

            let runtime = build_runtime()?;
            let (yaml, usage, suggested_name, session) = runtime.block_on(async {
                let outcome = run_plugin(
                    &plugin.manifest,
                    &plugin.entry_source,
                    PluginRunInput {
                        event: PluginEvent::Import,
                        raw_input: cleaned_raw.clone(),
                        fields: prepared_fields.clone(),
                        session: None,
                    },
                    &routes,
                )
                .await?;
                match outcome {
                    PluginOutcome::Yaml {
                        yaml,
                        name,
                        usage,
                        session,
                        ..
                    } => Ok((yaml, usage, name, session)),
                    PluginOutcome::SubscriptionUrl { url, name, .. } => {
                        let downloaded = download_routes(&url, &routes, None)
                            .await
                            .context("插件返回的订阅地址下载失败")?;
                        Ok((
                            downloaded.raw,
                            downloaded.usage,
                            downloaded.name.or(name),
                            SessionUpdate::Keep,
                        ))
                    }
                    PluginOutcome::ReauthRequired { message, .. } => {
                        bail!("{message}");
                    }
                }
            })?;

            write_validated_profile(&store, &yaml)?;
            let (public_fields, secret_fields) = split_fields(&plugin.manifest, &prepared_fields);
            let binding = ProfilePluginBinding {
                plugin_id: plugin.manifest.id.clone(),
                raw_input: cleaned_raw,
                public_fields,
                secret_fields,
                session: apply_session_update(None, session),
            };
            store.save_profile_plugin_binding(HARMONY_PROFILE_ID, &binding)?;
            let display_name = suggested_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&plugin.manifest.name);
            let _ = crate::subscriptions::record_plugin_import(
                root,
                &plugin.manifest.id,
                display_name,
                &yaml,
                usage.as_deref(),
                &binding,
            );
            Ok(json!({
                "plugin_id": plugin.manifest.id,
                "plugin_name": plugin.manifest.name,
                "suggested_name": suggested_name,
                "usage": usage,
                "binding": binding.redacted_view(),
            }))
        }
        PluginRequest::EditReauth {
            raw_input,
            public_fields,
            secret_updates,
            clear_secrets,
            refresh,
            reauth,
        } => {
            let binding = store
                .load_profile_plugin_binding(HARMONY_PROFILE_ID)?
                .context("当前配置未绑定导入插件")?;
            let plugin = store.load_import_plugin(&binding.plugin_id)?;
            ensure!(
                plugin.is_active(),
                "订阅绑定的导入插件 {} 已禁用或内容已变更",
                plugin.manifest.id
            );
            let mut merged_inputs = public_fields;
            for (key, value) in secret_updates {
                if !value.is_empty() {
                    merged_inputs.insert(key, value);
                }
            }
            let next_raw = raw_input
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let mut next_binding = binding.apply_edit(
                &plugin.manifest,
                next_raw,
                &merged_inputs,
                &clear_secrets,
                false,
            );
            let saved_keys: BTreeSet<String> = next_binding.secret_fields.keys().cloned().collect();
            let filtered_public = plugin
                .manifest
                .filter_visible_fields(&next_binding.public_fields);
            next_binding.public_fields = filtered_public;
            plugin.manifest.validate_submission(
                next_binding.raw_input.as_deref(),
                &next_binding.public_fields,
                &saved_keys,
            )?;

            if !refresh && !reauth {
                store.save_profile_plugin_binding(HARMONY_PROFILE_ID, &next_binding)?;
                let _ = crate::subscriptions::sync_active_plugin_update(
                    root,
                    &plugin.manifest.id,
                    None,
                    None,
                    &next_binding,
                );
                return Ok(json!({
                    "refreshed": false,
                    "binding": next_binding.redacted_view(),
                }));
            }

            let event = if reauth {
                PluginEvent::Reauth
            } else {
                PluginEvent::Refresh
            };
            let runtime = build_runtime()?;
            let (yaml, usage) = runtime.block_on(run_refresh(
                &store,
                &plugin,
                &mut next_binding,
                event,
                &routes,
            ))?;
            write_validated_profile(&store, &yaml)?;
            store.save_profile_plugin_binding(HARMONY_PROFILE_ID, &next_binding)?;
            let _ = crate::subscriptions::sync_active_plugin_update(
                root,
                &plugin.manifest.id,
                Some(&yaml),
                usage.as_deref(),
                &next_binding,
            );
            Ok(json!({
                "refreshed": true,
                "usage": usage,
                "binding": next_binding.redacted_view(),
            }))
        }
        PluginRequest::BeforeActivate => {
            if !store.root.join(IMPORTED_PROFILE).exists() {
                return Ok(json!({ "ran": false }));
            }
            let Some(mut binding) = store.load_profile_plugin_binding(HARMONY_PROFILE_ID)? else {
                return Ok(json!({ "ran": false }));
            };
            let plugin = store.load_import_plugin(&binding.plugin_id)?;
            ensure!(
                plugin.is_active(),
                "订阅绑定的导入插件 {} 已禁用或内容已变更，已中止操作以防使用过期配置",
                plugin.manifest.id
            );
            if !plugin.manifest.lifecycle.before_activate {
                return Ok(json!({ "ran": false }));
            }
            let runtime = build_runtime()?;
            let (yaml, usage) = runtime.block_on(run_refresh(
                &store,
                &plugin,
                &mut binding,
                PluginEvent::BeforeActivate,
                &routes,
            ))?;
            write_validated_profile(&store, &yaml)?;
            store.save_profile_plugin_binding(HARMONY_PROFILE_ID, &binding)?;
            let _ = crate::subscriptions::sync_active_plugin_update(
                root,
                &plugin.manifest.id,
                Some(&yaml),
                usage.as_deref(),
                &binding,
            );
            Ok(json!({
                "ran": true,
                "usage": usage,
                "binding": binding.redacted_view(),
            }))
        }
    }
}

fn filter_runtime_fields(
    manifest: &PluginManifest,
    fields: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let omitted_select = manifest
        .fields
        .iter()
        .any(|field| field.kind == FieldType::Select && !fields.contains_key(&field.key));
    if omitted_select || fields.is_empty() {
        fields
    } else {
        manifest.filter_visible_fields(&fields)
    }
}

async fn run_refresh(
    store: &Store,
    plugin: &InstalledPlugin,
    binding: &mut ProfilePluginBinding,
    event: PluginEvent,
    routes: &[Route],
) -> Result<(String, Option<String>)> {
    let fields = filter_runtime_fields(&plugin.manifest, binding.merged_fields());
    let outcome = run_plugin(
        &plugin.manifest,
        &plugin.entry_source,
        PluginRunInput {
            event,
            raw_input: binding.raw_input.clone(),
            fields,
            session: binding.session.clone(),
        },
        routes,
    )
    .await
    .with_context(|| {
        format!(
            "插件 {} 获取最新配置失败，已中止操作以防复用过期配置",
            plugin.manifest.name
        )
    })?;

    match outcome {
        PluginOutcome::Yaml {
            yaml,
            usage,
            session,
            ..
        } => {
            binding.session = apply_session_update(binding.session.clone(), session);
            Ok((yaml, usage))
        }
        PluginOutcome::SubscriptionUrl { .. } => {
            bail!("插件在刷新或启用前阶段必须返回标准 YAML，不能返回 subscription_url")
        }
        PluginOutcome::ReauthRequired {
            message,
            clear_session,
            ..
        } => {
            if clear_session {
                binding.session = None;
                let _ = store.save_profile_plugin_binding(HARMONY_PROFILE_ID, binding);
            }
            Err(anyhow::Error::new(
                peko_client_core::import_plugins::ReauthRequiredError {
                    plugin_id: plugin.manifest.id.clone(),
                    plugin_name: plugin.manifest.name.clone(),
                    profile_id: Some(HARMONY_PROFILE_ID.to_owned()),
                    message,
                },
            ))
        }
    }
}

fn write_validated_profile(store: &Store, yaml: &str) -> Result<()> {
    let _lock = lock_profile(&store.root)?;
    let prefs = profile_settings(store)?;
    prepare_profile_yaml(yaml, &prefs)?;
    config::atomic_write(&store.root.join(IMPORTED_PROFILE), yaml.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::import_file;
    use std::fs;

    fn write_sample_plugin(dir: &Path, fail_refresh: bool) -> std::path::PathBuf {
        let plugin_dir = dir.join("sample-plugin");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "demo.harmony",
                "name": "Harmony Demo",
                "version": "0.2.0",
                "lifecycle": { "before_activate": true },
                "fields": [
                    {
                        "key": "mode",
                        "label": "Mode",
                        "type": "select",
                        "required": true,
                        "default": "login",
                        "options": [{ "value": "login", "label": "Login" }]
                    },
                    {
                        "key": "panel_url",
                        "label": "Panel",
                        "type": "text",
                        "required": true
                    },
                    {
                        "key": "password",
                        "label": "Password",
                        "type": "secret",
                        "required": true
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let refresh_branch = if fail_refresh {
            "if (ctx.event === 'before_activate' && ctx.fields.password === 'secret-1') { return { action: 'reauth_required', message: 'token expired', clear_session: true }; }"
        } else {
            ""
        };
        let entry = format!(
            r#"function resolve(ctx) {{
  {refresh_branch}
  return {{
    action: 'result',
    yaml: "mixed-port: 7890\nproxies:\n  - {{name: NodeA, type: socks5, server: 127.0.0.1, port: 1080}}\nproxy-groups:\n  - {{name: PROXY, type: select, proxies: [NodeA]}}\nrules:\n  - MATCH,PROXY\n",
    session: {{ token: 'tok-' + ctx.fields.password }}
  }};
}}"#
        );
        fs::write(plugin_dir.join("entry.js"), entry).unwrap();
        plugin_dir
    }

    fn call(root: &Path, payload: Value) -> Value {
        let raw = handle_plugin_action(root, &payload.to_string());
        serde_json::from_str(&raw).unwrap()
    }

    #[test]
    fn harmony_plugin_catalog_redacted_binding_edit_reauth_and_before_activate() {
        let tmp = tempfile::tempdir().unwrap();
        let data_root = tmp.path().join("files");
        fs::create_dir_all(&data_root).unwrap();
        let plugin_dir = write_sample_plugin(tmp.path(), true);

        let installed = call(
            &data_root,
            json!({
                "action": "install",
                "source": plugin_dir.to_string_lossy(),
            }),
        );
        assert_eq!(installed["ok"], true);
        assert_eq!(installed["plugin"]["id"], "demo.harmony");

        let listed = call(&data_root, json!({ "action": "list" }));
        assert_eq!(listed["plugins"].as_array().unwrap().len(), 1);

        let toggled = call(
            &data_root,
            json!({ "action": "toggle", "id": "demo.harmony", "enabled": false }),
        );
        assert_eq!(toggled["plugin"]["enabled"], false);
        let reenabled = call(
            &data_root,
            json!({ "action": "toggle", "id": "demo.harmony", "enabled": true }),
        );
        assert_eq!(reenabled["plugin"]["enabled"], true);

        let imported = call(
            &data_root,
            json!({
                "action": "import",
                "plugin_id": "demo.harmony",
                "fields": {
                    "mode": "login",
                    "panel_url": "https://panel.example.invalid",
                    "password": "secret-1"
                }
            }),
        );
        assert_eq!(imported["ok"], true);
        assert!(data_root.join(IMPORTED_PROFILE).is_file());

        // Redacted binding never exposes stored secrets or session values.
        let binding_json = handle_plugin_action(&data_root, r#"{"action":"binding"}"#);
        assert!(!binding_json.contains("secret-1"));
        assert!(!binding_json.contains("tok-secret-1"));
        let binding_val: Value = serde_json::from_str(&binding_json).unwrap();
        assert_eq!(binding_val["binding"]["plugin_id"], "demo.harmony");
        assert_eq!(binding_val["binding"]["has_session"], true);
        assert_eq!(
            binding_val["binding"]["saved_secret_keys"],
            json!(["password"])
        );

        // before_activate returns reauth_required=true and clears session when signaled.
        let before = call(&data_root, json!({ "action": "before_activate" }));
        assert_eq!(before["ok"], false);
        assert_eq!(before["reauth_required"], true);
        let binding_after = call(&data_root, json!({ "action": "binding" }));
        assert_eq!(binding_after["binding"]["has_session"], false);

        // edit_reauth with updated secret re-runs and restores session + before_activate passes.
        let reauthed = call(
            &data_root,
            json!({
                "action": "edit_reauth",
                "public_fields": { "mode": "login", "panel_url": "https://panel2.example.invalid" },
                "secret_updates": { "password": "secret-2" },
                "refresh": true,
                "reauth": true,
            }),
        );
        assert_eq!(reauthed["ok"], true);
        assert_eq!(reauthed["binding"]["has_session"], true);
        let reauthed_raw = reauthed.to_string();
        assert!(!reauthed_raw.contains("secret-2"));
        assert!(!reauthed_raw.contains("tok-secret-2"));

        let before_ok = call(&data_root, json!({ "action": "before_activate" }));
        assert_eq!(before_ok["ok"], true);
        assert_eq!(before_ok["ran"], true);

        // Importing a local YAML file clears the stale plugin binding.
        let yaml_src = tmp.path().join("local.yaml");
        fs::write(
            &yaml_src,
            "mixed-port: 7890\nproxies:\n  - {name: Local, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [Local]}\nrules:\n  - MATCH,PROXY\n",
        )
        .unwrap();
        import_file(&data_root, fs::File::open(&yaml_src).unwrap()).unwrap();
        let cleared = call(&data_root, json!({ "action": "binding" }));
        assert!(cleared["binding"].is_null());

        let removed = call(
            &data_root,
            json!({ "action": "remove", "id": "demo.harmony" }),
        );
        assert_eq!(removed["ok"], true);
    }
}
