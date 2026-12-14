//! Mobile runtime support for sandboxed import plugins (list/install/toggle/remove/import/edit/reauth/before_activate).

use super::{MobileSubscriptionUpdateOutcome, PendingMobileSubscriptionConflict, Session};
use anyhow::{Context, Result, bail, ensure};
use core::{
    config::Profile,
    import_plugins::{
        FieldType, InstalledPlugin, PluginEvent, PluginManifest, PluginOutcome, PluginRunInput,
        ProfilePluginBinding, ProfilePluginBindingView, ReauthRequiredError, apply_session_update,
        install_import_plugin_from_source, run_plugin, split_fields,
    },
    subscription::{DownloadedSubscription, UNNAMED_NAME},
};
use peko_client_core as core;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditProfilePluginRequest {
    pub id: String,
    pub name: String,
    pub raw_input: Option<String>,
    pub clear_raw_input: bool,
    pub fields: BTreeMap<String, String>,
    pub clear_secrets: Vec<String>,
    pub clear_session: bool,
    pub action: Option<PluginEvent>,
}

fn prepare_submission_fields(
    manifest: &PluginManifest,
    raw_input: Option<&str>,
    fields: &BTreeMap<String, String>,
    saved_secrets: &BTreeSet<String>,
) -> Result<BTreeMap<String, String>> {
    let auto_matched_raw = fields.is_empty()
        && raw_input.is_some_and(|raw| !raw.trim().is_empty() && manifest.matches_input(raw));
    if auto_matched_raw {
        return Ok(BTreeMap::new());
    }
    let omitted_select = !fields.is_empty()
        && manifest
            .fields
            .iter()
            .any(|field| field.kind == FieldType::Select && !fields.contains_key(&field.key));
    if omitted_select {
        return Ok(fields.clone());
    }
    let effective = if fields.is_empty() {
        manifest.default_field_values()
    } else {
        fields.clone()
    };
    let filtered = manifest.filter_visible_fields(&effective);
    manifest.validate_submission(raw_input, &filtered, saved_secrets)?;
    Ok(filtered)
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

fn clean_raw_input(raw_input: Option<&str>) -> Option<String> {
    raw_input.and_then(|value| {
        let trimmed = value.trim().to_owned();
        (!trimmed.is_empty()).then_some(trimmed)
    })
}

fn is_complete_form_submission(
    manifest: &PluginManifest,
    fields: &BTreeMap<String, String>,
    clear_secrets: &[String],
) -> bool {
    manifest
        .fields
        .iter()
        .all(|field| field.kind != FieldType::Select || fields.contains_key(&field.key))
        && (!fields.is_empty() || !clear_secrets.is_empty())
}

fn build_edited_binding(
    manifest: &PluginManifest,
    existing: &ProfilePluginBinding,
    raw_input: Option<&str>,
    clear_raw_input: bool,
    fields: &BTreeMap<String, String>,
    clear_secrets: &[String],
    clear_session: bool,
) -> ProfilePluginBinding {
    let next_raw = if clear_raw_input {
        None
    } else {
        match raw_input {
            Some(text) => clean_raw_input(Some(text)),
            None => existing.raw_input.clone(),
        }
    };
    if is_complete_form_submission(manifest, fields, clear_secrets) {
        let filtered = manifest.filter_visible_fields(fields);
        let mut edited =
            existing.apply_edit(manifest, next_raw, &filtered, clear_secrets, clear_session);
        // Prune secrets belonging to fields hidden in the active mode so stale credentials never leak.
        let mut merged_for_vis = edited.public_fields.clone();
        for key in edited.secret_fields.keys() {
            merged_for_vis.entry(key.clone()).or_default();
        }
        edited.secret_fields.retain(|key, _| {
            manifest
                .fields
                .iter()
                .find(|f| &f.key == key)
                .is_none_or(|f| manifest.is_field_visible(f, &merged_for_vis))
        });
        edited
    } else {
        let mut merged_fields = existing.public_fields.clone();
        for (key, value) in fields {
            merged_fields.insert(key.clone(), value.clone());
        }
        existing.apply_edit(
            manifest,
            next_raw,
            &merged_fields,
            clear_secrets,
            clear_session,
        )
    }
}

impl Session {
    fn plugin_routes(&self) -> Vec<core::network::Route> {
        core::network::download_routes(self.running.then_some(self.settings.download_ports()), None)
    }

    pub fn list_import_plugins(&self) -> Result<Vec<InstalledPlugin>> {
        self.store.list_import_plugins()
    }

    pub async fn install_import_plugin(&mut self, source: &str) -> Result<InstalledPlugin> {
        self.ensure_storage_ready()?;
        let routes = self.plugin_routes();
        let installed = install_import_plugin_from_source(&self.store, source, &routes).await?;
        self.store
            .set_import_plugin_enabled(&installed.manifest.id, true)
    }

    pub fn set_import_plugin_enabled(
        &mut self,
        id: &str,
        enabled: bool,
    ) -> Result<InstalledPlugin> {
        self.ensure_storage_ready()?;
        self.store.set_import_plugin_enabled(id, enabled)
    }

    pub fn remove_import_plugin(&mut self, id: &str) -> Result<()> {
        self.ensure_storage_ready()?;
        self.store.remove_import_plugin(id)
    }

    /// Return only redacted binding metadata; secrets and sessions never cross into presentation state.
    pub fn profile_plugin_binding(&self, id: &str) -> Result<Option<ProfilePluginBindingView>> {
        Ok(self
            .store
            .load_profile_plugin_binding(id)?
            .map(|binding| binding.redacted_view()))
    }

    pub async fn import_with_plugin(
        &mut self,
        plugin_id: &str,
        name: Option<&str>,
        raw_input: Option<&str>,
        fields: BTreeMap<String, String>,
    ) -> Result<Profile> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        let explicit_name = name.map(str::trim).filter(|value| !value.is_empty());
        if let Some(explicit) = explicit_name {
            ensure!(
                !self.profiles.iter().any(|profile| profile.name == explicit),
                "订阅名称已存在"
            );
        }

        let raw_input = clean_raw_input(raw_input);
        let plugin = self.store.load_import_plugin(plugin_id)?;
        ensure!(
            plugin.is_active(),
            "导入插件 {} 未启用或尚未批准，请先在插件管理中启用后再使用",
            plugin.manifest.id
        );
        let prepared_fields = prepare_submission_fields(
            &plugin.manifest,
            raw_input.as_deref(),
            &fields,
            &BTreeSet::new(),
        )?;
        let routes = self.plugin_routes();
        let outcome = run_plugin(
            &plugin.manifest,
            &plugin.entry_source,
            PluginRunInput {
                event: PluginEvent::Import,
                raw_input: raw_input.clone(),
                fields: prepared_fields.clone(),
                session: None,
            },
            &routes,
        )
        .await?;

        match outcome {
            PluginOutcome::Yaml {
                yaml,
                name: suggested,
                usage,
                session,
                ..
            } => {
                let effective_name = match explicit_name {
                    Some(explicit) => explicit.to_owned(),
                    None => self.unique_profile_name(
                        suggested
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&plugin.manifest.name),
                    ),
                };
                let source = format!("plugin://{}", plugin.manifest.id);
                let id = self.save_profile_content_id(
                    None,
                    &effective_name,
                    &source,
                    yaml,
                    usage,
                    None,
                )?;
                let (public_fields, secret_fields) =
                    split_fields(&plugin.manifest, &prepared_fields);
                let binding = ProfilePluginBinding {
                    plugin_id: plugin.manifest.id,
                    raw_input,
                    public_fields,
                    secret_fields,
                    session: apply_session_update(None, session),
                };
                self.store.save_profile_plugin_binding(&id, &binding)?;
                self.profiles
                    .iter()
                    .find(|profile| profile.id == id)
                    .cloned()
                    .context("已导入订阅缺失")
            }
            PluginOutcome::SubscriptionUrl {
                url,
                name: suggested,
                ..
            } => {
                let download = self
                    .download_subscription(url.as_str(), None)
                    .await
                    .context("插件返回的订阅地址下载失败")?;
                let effective_name = match explicit_name {
                    Some(explicit) => explicit.to_owned(),
                    None => self.unique_profile_name(
                        download
                            .name
                            .as_deref()
                            .or(suggested.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(UNNAMED_NAME),
                    ),
                };
                let id = self.save_profile_content_id(
                    None,
                    &effective_name,
                    url.as_str(),
                    download.raw,
                    download.usage,
                    None,
                )?;
                self.profiles
                    .iter()
                    .find(|profile| profile.id == id)
                    .cloned()
                    .context("已导入订阅缺失")
            }
            PluginOutcome::ReauthRequired { message, .. } => {
                Err(anyhow::Error::new(ReauthRequiredError {
                    plugin_id: plugin.manifest.id,
                    plugin_name: plugin.manifest.name,
                    profile_id: None,
                    message,
                }))
            }
        }
    }

    pub async fn edit_profile_plugin(
        &mut self,
        request: EditProfilePluginRequest,
    ) -> Result<Profile> {
        self.ensure_storage_ready()?;
        self.require_unprotected_profile(&request.id)?;
        let trimmed_name = request.name.trim().to_owned();
        ensure!(!trimmed_name.is_empty(), "订阅名称不能为空");
        ensure!(
            !self
                .profiles
                .iter()
                .any(|profile| profile.name == trimmed_name && profile.id != request.id),
            "订阅名称已存在"
        );
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == request.id)
            .context("订阅不存在")?
            .clone();
        ensure!(!profile.is_default(), "默认直连配置不能编辑");
        ensure!(profile.is_plugin(), "当前订阅不是插件订阅");

        let binding = self
            .store
            .load_profile_plugin_binding(&request.id)?
            .context("未找到订阅对应的插件绑定")?;
        let plugin = self.store.load_import_plugin(&binding.plugin_id)?;
        let mut next_binding = build_edited_binding(
            &plugin.manifest,
            &binding,
            request.raw_input.as_deref(),
            request.clear_raw_input,
            &request.fields,
            &request.clear_secrets,
            request.clear_session,
        );
        let complete_form =
            is_complete_form_submission(&plugin.manifest, &request.fields, &request.clear_secrets);
        if complete_form && plugin.is_active() {
            let saved_keys: BTreeSet<String> = next_binding.secret_fields.keys().cloned().collect();
            plugin.manifest.validate_submission(
                next_binding.raw_input.as_deref(),
                &next_binding.public_fields,
                &saved_keys,
            )?;
        }

        let Some(event) = request.action else {
            let mut profiles = self.profiles.clone();
            if let Some(target) = profiles.iter_mut().find(|p| p.id == request.id) {
                target.name = trimmed_name;
            }
            self.store
                .save_profile_plugin_binding(&request.id, &next_binding)?;
            self.store.save_profiles(&profiles)?;
            self.profiles = profiles;
            return self
                .profiles
                .iter()
                .find(|profile| profile.id == request.id)
                .cloned()
                .context("订阅不存在");
        };

        ensure!(
            matches!(event, PluginEvent::Refresh | PluginEvent::Reauth),
            "不支持的插件编辑操作"
        );
        ensure!(
            plugin.is_active(),
            "导入插件 {} 未启用或尚未批准，请先在插件管理中启用后再使用",
            plugin.manifest.id
        );
        let routes = self.plugin_routes();
        let run_fields = filter_runtime_fields(&plugin.manifest, next_binding.merged_fields());
        let outcome = run_plugin(
            &plugin.manifest,
            &plugin.entry_source,
            PluginRunInput {
                event,
                raw_input: next_binding.raw_input.clone(),
                fields: run_fields,
                session: next_binding.session.clone(),
            },
            &routes,
        )
        .await?;

        match outcome {
            PluginOutcome::Yaml {
                yaml,
                usage,
                session,
                ..
            } => {
                next_binding.session = apply_session_update(next_binding.session, session);
                self.save_profile_content_id(
                    Some(&request.id),
                    &trimmed_name,
                    &profile.source,
                    yaml,
                    usage.or(profile.usage),
                    None,
                )?;
                self.store
                    .save_profile_plugin_binding(&request.id, &next_binding)?;
                self.profiles
                    .iter()
                    .find(|profile| profile.id == request.id)
                    .cloned()
                    .context("订阅不存在")
            }
            PluginOutcome::SubscriptionUrl { .. } => {
                bail!("插件在刷新或重新认证阶段必须返回标准 YAML，不能返回 subscription_url")
            }
            PluginOutcome::ReauthRequired {
                message,
                clear_session,
                ..
            } => {
                if clear_session
                    && let Ok(Some(mut current)) =
                        self.store.load_profile_plugin_binding(&request.id)
                {
                    current.session = None;
                    let _ = self
                        .store
                        .save_profile_plugin_binding(&request.id, &current);
                }
                Err(anyhow::Error::new(ReauthRequiredError {
                    plugin_id: plugin.manifest.id,
                    plugin_name: plugin.manifest.name,
                    profile_id: Some(request.id),
                    message,
                }))
            }
        }
    }

    async fn run_plugin_refresh_for_profile(
        &mut self,
        id: &str,
        event: PluginEvent,
    ) -> Result<(
        Profile,
        InstalledPlugin,
        ProfilePluginBinding,
        String,
        Option<String>,
    )> {
        self.ensure_storage_ready()?;
        self.require_unprotected_profile(id)?;
        let profile = self
            .profiles
            .iter()
            .find(|p| p.id == id)
            .context("订阅不存在")?
            .clone();
        ensure!(!profile.is_default(), "默认直连配置不能编辑");
        ensure!(profile.is_plugin(), "当前订阅不是插件订阅");

        let mut binding = self
            .store
            .load_profile_plugin_binding(id)?
            .context("未找到订阅对应的插件绑定")?;
        let plugin = self.store.load_import_plugin(&binding.plugin_id)?;
        ensure!(
            plugin.is_active(),
            "订阅绑定的导入插件 {} 已禁用或内容已变更，已中止操作以防使用过期配置",
            plugin.manifest.id
        );
        let routes = self.plugin_routes();
        let run_fields = filter_runtime_fields(&plugin.manifest, binding.merged_fields());
        let outcome = run_plugin(
            &plugin.manifest,
            &plugin.entry_source,
            PluginRunInput {
                event,
                raw_input: binding.raw_input.clone(),
                fields: run_fields,
                session: binding.session.clone(),
            },
            &routes,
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
                binding.session = apply_session_update(binding.session, session);
                Ok((profile, plugin, binding, yaml, usage))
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
                    let _ = self.store.save_profile_plugin_binding(id, &binding);
                }
                Err(anyhow::Error::new(ReauthRequiredError {
                    plugin_id: plugin.manifest.id,
                    plugin_name: plugin.manifest.name,
                    profile_id: Some(id.to_owned()),
                    message,
                }))
            }
        }
    }

    pub async fn refresh_plugin_profile(
        &mut self,
        id: &str,
        event: PluginEvent,
    ) -> Result<Profile> {
        let (profile, _plugin, binding, yaml, usage) =
            self.run_plugin_refresh_for_profile(id, event).await?;
        self.save_profile_content_id(
            Some(id),
            &profile.name,
            &profile.source,
            yaml,
            usage.or(profile.usage),
            None,
        )?;
        self.store.save_profile_plugin_binding(id, &binding)?;
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .context("订阅不存在")
    }

    pub async fn refresh_plugin_profile_interactive(
        &mut self,
        id: &str,
    ) -> Result<MobileSubscriptionUpdateOutcome> {
        let (profile, _plugin, binding, yaml, usage) = self
            .run_plugin_refresh_for_profile(id, PluginEvent::Refresh)
            .await?;
        self.store.save_profile_plugin_binding(id, &binding)?;
        let merged_usage = usage.or(profile.usage.clone());
        let conflicts =
            core::config::detect_subscription_group_conflicts(&yaml, &self.settings, id)?;
        if !conflicts.is_empty() {
            return Ok(MobileSubscriptionUpdateOutcome::Conflict(
                PendingMobileSubscriptionConflict {
                    profile_id: profile.id,
                    profile_name: profile.name,
                    source: profile.source,
                    conflicts,
                    download: DownloadedSubscription {
                        raw: yaml,
                        usage: merged_usage,
                        name: None,
                    },
                    age_secret_key: None,
                },
            ));
        }
        self.save_profile_content_id(
            Some(id),
            &profile.name,
            &profile.source,
            yaml,
            merged_usage,
            None,
        )?;
        Ok(MobileSubscriptionUpdateOutcome::Updated)
    }

    pub async fn prepare_before_activate(&mut self, id: &str) -> Result<bool> {
        let Some(profile) = self.profiles.iter().find(|p| p.id == id) else {
            return Ok(false);
        };
        if !profile.is_plugin() {
            return Ok(false);
        }
        let binding = self
            .store
            .load_profile_plugin_binding(id)?
            .context("未找到订阅对应的插件绑定")?;
        let plugin = self.store.load_import_plugin(&binding.plugin_id)?;
        ensure!(
            plugin.is_active(),
            "订阅绑定的导入插件 {} 已禁用或内容已变更，已中止操作以防使用过期配置",
            plugin.manifest.id
        );
        if !plugin.manifest.lifecycle.before_activate {
            return Ok(false);
        }
        self.refresh_plugin_profile(id, PluginEvent::BeforeActivate)
            .await?;
        Ok(true)
    }

    pub async fn prepare_active_before_activate(&mut self) -> Result<Option<String>> {
        let Some(id) = self.settings.active_profile.clone() else {
            return Ok(None);
        };
        if self.prepare_before_activate(&id).await? {
            Ok(Some(id))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_core::import_plugins::reauth_error_message;
    use peko_client_core::subscription::AgeKeyUpdate;
    use serde_json::{Value, json};
    use std::sync::Arc;

    struct Fake;
    impl crate::NativeHost for Fake {
        fn request(&self, _: Value) -> Result<Value> {
            Ok(json!({"ok":true}))
        }
    }

    fn write_test_plugin(dir: &std::path::Path, before_activate: bool) -> std::path::PathBuf {
        let plugin_dir = dir.join("test-plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "example.mobile",
                "name": "Mobile Test Plugin",
                "version": "1.0.0",
                "match": { "schemes": ["mnext"] },
                "lifecycle": { "before_activate": before_activate },
                "input": {
                    "enabled": true,
                    "required": false,
                    "visible_when": { "field": "mode", "equals": "link" }
                },
                "fields": [
                    {
                        "key": "mode",
                        "label": "Mode",
                        "type": "select",
                        "default": "account",
                        "options": [
                            { "value": "account", "label": "Account" },
                            { "value": "link", "label": "Link" }
                        ]
                    },
                    {
                        "key": "panel",
                        "label": "Panel",
                        "type": "text",
                        "required": true,
                        "visible_when": { "field": "mode", "equals": "account" }
                    },
                    {
                        "key": "secret",
                        "label": "Secret",
                        "type": "secret",
                        "required": true,
                        "visible_when": { "field": "mode", "equals": "account" }
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            plugin_dir.join("entry.js"),
            r#"
function resolve(ctx) {
  const rev = ctx.session && typeof ctx.session.rev === "number" ? ctx.session.rev + 1 : 1;
  if (ctx.event === "before_activate" && rev >= 3) {
    return { action: "reauth_required", message: "mobile session expired", clear_session: true };
  }
  if (ctx.event === "reauth" && ctx.fields.secret !== "new-secret") {
    return { action: "reauth_required", message: "invalid secret", clear_session: true };
  }
  const tag = ctx.raw_input ? "link-" + rev : (ctx.fields.secret === "new-secret" ? "renewed-" + rev : "acc-" + rev);
  const yaml = cor.yamlStringify({
    proxies: [{ name: "node-" + tag, type: "socks5", server: "1.1.1.1", port: 1080 + rev }],
    "proxy-groups": [{ name: "Proxy", type: "select", proxies: ["node-" + tag] }],
    rules: ["MATCH,Proxy"]
  });
  return {
    action: "result",
    yaml: yaml,
    name: "Plugin Sub",
    usage: "rev=" + rev,
    session: { rev: rev }
  };
}
"#,
        )
        .unwrap();
        plugin_dir
    }

    #[tokio::test]
    async fn mobile_plugin_lifecycle_redacted_binding_edit_reauth_and_before_activate() {
        let dir = tempfile::tempdir().unwrap();
        let data_root = dir.path().join("client");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut session = Session::open(data_root, Arc::new(Fake)).unwrap();

        let plugin_dir = write_test_plugin(dir.path(), true);
        let installed = session
            .install_import_plugin(&plugin_dir.display().to_string())
            .await
            .unwrap();
        assert_eq!(installed.manifest.id, "example.mobile");
        assert!(installed.is_active());
        assert_eq!(session.list_import_plugins().unwrap().len(), 1);

        let profile = session
            .import_with_plugin(
                "example.mobile",
                None,
                None,
                BTreeMap::from([
                    ("mode".into(), "account".into()),
                    ("panel".into(), "https://panel.example.invalid".into()),
                    ("secret".into(), "old-secret".into()),
                ]),
            )
            .await
            .unwrap();
        assert!(profile.is_plugin());
        assert!(!profile.is_local());
        assert_eq!(profile.source, "plugin://example.mobile");

        // Redacted binding must omit raw secret and session values.
        let view = session
            .profile_plugin_binding(&profile.id)
            .unwrap()
            .unwrap();
        let view_json = serde_json::to_string(&view).unwrap();
        assert!(!view_json.contains("old-secret"));
        assert!(!view_json.contains("rev"));
        assert_eq!(view.saved_secret_keys, vec!["secret"]);
        assert!(view.has_session);
        assert_eq!(
            view.public_fields.get("panel").map(String::as_str),
            Some("https://panel.example.invalid")
        );

        // Metadata rename via edit_profile_with_age and edit_profile_plugin preserves secret.
        session
            .edit_profile_with_age(
                &profile.id,
                "Renamed One",
                &profile.source,
                AgeKeyUpdate::Keep,
            )
            .unwrap();
        assert!(
            session
                .edit_profile_with_age(
                    &profile.id,
                    "Bad Source",
                    "https://example.invalid/yaml",
                    AgeKeyUpdate::Keep,
                )
                .is_err()
        );
        session
            .edit_profile_plugin(EditProfilePluginRequest {
                id: profile.id.clone(),
                name: "Renamed Two".into(),
                raw_input: None,
                clear_raw_input: false,
                fields: BTreeMap::from([
                    ("mode".into(), "account".into()),
                    ("panel".into(), "https://panel2.example.invalid".into()),
                ]),
                clear_secrets: Vec::new(),
                clear_session: false,
                action: None,
            })
            .await
            .unwrap();
        let binding = session
            .store
            .load_profile_plugin_binding(&profile.id)
            .unwrap()
            .unwrap();
        assert_eq!(
            binding.secret_fields.get("secret").map(String::as_str),
            Some("old-secret")
        );

        // Activate, prepare_before_activate updates rev 1 -> 2, then rev 3 triggers reauth_required.
        session.activate(&profile.id).unwrap();
        assert_eq!(
            session.prepare_active_before_activate().await.unwrap(),
            Some(profile.id.clone())
        );
        let refreshed =
            core::config::read_profile(&session.store.profile_path(&profile.id).unwrap()).unwrap();
        assert!(refreshed.contains("node-acc-2"));

        let err = session.prepare_active_before_activate().await.unwrap_err();
        assert_eq!(
            reauth_error_message(&err).as_deref(),
            Some("mobile session expired")
        );
        assert!(
            !session
                .profile_plugin_binding(&profile.id)
                .unwrap()
                .unwrap()
                .has_session
        );

        // Reauth with new secret updates YAML and session.
        session
            .edit_profile_plugin(EditProfilePluginRequest {
                id: profile.id.clone(),
                name: "Renamed Two".into(),
                raw_input: None,
                clear_raw_input: false,
                fields: BTreeMap::from([
                    ("mode".into(), "account".into()),
                    ("panel".into(), "https://panel2.example.invalid".into()),
                    ("secret".into(), "new-secret".into()),
                ]),
                clear_secrets: Vec::new(),
                clear_session: true,
                action: Some(PluginEvent::Reauth),
            })
            .await
            .unwrap();
        let renewed =
            core::config::read_profile(&session.store.profile_path(&profile.id).unwrap()).unwrap();
        assert!(renewed.contains("node-renewed-1"));

        // Scheme auto-match via save_profile_with_age also works cleanly.
        session
            .save_profile_with_age(
                None,
                "Scheme Imported",
                "mnext://install?token=abc",
                None,
                AgeKeyUpdate::Keep,
            )
            .await
            .unwrap();
        let scheme_profile = session
            .profiles
            .iter()
            .find(|p| p.name == "Scheme Imported")
            .unwrap()
            .clone();
        assert!(scheme_profile.is_plugin());

        // Delete removes isolated binding too.
        session.delete(&scheme_profile.id).unwrap();
        assert!(
            session
                .profile_plugin_binding(&scheme_profile.id)
                .unwrap()
                .is_none()
        );

        // Disabling plugin blocks activation refresh.
        session
            .set_import_plugin_enabled("example.mobile", false)
            .unwrap();
        assert!(session.prepare_active_before_activate().await.is_err());
        session.remove_import_plugin("example.mobile").unwrap();
    }
}
