use super::*;
use peko_client_core::import_plugins::{
    FieldType, InstalledPlugin, PluginEvent, PluginManifest, PluginOutcome, PluginRunInput,
    ProfilePluginBinding, ProfilePluginBindingView, ReauthRequiredError, apply_session_update,
    run_plugin, split_fields,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PluginImportReceipt {
    pub profile_id: String,
    pub imported: String,
    pub plugin_id: String,
    pub warnings: Vec<String>,
    pub managed_by_plugin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EditProfilePluginRequest {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub raw_input: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub cleared_secrets: Vec<String>,
    #[serde(default)]
    pub clear_session: bool,
    #[serde(default)]
    pub refresh: bool,
    #[serde(default)]
    pub reauth: bool,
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

fn clean_raw_input(raw_input: Option<String>) -> Option<String> {
    raw_input.and_then(|value| {
        let trimmed = value.trim().to_owned();
        (!trimmed.is_empty()).then_some(trimmed)
    })
}

fn is_complete_form_submission(
    manifest: &PluginManifest,
    fields: &BTreeMap<String, String>,
) -> bool {
    manifest
        .fields
        .iter()
        .all(|field| field.kind != FieldType::Select || fields.contains_key(&field.key))
        && !fields.is_empty()
}

impl Engine {
    pub async fn profile_plugin_binding_view(
        &self,
        profile_id: &str,
    ) -> Result<Option<ProfilePluginBindingView>> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::ProfilePluginBindingShow {
                    profile_id: profile_id.to_owned(),
                })
                .await;
        }
        Ok(self
            .store
            .load_profile_plugin_binding(profile_id)?
            .map(|binding| binding.redacted_view()))
    }

    pub async fn import_with_plugin_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        plugin_id: String,
        name: String,
        raw_input: Option<String>,
        fields: BTreeMap<String, String>,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<PluginImportReceipt> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let receipt: PluginImportReceipt = remote
                .request(ControlCommand::ImportWithPlugin {
                    plugin_id,
                    name,
                    raw_input,
                    fields,
                })
                .await?;
            let mut engine = shared.lock().await;
            engine.apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(receipt);
        }
        let raw_input = clean_raw_input(raw_input);
        let (mut job, plugin, prepared_fields, routes) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            let job = engine.subscription_updates.begin("订阅正在更新，请稍候")?;
            let plugin = engine.store.load_import_plugin(&plugin_id)?;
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
            let routes = crate::network::available_routes(
                engine.running().then_some(engine.settings.download_ports()),
                "https",
            );
            (job, plugin, prepared_fields, routes)
        };
        let outcome = job
            .download(
                run_plugin(
                    &plugin.manifest,
                    &plugin.entry_source,
                    PluginRunInput {
                        event: PluginEvent::Import,
                        raw_input: raw_input.clone(),
                        fields: prepared_fields.clone(),
                        session: None,
                    },
                    &routes,
                ),
                &mut disconnected,
            )
            .await?;

        let pre_download = match &outcome {
            PluginOutcome::SubscriptionUrl { url, .. } => {
                let port = {
                    let engine = shared.lock().await;
                    engine.running().then_some(engine.settings.download_ports())
                };
                Some(
                    job.download(
                        crate::subscription::download(url, port, None),
                        &mut disconnected,
                    )
                    .await
                    .context("插件返回的订阅地址下载失败")?,
                )
            }
            _ => None,
        };

        let mut engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        engine.settings.require_mutable()?;
        engine
            .finish_plugin_import_outcome(
                &plugin,
                name,
                raw_input,
                prepared_fields,
                outcome,
                pre_download,
            )
            .await
    }

    pub async fn import_with_plugin(
        &mut self,
        plugin_id: String,
        name: String,
        raw_input: Option<String>,
        fields: BTreeMap<String, String>,
    ) -> Result<PluginImportReceipt> {
        if let Some(remote) = self.remote.clone() {
            let receipt: PluginImportReceipt = remote
                .request(ControlCommand::ImportWithPlugin {
                    plugin_id,
                    name,
                    raw_input,
                    fields,
                })
                .await?;
            self.apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(receipt);
        }
        self.settings.require_mutable()?;
        let raw_input = clean_raw_input(raw_input);

        let plugin = self.store.load_import_plugin(&plugin_id)?;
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

        let routes = crate::network::available_routes(
            self.running().then_some(self.settings.download_ports()),
            "https",
        );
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

        let pre_download = match &outcome {
            PluginOutcome::SubscriptionUrl { url, .. } => Some(
                crate::subscription::download(
                    url,
                    self.running().then_some(self.settings.download_ports()),
                    None,
                )
                .await
                .context("插件返回的订阅地址下载失败")?,
            ),
            _ => None,
        };

        self.finish_plugin_import_outcome(
            &plugin,
            name,
            raw_input,
            prepared_fields,
            outcome,
            pre_download,
        )
        .await
    }

    async fn finish_plugin_import_outcome(
        &mut self,
        plugin: &InstalledPlugin,
        name: String,
        raw_input: Option<String>,
        fields: BTreeMap<String, String>,
        outcome: PluginOutcome,
        pre_download: Option<DownloadedSubscription>,
    ) -> Result<PluginImportReceipt> {
        match outcome {
            PluginOutcome::Yaml {
                yaml,
                name: suggested,
                usage,
                warnings,
                session,
                ..
            } => {
                let effective_name = if name.trim().is_empty() {
                    suggested
                        .clone()
                        .unwrap_or_else(|| plugin.manifest.name.clone())
                } else {
                    name
                };
                let profile_id = uuid::Uuid::new_v4().to_string();
                let source_label = format!("plugin://{}", plugin.manifest.id);
                let download = DownloadedSubscription {
                    raw: yaml,
                    usage,
                    name: suggested,
                };
                self.import_content(
                    effective_name.clone(),
                    source_label,
                    Some(profile_id.clone()),
                    download,
                    None,
                )
                .await?;

                let (public_fields, secret_fields) = split_fields(&plugin.manifest, &fields);
                let next_session = apply_session_update(None, session);
                let binding = ProfilePluginBinding {
                    plugin_id: plugin.manifest.id.clone(),
                    raw_input,
                    public_fields,
                    secret_fields,
                    session: next_session,
                };
                self.store
                    .save_profile_plugin_binding(&profile_id, &binding)?;

                Ok(PluginImportReceipt {
                    profile_id,
                    imported: effective_name,
                    plugin_id: plugin.manifest.id.clone(),
                    warnings,
                    managed_by_plugin: true,
                })
            }
            PluginOutcome::SubscriptionUrl {
                url,
                name: suggested,
                warnings,
                ..
            } => {
                let effective_name = if name.trim().is_empty() {
                    suggested.unwrap_or_default()
                } else {
                    name
                };
                let download = match pre_download {
                    Some(download) => download,
                    None => crate::subscription::download(
                        &url,
                        self.running().then_some(self.settings.download_ports()),
                        None,
                    )
                    .await
                    .context("插件返回的订阅地址下载失败")?,
                };
                let profile_id = uuid::Uuid::new_v4().to_string();
                let imported = self
                    .import_content(
                        effective_name.clone(),
                        url.to_string(),
                        Some(profile_id.clone()),
                        download,
                        None,
                    )
                    .await?
                    .unwrap_or_else(|| {
                        if effective_name.trim().is_empty() {
                            UNNAMED_NAME.to_owned()
                        } else {
                            effective_name
                        }
                    });
                Ok(PluginImportReceipt {
                    profile_id,
                    imported,
                    plugin_id: plugin.manifest.id.clone(),
                    warnings,
                    managed_by_plugin: false,
                })
            }
            PluginOutcome::ReauthRequired { message, .. } => {
                Err(anyhow::Error::new(ReauthRequiredError {
                    plugin_id: plugin.manifest.id.clone(),
                    plugin_name: plugin.manifest.name.clone(),
                    profile_id: None,
                    message,
                }))
            }
        }
    }

    pub async fn edit_profile_plugin_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        request: EditProfilePluginRequest,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<PluginImportReceipt> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let receipt: PluginImportReceipt = remote
                .request(ControlCommand::EditProfilePlugin {
                    id: request.id,
                    name: request.name,
                    raw_input: request.raw_input,
                    fields: request.fields,
                    cleared_secrets: request.cleared_secrets,
                    clear_session: request.clear_session,
                    refresh: request.refresh,
                    reauth: request.reauth,
                })
                .await?;
            let mut engine = shared.lock().await;
            engine.apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(receipt);
        }

        let trimmed_name = request.name.trim().to_owned();
        ensure!(!trimmed_name.is_empty(), "配置名称不能为空");

        enum EditPlan {
            MetadataOnly {
                profile_id: String,
                name: String,
                plugin_id: String,
                next_binding: ProfilePluginBinding,
            },
            Refresh {
                job: downloads::UpdateJob,
                pending: peko_client_core::subscription::schedule::PendingUpdate,
                plugin: Box<InstalledPlugin>,
                next_binding: ProfilePluginBinding,
                routes: Vec<peko_client_core::network::Route>,
                event: PluginEvent,
            },
        }

        let plan = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            engine.require_unprotected_profile(&request.id)?;
            let profile = engine
                .profiles
                .iter()
                .find(|profile| profile.id == request.id)
                .context("订阅不存在")?
                .clone();
            ensure!(!profile.is_default(), "默认直连配置不能编辑");
            ensure!(profile.is_plugin(), "当前订阅不是插件订阅");
            let binding = engine
                .store
                .load_profile_plugin_binding(&request.id)?
                .context("未找到订阅对应的插件绑定")?;
            let plugin = engine.store.load_import_plugin(&binding.plugin_id)?;
            let next_binding = build_edited_binding(
                &plugin.manifest,
                &binding,
                request.raw_input.clone(),
                &request.fields,
                &request.cleared_secrets,
                request.clear_session,
            );
            if !request.refresh {
                if plugin.is_active()
                    && is_complete_form_submission(&plugin.manifest, &request.fields)
                {
                    let saved_keys: BTreeSet<String> =
                        next_binding.secret_fields.keys().cloned().collect();
                    plugin.manifest.validate_submission(
                        next_binding.raw_input.as_deref(),
                        &next_binding.public_fields,
                        &saved_keys,
                    )?;
                }
                EditPlan::MetadataOnly {
                    profile_id: request.id.clone(),
                    name: trimmed_name.clone(),
                    plugin_id: plugin.manifest.id.clone(),
                    next_binding,
                }
            } else {
                ensure!(
                    plugin.is_active(),
                    "导入插件 {} 未启用或尚未批准，请先在插件管理中启用后再使用",
                    plugin.manifest.id
                );
                let saved_keys: BTreeSet<String> =
                    next_binding.secret_fields.keys().cloned().collect();
                let validation_fields =
                    if is_complete_form_submission(&plugin.manifest, &request.fields) {
                        next_binding.public_fields.clone()
                    } else {
                        next_binding.merged_fields()
                    };
                if is_complete_form_submission(&plugin.manifest, &request.fields) {
                    plugin.manifest.validate_submission(
                        next_binding.raw_input.as_deref(),
                        &validation_fields,
                        &saved_keys,
                    )?;
                }
                let job = engine.subscription_updates.begin("订阅正在更新，请稍候")?;
                let pending = peko_client_core::subscription::schedule::PendingUpdate::capture(
                    profile,
                    &engine.store,
                )?;
                let routes = crate::network::available_routes(
                    engine.running().then_some(engine.settings.download_ports()),
                    "https",
                );
                EditPlan::Refresh {
                    job,
                    pending,
                    plugin: Box::new(plugin),
                    next_binding,
                    routes,
                    event: if request.reauth {
                        PluginEvent::Reauth
                    } else {
                        PluginEvent::Refresh
                    },
                }
            }
        };

        match plan {
            EditPlan::MetadataOnly {
                profile_id,
                name,
                plugin_id,
                next_binding,
            } => {
                let mut engine = shared.lock().await;
                engine.commit_plugin_binding_metadata(&profile_id, &name, &plugin_id, &next_binding)
            }
            EditPlan::Refresh {
                mut job,
                pending,
                plugin,
                mut next_binding,
                routes,
                event,
            } => {
                let run_fields =
                    filter_runtime_fields(&plugin.manifest, next_binding.merged_fields());
                let outcome = job
                    .download(
                        run_plugin(
                            &plugin.manifest,
                            &plugin.entry_source,
                            PluginRunInput {
                                event,
                                raw_input: next_binding.raw_input.clone(),
                                fields: run_fields,
                                session: next_binding.session.clone(),
                            },
                            &routes,
                        ),
                        &mut disconnected,
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "插件 {} 获取最新配置失败，已保留原配置与凭据",
                            plugin.manifest.name
                        )
                    })?;

                match outcome {
                    PluginOutcome::Yaml {
                        yaml,
                        usage,
                        warnings,
                        session,
                        ..
                    } => {
                        let mut engine = shared.lock().await;
                        job.ensure_current(&disconnected)?;
                        ensure!(
                            pending.is_unchanged(
                                &engine.settings,
                                &engine.profiles,
                                &engine.store
                            )?,
                            "订阅在更新期间已改变，已保留现有配置"
                        );
                        engine.settings.require_mutable()?;
                        next_binding.session = apply_session_update(next_binding.session, session);
                        let reload = engine.settings.active_profile.as_deref() == Some(&request.id);
                        engine
                            .commit_plugin_refresh_yaml(
                                &request.id,
                                Some(&trimmed_name),
                                &plugin,
                                &next_binding,
                                yaml,
                                usage,
                                warnings.clone(),
                                reload,
                            )
                            .await?;
                        Ok(PluginImportReceipt {
                            profile_id: request.id,
                            imported: trimmed_name,
                            plugin_id: plugin.manifest.id,
                            warnings,
                            managed_by_plugin: true,
                        })
                    }
                    PluginOutcome::SubscriptionUrl { .. } => {
                        bail!(
                            "插件在刷新或重新认证阶段必须返回标准 YAML，不能返回 subscription_url"
                        )
                    }
                    PluginOutcome::ReauthRequired {
                        message,
                        clear_session,
                        ..
                    } => {
                        if clear_session {
                            let engine = shared.lock().await;
                            if let Ok(Some(mut current)) =
                                engine.store.load_profile_plugin_binding(&request.id)
                            {
                                current.session = None;
                                let _ = engine
                                    .store
                                    .save_profile_plugin_binding(&request.id, &current);
                            }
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
        }
    }

    pub async fn edit_profile_plugin(
        &mut self,
        request: EditProfilePluginRequest,
    ) -> Result<PluginImportReceipt> {
        if let Some(remote) = self.remote.clone() {
            let receipt: PluginImportReceipt = remote
                .request(ControlCommand::EditProfilePlugin {
                    id: request.id,
                    name: request.name,
                    raw_input: request.raw_input,
                    fields: request.fields,
                    cleared_secrets: request.cleared_secrets,
                    clear_session: request.clear_session,
                    refresh: request.refresh,
                    reauth: request.reauth,
                })
                .await?;
            self.apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(receipt);
        }
        self.settings.require_mutable()?;
        self.require_unprotected_profile(&request.id)?;
        let trimmed_name = request.name.trim().to_owned();
        ensure!(!trimmed_name.is_empty(), "配置名称不能为空");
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
            request.raw_input.clone(),
            &request.fields,
            &request.cleared_secrets,
            request.clear_session,
        );
        if !request.refresh {
            if plugin.is_active() && is_complete_form_submission(&plugin.manifest, &request.fields)
            {
                let saved_keys: BTreeSet<String> =
                    next_binding.secret_fields.keys().cloned().collect();
                plugin.manifest.validate_submission(
                    next_binding.raw_input.as_deref(),
                    &next_binding.public_fields,
                    &saved_keys,
                )?;
            }
            return self.commit_plugin_binding_metadata(
                &request.id,
                &trimmed_name,
                &plugin.manifest.id,
                &next_binding,
            );
        }
        ensure!(
            plugin.is_active(),
            "导入插件 {} 未启用或尚未批准，请先在插件管理中启用后再使用",
            plugin.manifest.id
        );
        if is_complete_form_submission(&plugin.manifest, &request.fields) {
            let saved_keys: BTreeSet<String> = next_binding.secret_fields.keys().cloned().collect();
            plugin.manifest.validate_submission(
                next_binding.raw_input.as_deref(),
                &next_binding.public_fields,
                &saved_keys,
            )?;
        }
        let routes = crate::network::available_routes(
            self.running().then_some(self.settings.download_ports()),
            "https",
        );
        let run_fields = filter_runtime_fields(&plugin.manifest, next_binding.merged_fields());
        let outcome = run_plugin(
            &plugin.manifest,
            &plugin.entry_source,
            PluginRunInput {
                event: if request.reauth {
                    PluginEvent::Reauth
                } else {
                    PluginEvent::Refresh
                },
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
                warnings,
                session,
                ..
            } => {
                next_binding.session = apply_session_update(next_binding.session, session);
                let reload = self.settings.active_profile.as_deref() == Some(&request.id);
                self.commit_plugin_refresh_yaml(
                    &request.id,
                    Some(&trimmed_name),
                    &plugin,
                    &next_binding,
                    yaml,
                    usage,
                    warnings.clone(),
                    reload,
                )
                .await?;
                Ok(PluginImportReceipt {
                    profile_id: request.id,
                    imported: trimmed_name,
                    plugin_id: plugin.manifest.id,
                    warnings,
                    managed_by_plugin: true,
                })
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

    fn commit_plugin_binding_metadata(
        &mut self,
        id: &str,
        name: &str,
        plugin_id: &str,
        binding: &ProfilePluginBinding,
    ) -> Result<PluginImportReceipt> {
        self.settings.require_mutable()?;
        self.require_unprotected_profile(id)?;
        let mut profiles = self.profiles.clone();
        let profile = profiles
            .iter_mut()
            .find(|p| p.id == id)
            .context("订阅已不存在")?;
        ensure!(!profile.is_default(), "默认直连配置不能编辑");
        profile.name = name.to_owned();
        self.store.save_profile_plugin_binding(id, binding)?;
        self.store.save_profiles(&profiles)?;
        self.profiles = profiles;
        self.subscription_failure = None;
        self.invalidate_views();
        Ok(PluginImportReceipt {
            profile_id: id.to_owned(),
            imported: name.to_owned(),
            plugin_id: plugin_id.to_owned(),
            warnings: Vec::new(),
            managed_by_plugin: true,
        })
    }

    pub(super) async fn refresh_plugin_profile_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        id: &str,
        event: PluginEvent,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<String>> {
        let (mut job, pending, plugin, mut binding, routes) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            let Some(binding) = engine.store.load_profile_plugin_binding(id)? else {
                return Ok(None);
            };
            let plugin = engine.store.load_import_plugin(&binding.plugin_id)?;
            if event == PluginEvent::BeforeActivate && !plugin.manifest.lifecycle.before_activate {
                return Ok(None);
            }
            ensure!(
                plugin.is_active(),
                "订阅绑定的导入插件 {} 已禁用或内容已变更，已中止操作以防使用过期配置",
                plugin.manifest.id
            );
            let job = engine.subscription_updates.begin("订阅正在更新，请稍候")?;
            let profile = engine
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .context("订阅不存在")?
                .clone();
            let pending = peko_client_core::subscription::schedule::PendingUpdate::capture(
                profile,
                &engine.store,
            )?;
            let routes = crate::network::available_routes(
                engine.running().then_some(engine.settings.download_ports()),
                "https",
            );
            (job, pending, plugin, binding, routes)
        };

        let run_fields = filter_runtime_fields(&plugin.manifest, binding.merged_fields());
        let outcome = job
            .download(
                run_plugin(
                    &plugin.manifest,
                    &plugin.entry_source,
                    PluginRunInput {
                        event,
                        raw_input: binding.raw_input.clone(),
                        fields: run_fields,
                        session: binding.session.clone(),
                    },
                    &routes,
                ),
                &mut disconnected,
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
                warnings,
                session,
                ..
            } => {
                let mut engine = shared.lock().await;
                job.ensure_current(&disconnected)?;
                ensure!(
                    pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                    "订阅在下载期间已改变，已保留现有配置"
                );
                binding.session = apply_session_update(binding.session, session);
                let reload = engine.settings.active_profile.as_deref() == Some(id);
                engine
                    .commit_plugin_refresh_yaml(
                        id, None, &plugin, &binding, yaml, usage, warnings, reload,
                    )
                    .await
                    .map(Some)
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
                    let engine = shared.lock().await;
                    binding.session = None;
                    let _ = engine.store.save_profile_plugin_binding(id, &binding);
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

    /// Execute the bound import plugin for `before_activate` or `refresh` events.
    /// Always fetches a fresh YAML when triggered and aborts activation on failure
    /// so stale credentials are never reused silently.
    pub(super) async fn refresh_plugin_profile(
        &mut self,
        id: &str,
        event: PluginEvent,
    ) -> Result<Option<String>> {
        let Some(mut binding) = self.store.load_profile_plugin_binding(id)? else {
            return Ok(None);
        };
        let plugin = self.store.load_import_plugin(&binding.plugin_id)?;
        if event == PluginEvent::BeforeActivate && !plugin.manifest.lifecycle.before_activate {
            return Ok(None);
        }
        ensure!(
            plugin.is_active(),
            "订阅绑定的导入插件 {} 已禁用或内容已变更，已中止操作以防使用过期配置",
            plugin.manifest.id
        );

        let routes = crate::network::available_routes(
            self.running().then_some(self.settings.download_ports()),
            "https",
        );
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
                warnings,
                session,
                ..
            } => {
                binding.session = apply_session_update(binding.session, session);
                self.commit_plugin_refresh_yaml(
                    id, None, &plugin, &binding, yaml, usage, warnings, false,
                )
                .await
                .map(Some)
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

    #[allow(clippy::too_many_arguments)]
    async fn commit_plugin_refresh_yaml(
        &mut self,
        id: &str,
        rename_to: Option<&str>,
        plugin: &InstalledPlugin,
        binding: &ProfilePluginBinding,
        yaml: String,
        usage: Option<String>,
        warnings: Vec<String>,
        reload_if_active: bool,
    ) -> Result<String> {
        let mut settings = self.settings.clone();
        self.refresh_profile_extension(id, &yaml, &mut settings)
            .await?;
        let payload = self.profile_payload(&yaml, &settings, id)?;

        self.store.save_profile_plugin_binding(id, binding)?;

        let path = self.store.profile_path(id)?;
        let mut profiles = self.profiles.clone();
        if let Some(profile) = profiles.iter_mut().find(|p| p.id == id) {
            if let Some(next_name) = rename_to {
                profile.name = next_name.to_owned();
            }
            profile.updated = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            if usage.is_some() {
                profile.usage = usage;
            }
        }
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(&path, yaml.as_bytes())?;
        transaction.stage(
            &self.store.root.join("profiles.json"),
            &encode_profiles(&profiles)?,
        )?;
        let ext_changed = settings.profile_extensions != self.settings.profile_extensions;
        if ext_changed {
            transaction.stage(
                &self.store.root.join("settings.json"),
                &serde_json::to_vec_pretty(&settings)?,
            )?;
        }
        if reload_if_active && self.settings.active_profile.as_deref() == Some(id) {
            if settings.profile_extensions.contains_key(id) {
                self.commit_profile_extension(transaction, &payload, Some(id), None)
                    .await?;
            } else {
                self.commit_profile(transaction, &payload, Some(id)).await?;
            }
        } else {
            transaction.prepare()?;
            transaction.commit()?;
        }
        self.profiles = profiles;
        if ext_changed {
            self.settings = settings;
        }
        self.subscription_failure = None;
        self.invalidate_views();

        for warning in warnings {
            append(
                &self.logs,
                format!("[导入插件:{}] {warning}", plugin.manifest.id),
            );
        }
        append(
            &self.logs,
            format!("[客户端] 已通过插件 {} 获取最新配置", plugin.manifest.name),
        );
        Ok(yaml)
    }
}

fn build_edited_binding(
    manifest: &PluginManifest,
    existing: &ProfilePluginBinding,
    raw_input: Option<String>,
    fields: &BTreeMap<String, String>,
    cleared_secrets: &[String],
    clear_session: bool,
) -> ProfilePluginBinding {
    if is_complete_form_submission(manifest, fields) {
        let filtered = manifest.filter_visible_fields(fields);
        let next_raw = match raw_input {
            Some(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
            Some(_) => None,
            None => existing.raw_input.clone(),
        };
        let mut edited = existing.apply_edit(
            manifest,
            next_raw,
            &filtered,
            cleared_secrets,
            clear_session,
        );
        // Prune secrets belonging to fields hidden in the active mode so stale mode credentials never leak.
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
        let next_raw = match raw_input {
            Some(text) if text.trim().is_empty() => None,
            Some(text) => Some(text.trim().to_owned()),
            None => existing.raw_input.clone(),
        };
        let mut merged_fields = existing.public_fields.clone();
        for (key, value) in fields {
            merged_fields.insert(key.clone(), value.clone());
        }
        existing.apply_edit(
            manifest,
            next_raw,
            &merged_fields,
            cleared_secrets,
            clear_session,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn before_activate_fetches_fresh_yaml_and_blocks_on_reauth() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("data"),
        };
        std::fs::create_dir_all(store.root.join("profiles")).unwrap();
        let mut engine = test_support::fixture(store);

        let src = dir.path().join("nextin-plugin");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "example.nextin-session",
                "name": "Nextin Session",
                "version": "1.0.0",
                "lifecycle": { "before_activate": true },
                "fields": [
                    { "key": "token", "label": "Token", "type": "secret", "required": true }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            src.join("entry.js"),
            r#"
function resolve(ctx) {
  const rev = ctx.session && typeof ctx.session.rev === "number" ? ctx.session.rev + 1 : 1;
  if (ctx.event === "before_activate" && rev >= 3) {
    return { action: "reauth_required", message: "token expired", clear_session: true };
  }
  const yaml = cor.yamlStringify({
    proxies: [{ name: "node-rev-" + rev, type: "socks5", server: "1.1.1.1", port: 1080 + rev }],
    "proxy-groups": [{ name: "Proxy", type: "select", proxies: ["node-rev-" + rev] }],
    rules: ["MATCH,Proxy"]
  });
  return {
    action: "result",
    yaml: yaml,
    name: "Nextin Sub",
    session: { rev: rev, token_seen: ctx.fields.token || "" }
  };
}
"#,
        )
        .unwrap();

        engine.store.install_import_plugin(&src).unwrap();
        engine
            .store
            .approve_import_plugin("example.nextin-session")
            .unwrap();

        // Seed an already-imported profile and its isolated plugin binding (rev 1).
        let id = uuid::Uuid::new_v4().to_string();
        let initial_yaml = "proxies:\n  - name: node-rev-1\n    type: socks5\n    server: 1.1.1.1\n    port: 1081\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [node-rev-1]\nrules:\n  - MATCH,Proxy\n";
        std::fs::write(engine.store.profile_path(&id).unwrap(), initial_yaml).unwrap();
        engine.profiles.push(Profile {
            id: id.clone(),
            name: "Nextin Sub".into(),
            source: "plugin://example.nextin-session".into(),
            updated: 0,
            usage: None,
            builtin: false,
            age_secret_key: None,
        });
        engine
            .store
            .save_profile_plugin_binding(
                &id,
                &ProfilePluginBinding {
                    plugin_id: "example.nextin-session".into(),
                    raw_input: None,
                    public_fields: BTreeMap::new(),
                    secret_fields: BTreeMap::from([("token".into(), "secret-abc".into())]),
                    session: Some(json!({ "rev": 1 })),
                },
            )
            .unwrap();

        // 1. BeforeActivate fetches fresh rev 2 YAML and persists rotated session.
        let fresh = engine
            .refresh_plugin_profile(&id, PluginEvent::BeforeActivate)
            .await
            .unwrap()
            .expect("before_activate must produce fresh yaml");
        assert!(fresh.contains("node-rev-2"));
        let on_disk = read_profile(&engine.store.profile_path(&id).unwrap()).unwrap();
        assert!(on_disk.contains("node-rev-2"));
        assert!(!on_disk.contains("node-rev-1"));
        let binding = engine
            .store
            .load_profile_plugin_binding(&id)
            .unwrap()
            .unwrap();
        assert_eq!(
            binding.session,
            Some(json!({ "rev": 2, "token_seen": "secret-abc" }))
        );

        // 2. Next activation hits `reauth_required`, blocking activation and clearing session.
        let err = engine
            .refresh_plugin_profile(&id, PluginEvent::BeforeActivate)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("需要重新认证"));
        let binding = engine
            .store
            .load_profile_plugin_binding(&id)
            .unwrap()
            .unwrap();
        assert!(binding.session.is_none());
    }

    #[tokio::test]
    async fn shared_import_redacted_view_and_edit_reauth_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("data"),
        };
        std::fs::create_dir_all(store.root.join("profiles")).unwrap();
        let mut engine = test_support::fixture(store);
        engine.test_desktop = Some(test_support::DesktopController {
            qualified: true,
            running: Some(false),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: None,
        });

        let src = dir.path().join("v2-plugin");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "example.v2-edit",
                "name": "V2 Edit",
                "version": "2.0.0",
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
                        "key": "endpoint",
                        "label": "Endpoint",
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
            src.join("entry.js"),
            r#"
function resolve(ctx) {
  if (ctx.event === "refresh") {
    return { action: "reauth_required", message: "need reauth", clear_session: true };
  }
  if (ctx.event === "reauth" && ctx.fields.secret !== "new-secret") {
    return { action: "reauth_required", message: "wrong new secret", clear_session: true };
  }
  const tag = ctx.fields.secret === "new-secret" ? "renewed" : "initial";
  const yaml = cor.yamlStringify({
    proxies: [{ name: "node-" + tag, type: "socks5", server: "1.1.1.1", port: 1080 }],
    "proxy-groups": [{ name: "Proxy", type: "select", proxies: ["node-" + tag] }],
    rules: ["MATCH,Proxy"]
  });
  return {
    action: "result",
    yaml: yaml,
    name: "V2 Profile",
    session: { tag: tag }
  };
}
"#,
        )
        .unwrap();

        engine.store.install_import_plugin(&src).unwrap();
        engine
            .store
            .approve_import_plugin("example.v2-edit")
            .unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(engine));

        let receipt = Engine::import_with_plugin_shared(
            &shared,
            "example.v2-edit".into(),
            "".into(),
            None,
            BTreeMap::from([
                ("mode".into(), "account".into()),
                ("endpoint".into(), "https://panel.invalid".into()),
                ("secret".into(), "old-secret".into()),
            ]),
            None,
        )
        .await
        .unwrap();
        assert!(receipt.managed_by_plugin);
        assert_eq!(receipt.imported, "V2 Profile");

        let view = shared
            .lock()
            .await
            .profile_plugin_binding_view(&receipt.profile_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            view.public_fields.get("endpoint").map(String::as_str),
            Some("https://panel.invalid")
        );
        assert_eq!(view.saved_secret_keys, vec!["secret"]);
        assert!(view.has_session);
        assert!(!serde_json::to_string(&view).unwrap().contains("old-secret"));

        // Metadata-only rename preserves existing secret when secret input is empty.
        Engine::edit_profile_plugin_shared(
            &shared,
            EditProfilePluginRequest {
                id: receipt.profile_id.clone(),
                name: "Renamed Profile".into(),
                raw_input: None,
                fields: BTreeMap::from([
                    ("mode".into(), "account".into()),
                    ("endpoint".into(), "https://panel2.invalid".into()),
                ]),
                cleared_secrets: Vec::new(),
                clear_session: false,
                refresh: false,
                reauth: false,
            },
            None,
        )
        .await
        .unwrap();
        {
            let engine = shared.lock().await;
            let binding = engine
                .store
                .load_profile_plugin_binding(&receipt.profile_id)
                .unwrap()
                .unwrap();
            assert_eq!(
                binding.secret_fields.get("secret").map(String::as_str),
                Some("old-secret")
            );
            assert_eq!(
                binding.public_fields.get("endpoint").map(String::as_str),
                Some("https://panel2.invalid")
            );
            assert_eq!(
                engine
                    .profiles
                    .iter()
                    .find(|p| p.id == receipt.profile_id)
                    .unwrap()
                    .name,
                "Renamed Profile"
            );
        }

        // Refresh returns ReauthRequiredError cleanly.
        let refresh_err = Engine::refresh_plugin_profile_shared(
            &shared,
            &receipt.profile_id,
            PluginEvent::Refresh,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            peko_client_core::import_plugins::reauth_error_message(&refresh_err).as_deref(),
            Some("need reauth")
        );

        // Reauth with new secret triggers PluginEvent::Reauth and updates YAML + session.
        Engine::edit_profile_plugin_shared(
            &shared,
            EditProfilePluginRequest {
                id: receipt.profile_id.clone(),
                name: "Renamed Profile".into(),
                raw_input: None,
                fields: BTreeMap::from([
                    ("mode".into(), "account".into()),
                    ("endpoint".into(), "https://panel2.invalid".into()),
                    ("secret".into(), "new-secret".into()),
                ]),
                cleared_secrets: Vec::new(),
                clear_session: true,
                refresh: true,
                reauth: true,
            },
            None,
        )
        .await
        .unwrap();
        let engine = shared.lock().await;
        let yaml = read_profile(&engine.store.profile_path(&receipt.profile_id).unwrap()).unwrap();
        assert!(yaml.contains("node-renewed"));
        let binding = engine
            .store
            .load_profile_plugin_binding(&receipt.profile_id)
            .unwrap()
            .unwrap();
        assert_eq!(binding.session, Some(json!({ "tag": "renewed" })));
    }
}
