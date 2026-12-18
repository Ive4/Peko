use super::*;
use crate::config::rule_set_presets::{
    DUSTINWIN_RULESET_RELEASE_API, PresetTargetRole, ReleaseAssetInfo, asset_name, asset_url,
    download_verified_asset, dustinwin_asset_for_set, fetch_release_assets, find_preset,
    find_scheme, parse_sha256_digest, preset_tag, sha256_bytes,
};
use crate::config::rule_sets::*;
use crate::config::{
    FakeIpFilterPreset, fake_ip_preset_dir, fake_ip_preset_path, fake_ip_preset_sha256_path,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn parse_payload(raw: &str, managed: bool) -> Result<yaml_serde::Value> {
    if managed {
        parse_managed_yaml(raw)
    } else {
        Ok(yaml_serde::from_str(raw)?)
    }
}

pub(super) fn emit_payload(value: &yaml_serde::Value, managed: bool) -> Result<String> {
    if managed {
        emit_managed_payload(value.as_mapping().context("无效运行配置")?)
    } else {
        Ok(yaml_serde::to_string(value)?)
    }
}

fn missing_in_available(available: &Catalog, desired: &Catalog, profile: &str) -> bool {
    desired.view(profile).bindings.iter().any(|binding| {
        !desired.find(binding.set_id).is_ok_and(|set| {
            available
                .find(set.id)
                .is_ok_and(|cached| cached.snapshot_path() == set.snapshot_path())
        })
    })
}

fn compile_catalog_payload(
    store: &Store,
    profiles: &[Profile],
    settings: &Settings,
    ingress: RuleIngress,
    profile_id: &str,
    catalog: &Catalog,
) -> Result<super::ProfilePayload> {
    let profile = profiles
        .iter()
        .find(|p| p.id == profile_id)
        .context("订阅不存在")?;
    let builtin = profile.is_default();
    let raw = read_profile(&store.profile_path(profile_id)?)?;
    let source = store.profile_extension_source(profile_id, &raw, settings)?;
    let overrides =
        overrides::GlobalOverride::applied(store, settings.global_override_enabled, builtin)?;
    let (ordinary, pinned_len, global_site_len) = Engine::compiled_profile_payload_segments(
        store,
        &source,
        settings,
        profile_id,
        builtin,
        overrides.as_ref(),
        catalog,
        Some(profiles),
    )?;
    super::ProfilePayload::compile_with_segments(
        store,
        Some(profiles),
        &source,
        ordinary,
        pinned_len,
        global_site_len,
        settings,
        profile_id,
        ingress,
    )
}

fn retire_snapshot_with(
    store: &Store,
    available_private: Option<&Catalog>,
    logs: &LogBuffer,
    set: &RuleSet,
) {
    if available_private.is_some_and(|available| {
        available
            .find(set.id)
            .is_ok_and(|old| old.snapshot_path() == set.snapshot_path())
    }) {
        return;
    }
    let runtime = store.runtime();
    // Never unlink an unexpected file or a redirected path.
    if set.snapshot_bytes(&runtime).is_ok()
        && std::fs::remove_file(runtime.join(set.snapshot_path())).is_err()
    {
        append(logs, "[客户端] 未能清理旧规则集快照");
    }
}

fn cleanup_orphaned_snapshot(
    store: &Store,
    previous: &Catalog,
    available_private: Option<&Catalog>,
    logs: &LogBuffer,
    set: &RuleSet,
    error: Option<&anyhow::Error>,
) {
    // An unsuccessful runtime restore can still be serving the new path even when disk rolled back.
    let critical = error.is_some_and(|err| {
        err.downcast_ref::<Recovery>()
            .is_some_and(|recovery| recovery.critical())
    });
    if !previous
        .find(set.id)
        .is_ok_and(|old| old.snapshot_path() == set.snapshot_path())
        && !critical
        && matches!(crate::profile_transaction::pending(&store.root), Ok(false))
        && Catalog::load(&store.root).is_ok_and(|saved| {
            !saved
                .sets
                .iter()
                .any(|old| old.snapshot_path() == set.snapshot_path())
        })
    {
        retire_snapshot_with(store, available_private, logs, set);
    }
}

struct RuleSetPrepInput {
    store: Store,
    profiles: Vec<Profile>,
    settings: Settings,
    available_private: Option<Catalog>,
    effective_catalog: Catalog,
    running: bool,
    ingress: RuleIngress,
    validation: super::ValidationContext,
    previous: Catalog,
}

struct PreparedRuleSetCommit {
    previous: Catalog,
    next: Catalog,
    set: RuleSet,
    refs: Vec<String>,
    ref_payloads: BTreeMap<String, super::ProfilePayload>,
    prevalidated: BTreeSet<String>,
    next_catalog_json: Vec<u8>,
    created: bool,
    prep_input: RuleSetPrepInput,
}

async fn prepare_rule_set_commit(
    prep: RuleSetPrepInput,
    draft: RuleSetImport,
    bytes: Vec<u8>,
    expected: u64,
) -> Result<PreparedRuleSetCommit> {
    let store = prep.store.clone();
    let profiles = prep.profiles.clone();
    let settings = prep.settings.clone();
    let effective_catalog = prep.effective_catalog.clone();
    let previous = prep.previous.clone();
    let running = prep.running;
    let ingress = prep.ingress;
    let available_private = prep.available_private.clone();
    let logs = prep.validation.logs.clone();

    let (next, set, refs, ref_payloads, probe, next_catalog_json, created) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let set = previous.candidate(&draft, &bytes, expected)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let mut next = previous.clone();
            next.select(set.clone(), now)?;
            let refs: Vec<String> = next
                .references(set.id)
                .into_iter()
                .map(str::to_owned)
                .collect();
            let ref_set: BTreeSet<&str> = refs.iter().map(String::as_str).collect();
            std::fs::create_dir_all(cache_directory(&store.runtime())?)?;
            let mut ref_payloads = BTreeMap::new();
            for profile in &profiles {
                let payload = compile_catalog_payload(
                    &store,
                    &profiles,
                    &settings,
                    ingress,
                    &profile.id,
                    &next,
                )?;
                if ref_set.contains(profile.id.as_str()) {
                    ref_payloads.insert(profile.id.clone(), payload);
                }
            }
            if running {
                let raw = read_runtime_config(&store.runtime().join("config.yaml"))?;
                let config = parse_managed_yaml(&raw)?;
                let owners = if effective_catalog.sets.is_empty() {
                    &next
                } else {
                    &effective_catalog
                };
                owners.protect_paths(
                    config.as_mapping().context("Invalid live mapping")?,
                    &store.runtime(),
                    settings.active_profile.as_deref().unwrap_or_default(),
                )?;
            }
            // Strict isolated profile makes the core load a provider even before its first user binding.
            let mut probe = yaml_serde::Mapping::new();
            probe.insert("strict".into(), true.into());
            inject_rule_sets(
                &mut probe,
                RuleSetView {
                    sets: std::slice::from_ref(&set),
                    bindings: &[Binding {
                        set_id: set.id,
                        target: "DIRECT".into(),
                    }],
                },
            )?;
            let probe = serialize_managed_yaml(&probe)?;
            let next_catalog_json = serde_json::to_vec_pretty(&next)?;
            let created = set.install_snapshot(&store.runtime(), &bytes)?;
            Ok((
                next,
                set,
                refs,
                ref_payloads,
                probe,
                next_catalog_json,
                created,
            ))
        })
        .await??;

    let validation_result = async {
        prep.validation
            .validate_candidate(&probe, &prep.store.runtime(), true)
            .await?;
        let mut prevalidated = BTreeSet::new();
        for (profile, payload) in &ref_payloads {
            let selected = prep.settings.active_profile.as_deref() == Some(profile.as_str());
            let defer = selected
                && prep
                    .available_private
                    .as_ref()
                    .is_some_and(|avail| missing_in_available(avail, &next, profile));
            if !selected || defer || !prep.running {
                prep.validation
                    .validate_candidate(&payload.ordinary, &prep.store.runtime(), true)
                    .await?;
                super::desktop_application::validate_staged_application_rules_with(
                    payload,
                    &prep.validation,
                    &prep.store.runtime(),
                    true,
                )
                .await?;
                prevalidated.insert(profile.clone());
            }
        }
        Ok::<_, anyhow::Error>(prevalidated)
    }
    .await;

    let prevalidated = match validation_result {
        Ok(prevalidated) => prevalidated,
        Err(error) => {
            if created {
                let store = prep.store.clone();
                let previous = prep.previous.clone();
                let set = set.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    cleanup_orphaned_snapshot(
                        &store,
                        &previous,
                        available_private.as_ref(),
                        &logs,
                        &set,
                        None,
                    );
                })
                .await;
            }
            return Err(error);
        }
    };

    Ok(PreparedRuleSetCommit {
        previous: prep.previous.clone(),
        next,
        set,
        refs,
        ref_payloads,
        prevalidated,
        next_catalog_json,
        created,
        prep_input: prep,
    })
}

pub(super) struct PrivateRuleSets {
    available: Catalog,
    deferred: Option<(String, Catalog)>,
}

impl PrivateRuleSets {
    pub(super) fn capture(store: &Store) -> Result<Self> {
        let mut available = Catalog::load(&store.root)?;
        available
            .sets
            .retain(|set| set.snapshot_bytes(&store.runtime()).is_ok());
        Ok(Self {
            available,
            deferred: None,
        })
    }

    fn missing(&self, desired: &Catalog, profile: &str) -> bool {
        missing_in_available(&self.available, desired, profile)
    }
}

impl Engine {
    pub(super) fn private_missing(&self, catalog: &Catalog, profile: &str) -> bool {
        self.private_rule_sets
            .as_ref()
            .is_some_and(|state| state.missing(catalog, profile))
    }

    pub(super) fn effective_catalog<'a>(&'a self, saved: &'a Catalog) -> &'a Catalog {
        self.private_rule_sets
            .as_ref()
            .and_then(|state| state.deferred.as_ref())
            .filter(|(id, _)| self.settings.active_profile.as_ref() == Some(id))
            .map_or(saved, |(_, catalog)| catalog)
    }

    pub(crate) fn rule_sets_pending(&self, profile: &str) -> bool {
        self.private_rule_sets
            .as_ref()
            .and_then(|state| state.deferred.as_ref())
            .is_some_and(|(id, _)| {
                id == profile && self.settings.active_profile.as_ref() == Some(id)
            })
    }

    fn pending_sets(&self, desired: &Catalog) -> BTreeSet<RuleSetId> {
        let mut pending = BTreeSet::new();
        let Some((profile, live)) = self
            .private_rule_sets
            .as_ref()
            .and_then(|state| state.deferred.as_ref())
            .filter(|(id, _)| self.settings.active_profile.as_ref() == Some(id))
        else {
            return pending;
        };
        let current = live.view(profile).bindings;
        let next = desired.view(profile).bindings;
        for position in 0..current.len().max(next.len()) {
            let before = current.get(position);
            let after = next.get(position);
            if before != after {
                pending.extend(before.into_iter().chain(after).map(|b| b.set_id));
            } else if let Some(binding) = after {
                let provider = |catalog: &Catalog| {
                    catalog
                        .find(binding.set_id)
                        .ok()
                        .map(|s| (s.revision, s.format, s.behavior))
                };
                if provider(live) != provider(desired) {
                    pending.insert(binding.set_id);
                }
            }
        }
        pending
    }

    pub(super) fn clear_replaced_rule_set_deferral(&mut self) {
        if let Some(state) = &mut self.private_rule_sets
            && state
                .deferred
                .as_ref()
                .is_some_and(|(id, _)| self.settings.active_profile.as_ref() != Some(id))
        {
            state.deferred = None;
        }
    }

    fn current_catalog(&self, expected: u64) -> Result<Catalog> {
        ensure!(self.remote.is_none(), "规则集更改必须由后台所有者提交");
        ensure!(
            !crate::profile_transaction::pending(&self.store.root)?,
            "配置事务尚待恢复"
        );
        self.settings.require_mutable()?;
        self.store.read_settings()?.require_mutable()?;
        let catalog = Catalog::load(&self.store.root)?;
        catalog.check_generation(expected)?;
        Ok(catalog)
    }

    fn catalog_payload(&self, profile: &str, catalog: &Catalog) -> Result<super::ProfilePayload> {
        compile_catalog_payload(
            &self.store,
            &self.profiles,
            &self.settings,
            self.desktop_rule_ingress(),
            profile,
            catalog,
        )
    }

    async fn save_catalog(
        &mut self,
        previous: &Catalog,
        next: &Catalog,
        changed: &[String],
    ) -> Result<()> {
        self.save_catalog_with_prepared(previous, next, changed, None, &BTreeSet::new(), None)
            .await
    }

    async fn save_catalog_with_prepared(
        &mut self,
        previous: &Catalog,
        next: &Catalog,
        changed: &[String],
        prepared_payloads: Option<&BTreeMap<String, super::ProfilePayload>>,
        prevalidated: &BTreeSet<String>,
        next_catalog_json: Option<&[u8]>,
    ) -> Result<()> {
        self.current_catalog(previous.generation)?;
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        let encoded;
        let json_bytes = match next_catalog_json {
            Some(bytes) => bytes,
            None => {
                encoded = serde_json::to_vec_pretty(next)?;
                &encoded
            }
        };
        transaction.stage(&self.store.root.join("rule-sets.json"), json_bytes)?;
        let mut active = None;
        let mut defer = false;
        for profile in changed {
            let payload = match prepared_payloads.and_then(|map| map.get(profile)) {
                Some(payload) => payload.clone(),
                None => self.catalog_payload(profile, next)?,
            };
            let selected = self.settings.active_profile.as_ref() == Some(profile);
            if selected && self.private_missing(next, profile) {
                defer = true;
            }
            if selected && !defer {
                active = Some(payload);
            } else if !prevalidated.contains(profile) {
                self.validate_candidate(&payload.ordinary, &self.store.runtime(), true)
                    .await?;
                self.validate_staged_application_rules(&payload, true)
                    .await?;
            }
        }
        if let Some(payload) = active {
            let active = self.settings.active_profile.clone();
            self.commit_profile_with_catalog(
                transaction,
                &payload,
                active.as_deref(),
                super::ProfileCommitMode::Ordinary(None),
                previous,
                next,
            )
            .await?;
        } else {
            transaction.prepare()?;
            if let Err(e) = transaction.commit_with_logs(&self.logs) {
                transaction.rollback().context(Recovery::FilesFailed)?;
                return Err(e);
            }
        }
        if let Some(profile) = &self.settings.active_profile
            && changed.contains(profile)
            && let Some(state) = &mut self.private_rule_sets
        {
            if defer {
                if state.deferred.as_ref().is_none_or(|(id, _)| id != profile) {
                    state.deferred = Some((profile.clone(), previous.clone()));
                }
            } else {
                state.deferred = None;
            }
        }
        self.invalidate_views();
        Ok(())
    }

    fn retire_snapshot(&self, set: &RuleSet) {
        retire_snapshot_with(
            &self.store,
            self.private_rule_sets
                .as_ref()
                .map(|state| &state.available),
            &self.logs,
            set,
        );
    }

    fn rule_set_prep_input(&self, previous: Catalog) -> RuleSetPrepInput {
        RuleSetPrepInput {
            store: self.store.clone(),
            profiles: self.profiles.clone(),
            settings: self.settings.clone(),
            available_private: self
                .private_rule_sets
                .as_ref()
                .map(|state| state.available.clone()),
            effective_catalog: self.effective_catalog(&previous).clone(),
            running: self.running(),
            ingress: self.desktop_rule_ingress(),
            validation: self.validation_context(),
            previous,
        }
    }

    fn matches_rule_set_prep(&self, prep: &RuleSetPrepInput, current: &Catalog) -> bool {
        self.profiles == prep.profiles
            && self.settings == prep.settings
            && self.running() == prep.running
            && self.desktop_rule_ingress() == prep.ingress
            && self
                .private_rule_sets
                .as_ref()
                .map(|state| &state.available)
                == prep.available_private.as_ref()
            && self.effective_catalog(current) == &prep.effective_catalog
    }

    fn cleanup_prepared_snapshot(
        &self,
        prepared: &PreparedRuleSetCommit,
        error: Option<&anyhow::Error>,
    ) {
        if prepared.created {
            cleanup_orphaned_snapshot(
                &self.store,
                &prepared.previous,
                self.private_rule_sets
                    .as_ref()
                    .map(|state| &state.available),
                &self.logs,
                &prepared.set,
                error,
            );
        }
    }

    async fn commit_prepared_rule_set(
        &mut self,
        prepared: PreparedRuleSetCommit,
    ) -> Result<RuleSetStatus> {
        let id = prepared.set.id;
        let result = self
            .save_catalog_with_prepared(
                &prepared.previous,
                &prepared.next,
                &prepared.refs,
                Some(&prepared.ref_payloads),
                &prepared.prevalidated,
                Some(&prepared.next_catalog_json),
            )
            .await;
        if let Err(error) = result {
            self.cleanup_prepared_snapshot(&prepared, Some(&error));
            return Err(error);
        }
        if let Ok(old) = prepared.previous.find(id)
            && old.snapshot_path() != prepared.set.snapshot_path()
        {
            self.retire_snapshot(old);
        }
        let mut status = prepared.next.status[&id].clone();
        status.pending_activation = self.pending_sets(&prepared.next).contains(&id);
        Ok(status)
    }

    pub async fn commit_rule_set(
        &mut self,
        draft: RuleSetImport,
        bytes: &[u8],
        expected: u64,
    ) -> Result<RuleSetStatus> {
        let _transition = self.store.protection_transition_lock()?;
        let previous = self.current_catalog(expected)?;
        let prep = self.rule_set_prep_input(previous);
        let prepared = prepare_rule_set_commit(prep, draft, bytes.to_vec(), expected).await?;
        self.commit_prepared_rule_set(prepared).await
    }

    pub async fn bind_rule_sets(
        &mut self,
        profile_id: &str,
        bindings: Vec<Binding>,
        expected: u64,
    ) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::RuleSetBindings {
                profile_id: profile_id.into(),
                bindings,
                expected,
            })
            .await?;
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        self.require_unprotected_profile(profile_id)?;
        let previous = self.current_catalog(expected)?;
        let mut next = previous.clone();
        for binding in &bindings {
            next.find(binding.set_id)?
                .snapshot_bytes(&self.store.runtime())?;
        }
        if bindings.is_empty() {
            next.bindings.remove(profile_id);
        } else {
            next.bindings.insert(profile_id.into(), bindings);
        }
        next.advance()?;
        self.save_catalog(&previous, &next, &[profile_id.to_owned()])
            .await
    }

    pub async fn remove_rule_set(&mut self, id: RuleSetId, expected: u64) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::RuleSetRemove { id, expected })
                .await?;
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        let previous = self.current_catalog(expected)?;
        let mut next = previous.clone();
        if let Some(profile) = self.settings.active_profile.as_deref()
            && self.rule_sets_pending(profile)
        {
            ensure!(
                !self
                    .effective_catalog(&previous)
                    .view(profile)
                    .bindings
                    .iter()
                    .any(|b| b.set_id == id),
                "运行中的内核仍在使用此规则集"
            );
        }
        next.remove(id)?;
        self.save_catalog(&previous, &next, &[]).await?;
        self.retire_snapshot(previous.find(id)?);
        Ok(())
    }

    pub async fn rule_set_list(&self) -> Result<Catalog> {
        if let Some(remote) = &self.remote {
            return remote.request(ControlCommand::RuleSetList).await;
        }
        let mut catalog = Catalog::load(&self.store.root)?;
        let pending = self.pending_sets(&catalog);
        for (id, status) in &mut catalog.status {
            status.pending_activation = pending.contains(id);
        }
        Ok(catalog)
    }

    pub async fn rule_set_preview(
        &self,
        id: RuleSetId,
        include_revision: bool,
    ) -> Result<serde_json::Value> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::RuleSetPreview {
                    id,
                    include_revision,
                })
                .await;
        }
        let catalog = Catalog::load(&self.store.root)?;
        let set = catalog.find(id)?;
        let bytes = set.snapshot_bytes(&self.store.runtime())?;
        let excerpt = if set.format == Format::Mrs {
            None
        } else {
            Some(
                std::str::from_utf8(&bytes)?
                    .chars()
                    .take(2048)
                    .collect::<String>(),
            )
        };
        let active = self.settings.active_profile.as_deref().unwrap_or_default();
        let rule_count = if set.format == Format::Mrs
            && self.running()
            && !self.pending_sets(&catalog).contains(&id)
            && catalog.view(active).bindings.iter().any(|b| b.set_id == id)
        {
            self.api
                .rule_provider_count(&format!("peko-set-{}", id.0))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let mut preview = json!({
            "id": id, "format": set.format, "behavior": set.behavior,
            "bytes": bytes.len(), "excerpt": excerpt, "rule_count": rule_count,
        });
        if include_revision {
            preview["revision"] = json!(set.revision);
            preview["catalog_generation"] = json!(catalog.generation);
        }
        Ok(preview)
    }

    pub async fn acquire_rule_set(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        operation: ControlCommand,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetStatus> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let result = remote.request(operation).await?;
            shared
                .lock()
                .await
                .apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(result);
        }
        let (mut job, draft, file, expected, captured, port) = {
            let engine = shared.lock().await;
            let (draft, file, expected) = match operation {
                ControlCommand::RuleSetImport {
                    draft,
                    file,
                    expected,
                } => (draft, file, expected),
                ControlCommand::RuleSetRefresh { id } => {
                    let catalog = Catalog::load(&engine.store.root)?;
                    let set = catalog.find(id)?;
                    (
                        RuleSetImport {
                            id: Some(id),
                            label: set.label.clone(),
                            source: set.source.clone(),
                            format: set.format,
                            behavior: set.behavior,
                            preset: set.preset.clone(),
                        },
                        None,
                        catalog.generation,
                    )
                }
                _ => bail!("无效规则集操作"),
            };
            let catalog = engine.current_catalog(expected)?;
            let captured = draft.id.map(|id| catalog.find(id).cloned()).transpose()?;
            (
                engine.subscription_updates.begin("下载正在进行")?,
                draft,
                file,
                expected,
                captured,
                engine.running().then_some(engine.settings.download_ports()),
            )
        };
        let download = async {
            match (&draft.source, file) {
                (RuleSetSource::LocalSnapshot, Some(path)) => {
                    tokio::task::spawn_blocking(move || read_snapshot(&path)).await?
                }
                (RuleSetSource::LocalSnapshot, None) => bail!("请重新选择本地规则集文件"),
                (RuleSetSource::Https(url), None) => download_https(url, port).await,
                _ => bail!("来源与规则集文件不匹配"),
            }
        };
        let result = job.download(download, &mut disconnected).await;
        let id = draft.id;
        let commit_result = match result {
            Ok(bytes) => {
                let mut attempts = 0;
                loop {
                    let prep = {
                        let engine = shared.lock().await;
                        job.ensure_current(&disconnected)?;
                        let previous = engine.current_catalog(expected)?;
                        if let Some(captured) = &captured {
                            ensure!(previous.find(captured.id)? == captured, "规则集来源已更改");
                        }
                        engine.rule_set_prep_input(previous)
                    };
                    let prepared =
                        match prepare_rule_set_commit(prep, draft.clone(), bytes.clone(), expected)
                            .await
                        {
                            Ok(prepared) => prepared,
                            Err(error) => break Err(error),
                        };
                    let mut engine = shared.lock().await;
                    if let Err(error) = job.ensure_current(&disconnected) {
                        engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                        break Err(error);
                    }
                    let _transition = match engine.store.protection_transition_lock() {
                        Ok(guard) => guard,
                        Err(error) => {
                            engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                            break Err(error);
                        }
                    };
                    let current = match engine.current_catalog(expected) {
                        Ok(catalog) => catalog,
                        Err(error) => {
                            engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                            break Err(error);
                        }
                    };
                    if let Some(captured) = &captured
                        && let Err(error) = current.find(captured.id).and_then(|found| {
                            ensure!(found == captured, "规则集来源已更改");
                            Ok(())
                        })
                    {
                        engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                        break Err(error);
                    }
                    if engine.matches_rule_set_prep(&prepared.prep_input, &current) {
                        break engine.commit_prepared_rule_set(prepared).await;
                    }
                    engine.cleanup_prepared_snapshot(&prepared, None);
                    if attempts == 0 {
                        attempts += 1;
                        continue;
                    }
                    break Err(anyhow::anyhow!("规则集提交期间运行状态已变化，请重试"));
                }
            }
            Err(err) => Err(err),
        };
        if let Err(error) = &commit_result
            && let Some(id) = id
        {
            let notice = match error.downcast_ref::<Recovery>() {
                // Never write status into a catalog whose disk recovery still needs attention.
                Some(Recovery::FilesFailed | Recovery::FilesAndRuntimeFailed) => {
                    return commit_result;
                }
                Some(Recovery::RuntimeFailed) => REFRESH_FAILED_RECOVERY_UNCONFIRMED,
                _ => REFRESH_FAILED_SNAPSHOT_KEPT,
            };
            let mut engine = shared.lock().await;
            let _transition = engine.store.protection_transition_lock()?;
            let mut catalog = engine.current_catalog(expected)?;
            if let Some(status) = catalog.status.get_mut(&id) {
                status.last_error = Some(notice.into());
                atomic_write(
                    &engine.store.root.join("rule-sets.json"),
                    &serde_json::to_vec_pretty(&catalog)?,
                )?;
                engine.invalidate_views();
            }
        }
        commit_result
    }

    pub async fn import_rule_set_presets(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        keys: Vec<String>,
        format: Format,
        expected: u64,
        disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetBatchImportResult> {
        Self::import_rule_set_presets_with(
            shared,
            keys,
            format,
            expected,
            DUSTINWIN_RULESET_RELEASE_API,
            false,
            disconnected,
        )
        .await
    }

    pub(crate) async fn import_rule_set_presets_with(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        keys: Vec<String>,
        format: Format,
        expected: u64,
        release_api: &str,
        allow_non_github_in_test: bool,
        disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetBatchImportResult> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let result = remote
                .request(ControlCommand::RuleSetImportPresets {
                    keys,
                    format,
                    expected,
                })
                .await?;
            shared
                .lock()
                .await
                .apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(result);
        }
        Self::execute_preset_batch_with(
            shared,
            keys,
            format,
            expected,
            None,
            release_api,
            allow_non_github_in_test,
            disconnected,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn apply_rule_set_scheme(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        scheme_id: String,
        profile_id: String,
        proxy_target: String,
        direct_target: Option<String>,
        reject_target: Option<String>,
        format: Format,
        expected: u64,
        disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetBatchImportResult> {
        Self::apply_rule_set_scheme_with(
            shared,
            scheme_id,
            profile_id,
            proxy_target,
            direct_target,
            reject_target,
            format,
            expected,
            DUSTINWIN_RULESET_RELEASE_API,
            false,
            disconnected,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn apply_rule_set_scheme_with(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        scheme_id: String,
        profile_id: String,
        proxy_target: String,
        direct_target: Option<String>,
        reject_target: Option<String>,
        format: Format,
        expected: u64,
        release_api: &str,
        allow_non_github_in_test: bool,
        disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetBatchImportResult> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let result = remote
                .request(ControlCommand::RuleSetApplyScheme {
                    scheme_id,
                    profile_id,
                    proxy_target,
                    direct_target,
                    reject_target,
                    format,
                    expected,
                })
                .await?;
            shared
                .lock()
                .await
                .apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(result);
        }
        let scheme = find_scheme(&scheme_id).context("未知 DustinWin 分流方案")?;
        let validate_target = |target: &str| -> Result<String> {
            let trimmed = target.trim();
            ensure!(
                !trimmed.is_empty()
                    && trimmed == target
                    && !trimmed.contains([',', '\r', '\n', '\0']),
                "规则集的目标策略无效：{target}"
            );
            Ok(trimmed.to_owned())
        };
        let proxy_target = validate_target(&proxy_target)?;
        let direct_target = validate_target(direct_target.as_deref().unwrap_or("DIRECT"))?;
        let reject_target = validate_target(reject_target.as_deref().unwrap_or("REJECT"))?;
        let keys: Vec<String> = scheme.keys.iter().map(|slug| (*slug).to_owned()).collect();
        let mut targets = Vec::with_capacity(scheme.keys.len());
        for slug in scheme.keys {
            let preset = find_preset(slug).context("方案中的预设规则集不存在")?;
            let target = match preset.default_role {
                PresetTargetRole::Direct => direct_target.clone(),
                PresetTargetRole::Reject => reject_target.clone(),
                PresetTargetRole::Proxy => proxy_target.clone(),
            };
            targets.push((preset.slug.to_owned(), target));
        }
        Self::execute_preset_batch_with(
            shared,
            keys,
            format,
            expected,
            Some(SchemeBindingPlan {
                profile_id,
                targets,
            }),
            release_api,
            allow_non_github_in_test,
            disconnected,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_preset_batch_with(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        keys: Vec<String>,
        format: Format,
        expected: u64,
        binding_plan: Option<SchemeBindingPlan>,
        release_api: &str,
        allow_non_github_in_test: bool,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetBatchImportResult> {
        ensure!(
            matches!(format, Format::Mrs | Format::Text),
            "DustinWin 预设规则集仅支持 mrs 或 text 格式"
        );
        let mut deduped = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in keys {
            let preset = find_preset(&raw).with_context(|| format!("未知预设规则集：{raw}"))?;
            ensure!(
                preset.routing_eligible,
                "规则集 {} 仅用于 DNS Fake-IP 过滤，请在 Fake-IP 设置中启用",
                preset.slug
            );
            if seen.insert(preset.slug) {
                deduped.push(preset);
            }
        }
        ensure!(!deduped.is_empty(), "请至少选择一个预设规则集");

        let (mut job, existing_states, port, language) = {
            let engine = shared.lock().await;
            let previous = engine.current_catalog(expected)?;
            if let Some(plan) = &binding_plan {
                engine.require_unprotected_profile(&plan.profile_id)?;
                ensure!(
                    engine.profiles.iter().any(|p| p.id == plan.profile_id),
                    "订阅不存在"
                );
            }
            let runtime = engine.store.runtime();
            let mut existing_states = Vec::with_capacity(deduped.len());
            for preset in &deduped {
                let tag = preset_tag(preset.slug, format);
                let existing = previous.find_by_preset(&tag).cloned();
                let snapshot_ok = existing
                    .as_ref()
                    .is_some_and(|set| set.snapshot_bytes(&runtime).is_ok());
                existing_states.push((preset, tag, existing, snapshot_ok));
            }
            let language = engine
                .settings
                .language
                .explicit()
                .unwrap_or(crate::config::Language::SimplifiedChinese);
            (
                engine.subscription_updates.begin("下载正在进行")?,
                existing_states,
                engine.running().then_some(engine.settings.download_ports()),
                language,
            )
        };

        let routes = crate::network::available_routes(port, "https");
        let assets = job
            .download(
                fetch_release_assets(release_api, &routes),
                &mut disconnected,
            )
            .await?;
        let asset_map: BTreeMap<String, ReleaseAssetInfo> = assets
            .into_iter()
            .map(|asset| (asset.name.clone(), asset))
            .collect();

        let mut downloaded: Vec<BatchDownloadItem> = Vec::new();
        let mut reused_slugs: BTreeMap<String, RuleSetId> = BTreeMap::new();
        let mut unchanged_ids: Vec<RuleSetId> = Vec::new();
        for (preset, tag, existing, snapshot_ok) in existing_states {
            let file_name = asset_name(preset.slug, format)?;
            let asset = asset_map
                .get(&file_name)
                .with_context(|| format!("规则集发布缺少 {file_name}"))?;
            let remote_digest = parse_sha256_digest(asset.digest.as_deref())?;
            if let Some(set) = &existing
                && snapshot_ok
                && set.revision == Some(remote_digest)
            {
                reused_slugs.insert(preset.slug.to_owned(), set.id);
                unchanged_ids.push(set.id);
                continue;
            }
            let bytes = job
                .download(
                    download_verified_asset(asset, &routes, allow_non_github_in_test),
                    &mut disconnected,
                )
                .await?;
            let label = existing
                .as_ref()
                .map_or_else(|| preset.name(language).to_owned(), |set| set.label.clone());
            let draft = RuleSetImport {
                id: existing.as_ref().map(|set| set.id),
                label,
                source: RuleSetSource::Https(asset_url(preset.slug, format)?),
                format,
                behavior: preset.behavior,
                preset: Some(tag),
            };
            downloaded.push(BatchDownloadItem {
                draft,
                bytes,
                slug: Some(preset.slug.to_owned()),
            });
        }

        let reused_ids: Vec<RuleSetId> = deduped
            .iter()
            .filter_map(|preset| reused_slugs.get(preset.slug).copied())
            .collect();
        let skipped_unchanged = unchanged_ids.len();

        let mut attempts = 0;
        loop {
            let prep = {
                let engine = shared.lock().await;
                job.ensure_current(&disconnected)?;
                let previous = engine.current_catalog(expected)?;
                engine.rule_set_prep_input(previous)
            };
            let prepared = prepare_batch_rule_set_commit(
                prep,
                &downloaded,
                &unchanged_ids,
                &reused_slugs,
                &[],
                binding_plan.as_ref(),
                expected,
            )
            .await?;
            let mut engine = shared.lock().await;
            if let Err(error) = job.ensure_current(&disconnected) {
                engine.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
                return Err(error);
            }
            let _transition = match engine.store.protection_transition_lock() {
                Ok(guard) => guard,
                Err(error) => {
                    engine.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
                    return Err(error);
                }
            };
            let current = match engine.current_catalog(expected) {
                Ok(catalog) => catalog,
                Err(error) => {
                    engine.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
                    return Err(error);
                }
            };
            if engine.matches_rule_set_prep(&prepared.prep_input, &current) {
                let imported = engine.commit_prepared_batch(prepared).await?;
                return Ok(RuleSetBatchImportResult {
                    imported,
                    reused: reused_ids,
                    skipped_unchanged,
                });
            }
            engine.cleanup_prepared_batch_snapshots(&prepared, None);
            if attempts == 0 {
                attempts += 1;
                continue;
            }
            bail!("规则集提交期间运行状态已变化，请重试");
        }
    }

    pub async fn refresh_all_rule_sets(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetRefreshAllResult> {
        Self::refresh_all_rule_sets_with(shared, DUSTINWIN_RULESET_RELEASE_API, false, disconnected)
            .await
    }

    pub(crate) async fn refresh_all_rule_sets_with(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        release_api: &str,
        allow_non_github_in_test: bool,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetRefreshAllResult> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let result = remote.request(ControlCommand::RuleSetRefreshAll).await?;
            shared
                .lock()
                .await
                .apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(result);
        }
        let (
            mut job,
            expected,
            candidates,
            port,
            fake_ip_preset,
            base_settings,
            runtime,
            validation,
        ) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            ensure!(
                !crate::profile_transaction::pending(&engine.store.root)?,
                "配置事务尚待恢复"
            );
            let catalog = Catalog::load(&engine.store.root)?;
            let runtime = engine.store.runtime();
            let fake_ip_preset = engine.settings.fake_ip_filter_preset;
            let candidates: Vec<_> = catalog
                .sets
                .iter()
                .filter(|set| matches!(set.source, RuleSetSource::Https(_)))
                .map(|set| {
                    let asset_name = dustinwin_asset_for_set(set);
                    let snapshot_ok = set.snapshot_bytes(&runtime).is_ok();
                    (set.clone(), asset_name, snapshot_ok)
                })
                .collect();
            if candidates.is_empty() && fake_ip_preset == FakeIpFilterPreset::None {
                return Ok(RuleSetRefreshAllResult::default());
            }
            (
                engine.subscription_updates.begin("下载正在进行")?,
                catalog.generation,
                candidates,
                engine.running().then_some(engine.settings.download_ports()),
                fake_ip_preset,
                engine.settings.clone(),
                runtime,
                engine.validation_context(),
            )
        };

        let routes = crate::network::available_routes(port, "https");
        let needs_release_api = fake_ip_preset != FakeIpFilterPreset::None
            || candidates
                .iter()
                .any(|(_, asset_name, _)| asset_name.is_some());
        let release_assets = if needs_release_api {
            let fetched = job
                .download(
                    fetch_release_assets(release_api, &routes),
                    &mut disconnected,
                )
                .await;
            Some(match fetched {
                Ok(list) => Ok(list
                    .into_iter()
                    .map(|asset| (asset.name.clone(), asset))
                    .collect::<BTreeMap<String, ReleaseAssetInfo>>()),
                Err(error) => Err(format!("{error:#}")),
            })
        } else {
            None
        };

        let mut downloaded: Vec<BatchDownloadItem> = Vec::new();
        let mut unchanged_ids: Vec<RuleSetId> = Vec::new();
        let mut failed: Vec<RuleSetRefreshFailure> = Vec::new();

        for (set, asset_name, snapshot_ok) in candidates {
            let draft = RuleSetImport {
                id: Some(set.id),
                label: set.label.clone(),
                source: set.source.clone(),
                format: set.format,
                behavior: set.behavior,
                preset: set.preset.clone(),
            };
            if let Some(asset_name) = asset_name {
                let assets = match release_assets.as_ref().expect("release assets checked") {
                    Ok(assets) => assets,
                    Err(err) => {
                        failed.push(RuleSetRefreshFailure {
                            id: set.id,
                            label: set.label.clone(),
                            error: err.clone(),
                        });
                        continue;
                    }
                };
                let Some(asset) = assets.get(&asset_name) else {
                    failed.push(RuleSetRefreshFailure {
                        id: set.id,
                        label: set.label.clone(),
                        error: format!("规则集发布缺少 {asset_name}"),
                    });
                    continue;
                };
                let digest = match parse_sha256_digest(asset.digest.as_deref()) {
                    Ok(digest) => digest,
                    Err(error) => {
                        failed.push(RuleSetRefreshFailure {
                            id: set.id,
                            label: set.label.clone(),
                            error: format!("{error:#}"),
                        });
                        continue;
                    }
                };
                if snapshot_ok && set.revision == Some(digest) {
                    unchanged_ids.push(set.id);
                    continue;
                }
                match job
                    .download(
                        download_verified_asset(asset, &routes, allow_non_github_in_test),
                        &mut disconnected,
                    )
                    .await
                {
                    Ok(bytes) => downloaded.push(BatchDownloadItem {
                        draft,
                        bytes,
                        slug: None,
                    }),
                    Err(error) => failed.push(RuleSetRefreshFailure {
                        id: set.id,
                        label: set.label.clone(),
                        error: format!("{error:#}"),
                    }),
                }
            } else if let RuleSetSource::Https(url) = &set.source {
                match job
                    .download(download_https(url, port), &mut disconnected)
                    .await
                {
                    Ok(bytes) => downloaded.push(BatchDownloadItem {
                        draft,
                        bytes,
                        slug: None,
                    }),
                    Err(error) => failed.push(RuleSetRefreshFailure {
                        id: set.id,
                        label: set.label.clone(),
                        error: format!("{error:#}"),
                    }),
                }
            }
        }

        // Isolate malformed downloads if a batch fails validation so healthy updates still land.
        if !downloaded.is_empty() {
            let mut valid = Vec::new();
            let prep = {
                let engine = shared.lock().await;
                job.ensure_current(&disconnected)?;
                let previous = engine.current_catalog(expected)?;
                engine.rule_set_prep_input(previous)
            };
            let check = validate_batch_probe_if_needed(&prep, &downloaded, expected).await;
            if check.is_ok() {
                valid = downloaded;
            } else {
                for item in downloaded {
                    match validate_batch_probe_if_needed(
                        &prep,
                        std::slice::from_ref(&item),
                        expected,
                    )
                    .await
                    {
                        Ok(()) => valid.push(item),
                        Err(error) => failed.push(RuleSetRefreshFailure {
                            id: item.draft.id.expect("refresh item has id"),
                            label: item.draft.label.clone(),
                            error: format!("{error:#}"),
                        }),
                    }
                }
            }
            downloaded = valid;
        }

        let fake_ip_update = if fake_ip_preset != FakeIpFilterPreset::None
            && let Some(Ok(assets)) = release_assets.as_ref()
        {
            match job
                .download(
                    fetch_and_validate_fake_ip_preset(
                        fake_ip_preset,
                        assets,
                        &runtime,
                        &routes,
                        &validation,
                        &base_settings,
                        allow_non_github_in_test,
                    ),
                    &mut disconnected,
                )
                .await
            {
                Ok(update) => Ok(update),
                Err(error) => Err(format!("{error:#}")),
            }
        } else if fake_ip_preset != FakeIpFilterPreset::None
            && let Some(Err(error)) = release_assets.as_ref()
        {
            Err(error.clone())
        } else {
            Ok(None)
        };

        let failed_ids: Vec<RuleSetId> = failed.iter().map(|entry| entry.id).collect();
        let unchanged = unchanged_ids.len();
        let mut attempts = 0;
        let summary = loop {
            let prep = {
                let engine = shared.lock().await;
                job.ensure_current(&disconnected)?;
                let previous = engine.current_catalog(expected)?;
                engine.rule_set_prep_input(previous)
            };
            let empty_slugs = BTreeMap::new();
            let prepared = prepare_batch_rule_set_commit(
                prep,
                &downloaded,
                &unchanged_ids,
                &empty_slugs,
                &failed_ids,
                None,
                expected,
            )
            .await?;
            let mut engine = shared.lock().await;
            if let Err(error) = job.ensure_current(&disconnected) {
                engine.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
                return Err(error);
            }
            let _transition = match engine.store.protection_transition_lock() {
                Ok(guard) => guard,
                Err(error) => {
                    engine.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
                    return Err(error);
                }
            };
            let current = match engine.current_catalog(expected) {
                Ok(catalog) => catalog,
                Err(error) => {
                    engine.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
                    return Err(error);
                }
            };
            if engine.matches_rule_set_prep(&prepared.prep_input, &current) {
                let updated = engine.commit_prepared_batch(prepared).await?.len();
                match &fake_ip_update {
                    Ok(Some((bytes, hex))) => {
                        if let Err(error) = engine
                            .apply_refreshed_fake_ip_preset(fake_ip_preset, bytes, hex)
                            .await
                        {
                            append(
                                &engine.logs,
                                format!(
                                    "[客户端] 刷新 Fake-IP 过滤预设失败，已保留原文件：{error:#}"
                                ),
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        append(
                            &engine.logs,
                            format!("[客户端] 刷新 Fake-IP 过滤预设失败，已保留原文件：{error}"),
                        );
                    }
                }
                break RuleSetRefreshAllResult {
                    updated,
                    unchanged,
                    failed,
                };
            }
            engine.cleanup_prepared_batch_snapshots(&prepared, None);
            if attempts == 0 {
                attempts += 1;
                continue;
            }
            bail!("规则集提交期间运行状态已变化，请重试");
        };
        Ok(summary)
    }

    pub async fn set_fake_ip_filter_preset(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        preset: FakeIpFilterPreset,
        disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<()> {
        Self::set_fake_ip_filter_preset_with(
            shared,
            preset,
            DUSTINWIN_RULESET_RELEASE_API,
            false,
            disconnected,
        )
        .await
    }

    pub(crate) async fn set_fake_ip_filter_preset_with(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        preset: FakeIpFilterPreset,
        release_api: &str,
        allow_non_github_in_test: bool,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<()> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let _: serde_json::Value = remote
                .request(ControlCommand::FakeIpFilterPresetSet { preset })
                .await?;
            shared
                .lock()
                .await
                .apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(());
        }
        if preset == FakeIpFilterPreset::None {
            let mut engine = shared.lock().await;
            engine.settings.require_mutable()?;
            ensure!(
                !crate::profile_transaction::pending(&engine.store.root)?,
                "配置事务尚待恢复"
            );
            let _transition = engine.store.protection_transition_lock()?;
            if engine.settings.fake_ip_filter_preset == FakeIpFilterPreset::None {
                return Ok(());
            }
            let next = Settings {
                fake_ip_filter_preset: FakeIpFilterPreset::None,
                ..engine.settings.clone()
            };
            engine.commit_fake_ip_filter_preset_settings(next).await?;
            return Ok(());
        }

        let (mut job, port, runtime, validation, base_settings) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            ensure!(
                !crate::profile_transaction::pending(&engine.store.root)?,
                "配置事务尚待恢复"
            );
            ensure!(
                engine.settings.dns_override,
                "请先开启 DNS 覆盖，再启用 Fake-IP 过滤预设"
            );
            (
                engine.subscription_updates.begin("下载正在进行")?,
                engine.running().then_some(engine.settings.download_ports()),
                engine.store.runtime(),
                engine.validation_context(),
                engine.settings.clone(),
            )
        };

        let routes = crate::network::available_routes(port, "https");
        let assets: BTreeMap<String, ReleaseAssetInfo> = job
            .download(
                fetch_release_assets(release_api, &routes),
                &mut disconnected,
            )
            .await?
            .into_iter()
            .map(|asset| (asset.name.clone(), asset))
            .collect();
        let downloaded = job
            .download(
                fetch_and_validate_fake_ip_preset(
                    preset,
                    &assets,
                    &runtime,
                    &routes,
                    &validation,
                    &base_settings,
                    allow_non_github_in_test,
                ),
                &mut disconnected,
            )
            .await?;

        let mut engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        engine.settings.require_mutable()?;
        ensure!(
            !crate::profile_transaction::pending(&engine.store.root)?,
            "配置事务尚待恢复"
        );
        let _transition = engine.store.protection_transition_lock()?;
        ensure!(
            engine.settings.dns_override,
            "请先开启 DNS 覆盖，再启用 Fake-IP 过滤预设"
        );
        if engine.settings.fake_ip_filter_preset == preset && downloaded.is_none() {
            return Ok(());
        }

        let backup = if let Some((bytes, hex)) = downloaded {
            Some(write_fake_ip_preset_snapshot(
                &engine.store.runtime(),
                preset,
                &bytes,
                &hex,
            )?)
        } else {
            None
        };
        let next = Settings {
            fake_ip_filter_preset: preset,
            ..engine.settings.clone()
        };
        if let Err(error) = engine.commit_fake_ip_filter_preset_settings(next).await {
            if let Some(backup) = backup {
                backup.restore();
            }
            return Err(error);
        }
        Ok(())
    }
}

struct FakeIpPresetBackup {
    dest_path: std::path::PathBuf,
    sha_path: std::path::PathBuf,
    prev_dest: Option<Vec<u8>>,
    prev_sha: Option<Vec<u8>>,
}

impl FakeIpPresetBackup {
    fn restore(self) {
        for (path, previous) in [
            (self.dest_path, self.prev_dest),
            (self.sha_path, self.prev_sha),
        ] {
            match previous {
                Some(bytes) => {
                    let _ = atomic_write(&path, &bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

fn write_fake_ip_preset_snapshot(
    runtime: &std::path::Path,
    preset: FakeIpFilterPreset,
    bytes: &[u8],
    hex: &str,
) -> Result<FakeIpPresetBackup> {
    let dest_path = fake_ip_preset_path(runtime, preset).context("无效 Fake-IP 过滤预设")?;
    let sha_path = fake_ip_preset_sha256_path(runtime, preset).context("无效 Fake-IP 过滤预设")?;
    let prev_dest = std::fs::read(&dest_path).ok();
    let prev_sha = std::fs::read(&sha_path).ok();
    std::fs::create_dir_all(fake_ip_preset_dir(runtime))?;
    atomic_write(&dest_path, bytes)?;
    if let Err(error) = atomic_write(&sha_path, hex.as_bytes()) {
        FakeIpPresetBackup {
            dest_path,
            sha_path,
            prev_dest,
            prev_sha,
        }
        .restore();
        return Err(error);
    }
    Ok(FakeIpPresetBackup {
        dest_path,
        sha_path,
        prev_dest,
        prev_sha,
    })
}

fn fake_ip_preset_matches(
    runtime: &std::path::Path,
    preset: FakeIpFilterPreset,
    remote_digest: &[u8; 32],
) -> bool {
    let Some(dest_path) = fake_ip_preset_path(runtime, preset) else {
        return false;
    };
    let Some(sha_path) = fake_ip_preset_sha256_path(runtime, preset) else {
        return false;
    };
    let expected_hex = peko_client_core::file_hash::hex(*remote_digest);
    let Ok(saved_hex) = std::fs::read_to_string(&sha_path) else {
        return false;
    };
    if !saved_hex.trim().eq_ignore_ascii_case(&expected_hex) {
        return false;
    }
    let Ok(bytes) = std::fs::read(&dest_path) else {
        return false;
    };
    sha256_bytes(&bytes) == *remote_digest
}

async fn validate_fake_ip_preset_candidate(
    validation: &super::ValidationContext,
    base_settings: &Settings,
    preset: FakeIpFilterPreset,
    bytes: &[u8],
) -> Result<()> {
    let file_name = preset.file_name().context("无效 Fake-IP 过滤预设")?;
    let staged = tempfile::tempdir()?;
    let staged_dir = fake_ip_preset_dir(staged.path());
    std::fs::create_dir_all(&staged_dir)?;
    std::fs::write(staged_dir.join(file_name), bytes)?;
    let probe_settings = Settings {
        dns_override: true,
        fake_ip: true,
        fake_ip_filter_preset: preset,
        direct_download_port: 0,
        rule_overrides: RuleOverrides::default(),
        claude_protection: None,
        ..base_settings.clone()
    };
    let payload = runtime_config("proxies: []\nrules:\n  - MATCH,DIRECT\n", &probe_settings)?;
    validation
        .validate_candidate(&payload, staged.path(), true)
        .await
}

async fn fetch_and_validate_fake_ip_preset(
    preset: FakeIpFilterPreset,
    assets: &BTreeMap<String, ReleaseAssetInfo>,
    runtime: &std::path::Path,
    routes: &[peko_client_core::network::Route],
    validation: &super::ValidationContext,
    base_settings: &Settings,
    allow_non_github_in_test: bool,
) -> Result<Option<(Vec<u8>, String)>> {
    let file_name = preset.file_name().context("无效 Fake-IP 过滤预设")?;
    let asset = assets
        .get(file_name)
        .with_context(|| format!("规则集发布缺少 {file_name}"))?;
    let remote_digest = parse_sha256_digest(asset.digest.as_deref())?;
    if fake_ip_preset_matches(runtime, preset, &remote_digest) {
        return Ok(None);
    }
    let bytes = download_verified_asset(asset, routes, allow_non_github_in_test).await?;
    validate_fake_ip_preset_candidate(validation, base_settings, preset, &bytes).await?;
    Ok(Some((
        bytes,
        peko_client_core::file_hash::hex(remote_digest),
    )))
}

impl Engine {
    async fn commit_fake_ip_filter_preset_settings(&mut self, next: Settings) -> Result<()> {
        next.validate()?;
        if (self.settings.fake_ip_enabled() || next.fake_ip_enabled())
            && let Some(id) = next.active_profile.as_deref()
        {
            let raw = read_profile(&self.store.profile_path(id)?)?;
            let payload = self.profile_payload(&raw, &next, id)?;
            drop(raw);
            let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
            transaction.stage(
                &self.store.root.join("settings.json"),
                &serde_json::to_vec_pretty(&next)?,
            )?;
            self.commit_profile(transaction, &payload, next.active_profile.as_deref())
                .await?;
        } else {
            self.store.save_settings(&next)?;
        }
        self.settings = next;
        self.invalidate_views();
        Ok(())
    }

    async fn apply_refreshed_fake_ip_preset(
        &mut self,
        expected_preset: FakeIpFilterPreset,
        bytes: &[u8],
        hex: &str,
    ) -> Result<()> {
        if self.settings.fake_ip_filter_preset != expected_preset
            || expected_preset == FakeIpFilterPreset::None
        {
            return Ok(());
        }
        let backup =
            write_fake_ip_preset_snapshot(&self.store.runtime(), expected_preset, bytes, hex)?;
        if self.running()
            && self.settings.fake_ip_enabled()
            && let Some(id) = self.settings.active_profile.clone()
        {
            let result = async {
                let raw = read_profile(&self.store.profile_path(&id)?)?;
                let payload = self.profile_payload(&raw, &self.settings, &id)?;
                drop(raw);
                let transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
                self.commit_profile(transaction, &payload, Some(id.as_str()))
                    .await
            }
            .await;
            if let Err(error) = result {
                backup.restore();
                return Err(error);
            }
        }
        append(&self.logs, "[客户端] Fake-IP 过滤预设快照已更新");
        self.invalidate_views();
        Ok(())
    }
}

struct SchemeBindingPlan {
    profile_id: String,
    targets: Vec<(String, String)>,
}

struct BatchDownloadItem {
    draft: RuleSetImport,
    bytes: Vec<u8>,
    slug: Option<String>,
}

struct PreparedBatchRuleSetCommit {
    previous: Catalog,
    next: Catalog,
    updated_sets: Vec<RuleSet>,
    created_sets: Vec<RuleSet>,
    refs: Vec<String>,
    ref_payloads: BTreeMap<String, super::ProfilePayload>,
    prevalidated: BTreeSet<String>,
    next_catalog_json: Vec<u8>,
    prep_input: RuleSetPrepInput,
    needs_catalog_save: bool,
}

async fn validate_batch_probe_if_needed(
    prep: &RuleSetPrepInput,
    items: &[BatchDownloadItem],
    expected: u64,
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let store = prep.store.clone();
    let previous = prep.previous.clone();
    let cloned: Vec<(RuleSetImport, Vec<u8>)> = items
        .iter()
        .map(|item| (item.draft.clone(), item.bytes.clone()))
        .collect();
    let validation = prep.validation.clone();
    let logs = prep.validation.logs.clone();
    let available_private = prep.available_private.clone();
    let (probe, created_sets) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut next = previous.clone();
        next.check_generation(expected)?;
        std::fs::create_dir_all(cache_directory(&store.runtime())?)?;
        let mut updated_sets = Vec::with_capacity(cloned.len());
        let mut created_sets = Vec::new();
        let res = (|| -> Result<String> {
            for (draft, bytes) in &cloned {
                let set = next.candidate(draft, bytes, next.generation)?;
                let same_path = previous
                    .find(set.id)
                    .is_ok_and(|old| old.snapshot_path() == set.snapshot_path());
                let created = if same_path {
                    set.restore_snapshot(&store.runtime(), bytes)?
                } else {
                    set.install_snapshot(&store.runtime(), bytes)?
                };
                if created {
                    created_sets.push(set.clone());
                }
                next.select(set.clone(), 0)?;
                updated_sets.push(set);
            }
            let probe_bindings: Vec<Binding> = updated_sets
                .iter()
                .map(|set| Binding {
                    set_id: set.id,
                    target: "DIRECT".into(),
                })
                .collect();
            let mut probe = yaml_serde::Mapping::new();
            probe.insert("strict".into(), true.into());
            inject_rule_sets(
                &mut probe,
                RuleSetView {
                    sets: &updated_sets,
                    bindings: &probe_bindings,
                },
            )?;
            serialize_managed_yaml(&probe)
        })();
        match res {
            Ok(probe) => Ok((probe, created_sets)),
            Err(error) => {
                for set in &created_sets {
                    cleanup_orphaned_snapshot(
                        &store,
                        &previous,
                        available_private.as_ref(),
                        &logs,
                        set,
                        None,
                    );
                }
                Err(error)
            }
        }
    })
    .await??;

    let result = validation
        .validate_candidate(&probe, &prep.store.runtime(), true)
        .await;
    for set in &created_sets {
        cleanup_orphaned_snapshot(
            &prep.store,
            &prep.previous,
            prep.available_private.as_ref(),
            &prep.validation.logs,
            set,
            None,
        );
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn prepare_batch_rule_set_commit(
    prep: RuleSetPrepInput,
    items: &[BatchDownloadItem],
    unchanged_ids: &[RuleSetId],
    reused_slugs: &BTreeMap<String, RuleSetId>,
    failed_ids: &[RuleSetId],
    binding_plan: Option<&SchemeBindingPlan>,
    expected: u64,
) -> Result<PreparedBatchRuleSetCommit> {
    let store = prep.store.clone();
    let profiles = prep.profiles.clone();
    let settings = prep.settings.clone();
    let effective_catalog = prep.effective_catalog.clone();
    let previous = prep.previous.clone();
    let running = prep.running;
    let ingress = prep.ingress;
    let available_private = prep.available_private.clone();
    let logs = prep.validation.logs.clone();
    let items_cloned: Vec<(RuleSetImport, Vec<u8>, Option<String>)> = items
        .iter()
        .map(|item| (item.draft.clone(), item.bytes.clone(), item.slug.clone()))
        .collect();
    let unchanged_ids = unchanged_ids.to_vec();
    let mut slug_to_id = reused_slugs.clone();
    let failed_ids = failed_ids.to_vec();
    let binding_plan = binding_plan.map(|plan| (plan.profile_id.clone(), plan.targets.clone()));

    let (
        next,
        updated_sets,
        created_sets,
        refs,
        ref_payloads,
        probe,
        next_catalog_json,
        needs_catalog_save,
    ) = tokio::task::spawn_blocking(move || -> Result<_> {
        previous.check_generation(expected)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut next = previous.clone();
        let mut updated_sets = Vec::with_capacity(items_cloned.len());
        let mut created_sets = Vec::new();
        let mut refs_set = BTreeSet::new();
        let mut advanced = false;

        let prep_result = (|| -> Result<_> {
            if !items_cloned.is_empty() {
                std::fs::create_dir_all(cache_directory(&store.runtime())?)?;
            }
            for (draft, bytes, slug) in &items_cloned {
                let set = next.candidate(draft, bytes, next.generation)?;
                let same_path = previous
                    .find(set.id)
                    .is_ok_and(|old| old.snapshot_path() == set.snapshot_path());
                let created = if same_path {
                    set.restore_snapshot(&store.runtime(), bytes)?
                } else {
                    set.install_snapshot(&store.runtime(), bytes)?
                };
                if created {
                    created_sets.push(set.clone());
                }
                next.select(set.clone(), now)?;
                advanced = true;
                if let Some(slug) = slug {
                    slug_to_id.insert(slug.clone(), set.id);
                }
                for profile_id in next.references(set.id) {
                    refs_set.insert(profile_id.to_owned());
                }
                updated_sets.push(set);
            }
            for id in &unchanged_ids {
                if next.find(*id).is_ok() {
                    next.record_unchanged(*id, now);
                }
            }
            for id in &failed_ids {
                if next.find(*id).is_ok() {
                    let pending_activation =
                        next.status.get(id).is_some_and(|s| s.pending_activation);
                    let last_success_unix = next.status.get(id).and_then(|s| s.last_success_unix);
                    next.status.insert(
                        *id,
                        RuleSetStatus {
                            id: *id,
                            last_success_unix,
                            last_error: Some(REFRESH_FAILED_SNAPSHOT_KEPT.into()),
                            pending_activation,
                        },
                    );
                }
            }
            if let Some((profile_id, targets)) = &binding_plan {
                let existing = next.view(profile_id).bindings.to_vec();
                let scheme_ids: BTreeSet<RuleSetId> = targets
                    .iter()
                    .filter_map(|(slug, _)| slug_to_id.get(slug).copied())
                    .collect();
                let mut merged: Vec<Binding> = existing
                    .into_iter()
                    .filter(|b| !scheme_ids.contains(&b.set_id))
                    .collect();
                for (slug, target) in targets {
                    let set_id = *slug_to_id
                        .get(slug)
                        .with_context(|| format!("规则集 {slug} 未就绪"))?;
                    merged.push(Binding {
                        set_id,
                        target: target.clone(),
                    });
                }
                if next.view(profile_id).bindings != merged.as_slice() {
                    next.bindings.insert(profile_id.clone(), merged);
                    if !advanced {
                        next.advance()?;
                        advanced = true;
                    }
                    refs_set.insert(profile_id.clone());
                }
            }
            let refs: Vec<String> = refs_set.iter().cloned().collect();
            let mut ref_payloads = BTreeMap::new();
            for profile in &profiles {
                if refs_set.contains(&profile.id) {
                    let payload = compile_catalog_payload(
                        &store,
                        &profiles,
                        &settings,
                        ingress,
                        &profile.id,
                        &next,
                    )?;
                    ref_payloads.insert(profile.id.clone(), payload);
                }
            }
            if running && !refs.is_empty() {
                let raw = read_runtime_config(&store.runtime().join("config.yaml"))?;
                let config = parse_managed_yaml(&raw)?;
                let owners = if effective_catalog.sets.is_empty() {
                    &next
                } else {
                    &effective_catalog
                };
                owners.protect_paths(
                    config.as_mapping().context("Invalid live mapping")?,
                    &store.runtime(),
                    settings.active_profile.as_deref().unwrap_or_default(),
                )?;
            }
            let probe = if !updated_sets.is_empty() {
                let probe_bindings: Vec<Binding> = updated_sets
                    .iter()
                    .map(|set| Binding {
                        set_id: set.id,
                        target: "DIRECT".into(),
                    })
                    .collect();
                let mut probe = yaml_serde::Mapping::new();
                probe.insert("strict".into(), true.into());
                inject_rule_sets(
                    &mut probe,
                    RuleSetView {
                        sets: &updated_sets,
                        bindings: &probe_bindings,
                    },
                )?;
                Some(serialize_managed_yaml(&probe)?)
            } else {
                None
            };
            let needs_catalog_save =
                advanced || !unchanged_ids.is_empty() || !failed_ids.is_empty();
            let next_catalog_json = serde_json::to_vec_pretty(&next)?;
            Ok((
                next,
                updated_sets,
                created_sets.clone(),
                refs,
                ref_payloads,
                probe,
                next_catalog_json,
                needs_catalog_save,
            ))
        })();
        match prep_result {
            Ok(tuple) => Ok(tuple),
            Err(error) => {
                for set in &created_sets {
                    cleanup_orphaned_snapshot(
                        &store,
                        &previous,
                        available_private.as_ref(),
                        &logs,
                        set,
                        None,
                    );
                }
                Err(error)
            }
        }
    })
    .await??;

    let validation_result = async {
        if let Some(probe) = &probe {
            prep.validation
                .validate_candidate(probe, &prep.store.runtime(), true)
                .await?;
        }
        let mut prevalidated = BTreeSet::new();
        for (profile, payload) in &ref_payloads {
            let selected = prep.settings.active_profile.as_deref() == Some(profile.as_str());
            let defer = selected
                && prep
                    .available_private
                    .as_ref()
                    .is_some_and(|avail| missing_in_available(avail, &next, profile));
            if !selected || defer || !prep.running {
                prep.validation
                    .validate_candidate(&payload.ordinary, &prep.store.runtime(), true)
                    .await?;
                super::desktop_application::validate_staged_application_rules_with(
                    payload,
                    &prep.validation,
                    &prep.store.runtime(),
                    true,
                )
                .await?;
                prevalidated.insert(profile.clone());
            }
        }
        Ok::<_, anyhow::Error>(prevalidated)
    }
    .await;

    let prevalidated = match validation_result {
        Ok(prevalidated) => prevalidated,
        Err(error) => {
            if !created_sets.is_empty() {
                let store = prep.store.clone();
                let previous = prep.previous.clone();
                let available_private = prep.available_private.clone();
                let logs = prep.validation.logs.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    for set in &created_sets {
                        cleanup_orphaned_snapshot(
                            &store,
                            &previous,
                            available_private.as_ref(),
                            &logs,
                            set,
                            None,
                        );
                    }
                })
                .await;
            }
            return Err(error);
        }
    };

    Ok(PreparedBatchRuleSetCommit {
        previous: prep.previous.clone(),
        next,
        updated_sets,
        created_sets,
        refs,
        ref_payloads,
        prevalidated,
        next_catalog_json,
        prep_input: prep,
        needs_catalog_save,
    })
}

impl Engine {
    fn cleanup_prepared_batch_snapshots(
        &self,
        prepared: &PreparedBatchRuleSetCommit,
        error: Option<&anyhow::Error>,
    ) {
        for set in &prepared.created_sets {
            cleanup_orphaned_snapshot(
                &self.store,
                &prepared.previous,
                self.private_rule_sets
                    .as_ref()
                    .map(|state| &state.available),
                &self.logs,
                set,
                error,
            );
        }
    }

    async fn commit_prepared_batch(
        &mut self,
        prepared: PreparedBatchRuleSetCommit,
    ) -> Result<Vec<RuleSetId>> {
        if !prepared.needs_catalog_save {
            return Ok(Vec::new());
        }
        if prepared.previous.generation == prepared.next.generation && prepared.refs.is_empty() {
            atomic_write(
                &self.store.root.join("rule-sets.json"),
                &prepared.next_catalog_json,
            )?;
            self.invalidate_views();
            return Ok(Vec::new());
        }
        let result = self
            .save_catalog_with_prepared(
                &prepared.previous,
                &prepared.next,
                &prepared.refs,
                Some(&prepared.ref_payloads),
                &prepared.prevalidated,
                Some(&prepared.next_catalog_json),
            )
            .await;
        if let Err(error) = result {
            self.cleanup_prepared_batch_snapshots(&prepared, Some(&error));
            return Err(error);
        }
        for set in &prepared.updated_sets {
            if let Ok(old) = prepared.previous.find(set.id)
                && old.snapshot_path() != set.snapshot_path()
            {
                self.retire_snapshot(old);
            }
        }
        Ok(prepared.updated_sets.iter().map(|set| set.id).collect())
    }
}

async fn download_https(
    url: &reqwest::Url,
    port: Option<crate::network::DownloadPorts>,
) -> Result<Vec<u8>> {
    ensure!(url.scheme() == "https" && url.has_host(), "需要 HTTPS URL");
    let mut last = None;
    let routes = crate::network::available_routes(port, "https");
    for (index, route) in routes.iter().enumerate() {
        for attempt in 0..2 {
            let retry_slow =
                peko_client_core::download::monitor_slow(index + 1 < routes.len(), attempt);
            match peko_client_core::config::rule_sets::download_snapshot_route(
                url, route, retry_slow,
            )
            .await
            {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    let retry = peko_client_core::download::retry_same_route(&error, attempt);
                    last = Some(error);
                    if !retry {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("没有可用下载路由")))
}

#[cfg(test)]
mod tests;
