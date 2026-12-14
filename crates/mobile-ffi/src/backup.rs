use super::{
    Session, core, effective_ipv6, mobile_runtime_with_override, profile_rule_document,
    validate_custom_rule_references,
};
use anyhow::{Context, Result, ensure};
use peko_client_core::{
    api::Api,
    config::{
        Profile, Settings,
        backup::{BackupSelection, PortableSnapshot, RestorePlan, RestoreScope},
        documents::Recovery,
        overrides, read_profile, read_runtime_config, rule_sets,
    },
    rule_manager::ProfileRules,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const FILE_LIMIT: u64 = 128 * 1024 * 1024;
const CONTROLLER_WINDOW: Duration = Duration::from_secs(12);

pub struct BackupRestoreSummary {
    pub scope: RestoreScope,
    pub profiles_to_add: usize,
    pub profiles_to_update: usize,
    pub renamed: Vec<String>,
}

pub struct PreparedBackupRestore {
    pub summary: BackupRestoreSummary,
    ticket: Uuid,
    plan: RestorePlan,
    settings: Settings,
    profiles: Vec<Profile>,
    stamps: StampSet,
    running: bool,
    generation: Option<u64>,
    active_payload: Option<String>,
    old_payload: Option<String>,
}

impl PreparedBackupRestore {
    pub fn ticket(&self) -> Uuid {
        self.ticket
    }

    pub fn matches_ticket(&self, value: &str) -> bool {
        Uuid::parse_str(value).is_ok_and(|ticket| ticket == self.ticket)
    }

    pub fn changes_ipv6(&self) -> bool {
        self.plan.settings.ipv6 != self.settings.ipv6
    }
}

#[derive(Debug)]
pub struct PreviewExpired;

impl fmt::Display for PreviewExpired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("备份预览已过期，请重新选择文件")
    }
}

impl std::error::Error for PreviewExpired {}

struct ActiveBackup {
    runtime: tokio::runtime::Runtime,
    api: Api,
    selections: Vec<BackupSelection>,
}

impl Session {
    pub fn portable_backup(&self) -> Result<PortableSnapshot> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        PortableSnapshot::from_store(&self.store, &self.settings)
    }

    pub fn prepare_backup_restore(
        &self,
        snapshot: PortableSnapshot,
        scope: RestoreScope,
    ) -> Result<PreparedBackupRestore> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let plan = RestorePlan::new(snapshot, scope, &self.settings, &self.profiles, now)?;
        self.check_backup_rule_draft(&plan)?;
        let active = self.profile();
        let runtime = self.store.runtime();
        let mut stamps = StampSet::new(&self.store.root, &runtime)?;
        for name in [
            "settings.json",
            "profiles.json",
            "merge.yaml",
            "rule-sets.json",
        ] {
            stamps.record(&self.store.root.join(name), false)?;
        }
        let affected = |profile: &Profile| plan.affects_profile(&self.settings, profile);
        let old_payload = (self.running && affected(active))
            .then(|| read_runtime_config(&runtime.join("config.yaml")))
            .transpose()?;
        let generation = if old_payload.is_some() {
            self.backup_generation()?
        } else {
            None
        };
        if let Some(old_payload) = &old_payload {
            stamps.record(&runtime.join("config.yaml"), true)?;
            stamps.providers(old_payload)?;
        }

        let candidate_override = plan
            .global_override
            .as_deref()
            .filter(|_| plan.settings.global_override_enabled)
            .map(overrides::GlobalOverride::parse)
            .transpose()?;
        let mut active_payload = None;
        for profile in plan.profiles.iter().filter(|profile| affected(profile)) {
            let id = profile.id.as_str();
            let path = self.store.profile_path(id)?;
            stamps.record(&path, false)?;
            let builtin = profile.is_default();
            let existing;
            let source = if let Some(source) = plan.sources.get(id) {
                source
            } else {
                existing = read_profile(&path)?;
                &existing
            };
            let payload = if let Some(overlay) = candidate_override.as_ref().filter(|_| !builtin) {
                mobile_runtime_with_override(
                    &self.store,
                    source,
                    &plan.settings,
                    id,
                    builtin,
                    Some(overlay),
                )?
            } else {
                super::mobile_runtime(&self.store, source, &plan.settings, id, builtin)?
            };
            validate_custom_rule_references(
                &payload,
                &ProfileRules::for_profile(&plan.settings, id, builtin),
            )?;
            let payload = self.application_runtime(source, &payload, &plan.settings, id)?;
            stamps.providers(&payload)?;
            self.native.validate_backup_runtime(&runtime, &payload)?;
            if active.id == id {
                active_payload = Some(payload);
            }
        }
        // Detect out-of-band edits even when an existing session has not sampled them.
        self.check_backup_store()?;
        ensure!(stamps.matches(), PreviewExpired);
        Ok(PreparedBackupRestore {
            summary: BackupRestoreSummary {
                scope,
                profiles_to_add: plan.profiles_to_add,
                profiles_to_update: plan.profiles_to_update,
                renamed: plan.renamed.clone(),
            },
            ticket: Uuid::new_v4(),
            settings: self.settings.clone(),
            profiles: self.profiles.clone(),
            running: self.running,
            generation,
            plan,
            stamps,
            active_payload,
            old_payload,
        })
    }

    /// Consume a prepared candidate. The UI checks the exact displayed ticket first.
    pub fn apply_backup_restore(&mut self, prepared: PreparedBackupRestore) -> Result<()> {
        self.check_backup_preview(&prepared)?;
        if !prepared.plan.has_changes(&self.settings) {
            return Ok(());
        }

        let needs_reload = self.running
            && prepared.active_payload.as_deref().is_some_and(|payload| {
                prepared.old_payload.as_deref() != Some(payload)
                    || effective_ipv6(&prepared.plan.settings) != effective_ipv6(&self.settings)
            });
        if !needs_reload {
            return self.commit_backup_restore(prepared, None);
        }

        // The Activity may shut down its async worker at any await point.
        // Keep the synchronous transaction together while using the controller.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    let api = Api::new(&self.settings)?;
                    let selections = runtime.block_on(async {
                        tokio::time::timeout(CONTROLLER_WINDOW, BackupSelection::capture(&api))
                            .await?
                    })?;
                    self.check_backup_preview(&prepared)?;
                    self.commit_backup_restore(
                        prepared,
                        Some(ActiveBackup {
                            runtime,
                            api,
                            selections,
                        }),
                    )
                })
                .join()
                .map_err(|_| anyhow::anyhow!("备份恢复任务异常"))?
        })
    }

    fn check_backup_preview(&self, prepared: &PreparedBackupRestore) -> Result<()> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        ensure!(
            prepared.settings == self.settings
                && prepared.profiles == self.profiles
                && prepared.running == self.running
                && prepared.stamps.matches(),
            PreviewExpired
        );
        self.check_backup_store()?;
        self.check_backup_rule_draft(&prepared.plan)?;
        if let Some(generation) = prepared.generation {
            ensure!(
                self.backup_generation()? == Some(generation),
                PreviewExpired
            );
        }
        Ok(())
    }

    fn commit_backup_restore(
        &mut self,
        prepared: PreparedBackupRestore,
        controller: Option<ActiveBackup>,
    ) -> Result<()> {
        let plan = prepared.plan;
        let rule_profile = &self.rule_profile;
        let document = plan
            .sources
            .get(rule_profile)
            .map(|raw| profile_rule_document(&self.store, &plan.settings, rule_profile, false, raw))
            .transpose()?;
        let route = prepared
            .active_payload
            .as_deref()
            .map(core::active_route::root)
            .transpose()?;
        let mut transaction = plan.stage(&self.store, &self.settings)?;
        if let Some(payload) = prepared.active_payload.as_deref() {
            transaction.stage(
                &self.store.runtime().join("config.yaml"),
                payload.as_bytes(),
            )?;
        }
        transaction.prepare()?;

        let mut rollback_generation = prepared.generation;
        let result = (|| {
            if let Some(controller) = &controller {
                let payload = prepared
                    .active_payload
                    .as_deref()
                    .expect("active restore payload");
                rollback_generation =
                    self.reload_backup(payload, &plan.settings, prepared.generation)?;
                self.replay_backup(controller, rollback_generation, false)?;
            }
            transaction.commit()
        })();
        if let Err(error) = result {
            let files = transaction.rollback().is_ok();
            if error.is::<PreviewExpired>() {
                return if files {
                    Err(error)
                } else {
                    Err(Recovery::FilesFailed.into())
                };
            }
            let runtime = controller.as_ref().is_none_or(|controller| {
                let payload = prepared
                    .old_payload
                    .as_deref()
                    .expect("previous active payload");
                self.reload_backup(payload, &self.settings, rollback_generation)
                    .and_then(|generation| self.replay_backup(controller, generation, true))
                    .is_ok()
            });
            return Err(Recovery::after_attempt(files, runtime).into());
        }

        self.profiles = plan.profiles;
        self.settings = plan.settings;
        if let Some(document) = document {
            self.rule_document = document;
            self.draft = ProfileRules::for_profile(&self.settings, &self.rule_profile, false)
                .as_ref()
                .clone();
        }
        if let Some(route) = route {
            self.route = route;
            self.node.clear();
            self.clear_snapshot();
        }
        Ok(())
    }

    fn replay_backup(
        &self,
        controller: &ActiveBackup,
        generation: Option<u64>,
        restoring: bool,
    ) -> Result<()> {
        if generation.is_some() {
            ensure!(self.backup_generation()? == generation, "内核配置已变更");
        }
        controller.runtime.block_on(async {
            tokio::time::timeout(
                CONTROLLER_WINDOW,
                BackupSelection::replay(&controller.api, &controller.selections, restoring),
            )
            .await?
        })?;
        if generation.is_some() {
            ensure!(self.backup_generation()? == generation, "内核配置已变更");
        }
        Ok(())
    }

    fn check_backup_store(&self) -> Result<()> {
        ensure!(
            self.store.read_settings()? == self.settings && self.store.profiles()? == self.profiles,
            PreviewExpired
        );
        Ok(())
    }

    fn check_backup_rule_draft(&self, plan: &RestorePlan) -> Result<()> {
        let saved = ProfileRules::for_profile(
            &self.settings,
            &self.rule_profile,
            self.profile_builtin(&self.rule_profile),
        );
        ensure!(
            !plan.sources.contains_key(&self.rule_profile) || self.draft == *saved,
            "请先应用或放弃当前规则修改"
        );
        Ok(())
    }

    pub(super) fn backup_generation(&self) -> Result<Option<u64>> {
        Ok(self.native.request(json!({"op":"backup-generation"}))?["generation"].as_u64())
    }

    pub(super) fn reload_backup(
        &self,
        payload: &str,
        settings: &Settings,
        generation: Option<u64>,
    ) -> Result<Option<u64>> {
        let reply = self.native.request(json!({
            "op":"reload", "config":payload, "ipv6":effective_ipv6(settings), "backup_generation":generation,
        }))?;
        ensure!(reply["expired"] != true, PreviewExpired);
        let current = reply["generation"].as_u64();
        ensure!(
            generation.is_none() || current.is_some(),
            "未能确认备份恢复使用的内核代次"
        );
        Ok(current)
    }
}

#[derive(PartialEq, Eq)]
struct Fingerprint {
    resolved: PathBuf,
    digest: (String, u64),
}

pub(super) struct StampSet {
    root: PathBuf,
    runtime: PathBuf,
    files: BTreeMap<PathBuf, (PathBuf, Option<Fingerprint>)>,
}

impl StampSet {
    pub(super) fn new(root: &Path, runtime: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        let runtime = runtime.canonicalize()?;
        ensure!(runtime.starts_with(&root), "运行目录无效");
        Ok(Self {
            root,
            runtime,
            files: BTreeMap::new(),
        })
    }

    pub(super) fn record(&mut self, path: &Path, required: bool) -> Result<()> {
        let prefix = if required && path.starts_with(&self.runtime) {
            &self.runtime
        } else {
            &self.root
        };
        let stamp = self
            .files
            .entry(path.into())
            .or_insert_with(|| (prefix.clone(), None));
        if stamp.1.is_none() {
            stamp.1 = fingerprint(path, &stamp.0)?;
        }
        ensure!(!required || stamp.1.is_some(), "备份依赖的本地文件不存在");
        Ok(())
    }

    pub(super) fn providers(&mut self, payload: &str) -> Result<()> {
        let value = rule_sets::parse_compiled_payload(payload)?;
        for section in ["rule-providers", "proxy-providers"] {
            if let Some(providers) = value[section].as_mapping() {
                for provider in providers.values() {
                    if provider["type"].as_str() != Some("file") {
                        continue;
                    }
                    let path = self.runtime.join(
                        provider["path"]
                            .as_str()
                            .context("本地提供者需要有效文件路径")?,
                    );
                    ensure!(
                        path.starts_with(&self.runtime),
                        "本地提供者必须保存在运行目录中"
                    );
                    self.record(&path, true)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn matches(&self) -> bool {
        self.files.iter().all(|(path, (prefix, expected))| {
            fingerprint(path, prefix).is_ok_and(|candidate| candidate == *expected)
        })
    }
}

fn fingerprint(path: &Path, prefix: &Path) -> Result<Option<Fingerprint>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.is_file() && metadata.len() <= FILE_LIMIT,
        "备份依赖的本地文件无效"
    );
    let resolved = path.canonicalize()?;
    ensure!(resolved.starts_with(prefix), "本地文件不在运行目录中");
    let digest = core::file_hash::hash_file(&resolved)?;
    ensure!(digest.1 <= FILE_LIMIT, "备份依赖的本地文件过大");
    Ok(Some(Fingerprint { resolved, digest }))
}
