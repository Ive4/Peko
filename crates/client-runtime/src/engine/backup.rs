use super::*;
use crate::config::{
    Language,
    backup::{
        BackupSelection, PortableSnapshot, RestorePlan, RestoreScope, UnavailableBackupSelection,
        read_zip, write_zip,
    },
    rule_sets::Catalog,
};
use crate::messages;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fs,
    future::Future,
    io::{ErrorKind, Read},
    path::Path,
};
use tokio::sync::{Mutex as OwnerMutex, watch};
use uuid::Uuid;

pub mod remote;
use remote::{BackupAuth, BackupDestination, BackupReceipt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePreview {
    pub ticket: Uuid,
    pub base_revision: u64,
    pub profiles_to_add: usize,
    pub profiles_to_update: usize,
    pub renamed: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Default)]
pub(super) struct RestoreSession {
    latest: Option<(Uuid, u64)>,
    pending: Option<PreparedRestore>,
}

struct PreparedRestore {
    preview: RestorePreview,
    base: [u8; 32],
    plan: RestorePlan,
    affected_profiles: BTreeSet<String>,
    active_payload: Option<String>,
    providers: BTreeMap<PathBuf, ProviderFingerprint>,
}

struct RestoreValidation {
    restore: PreparedRestore,
    store: Store,
    resources: PathBuf,
    catalog: Catalog,
    active: Option<String>,
    running: bool,
    language: Language,
}

#[derive(PartialEq, Eq)]
struct ProviderFingerprint {
    resolved: PathBuf,
    digest: [u8; 32],
}

fn expired() -> anyhow::Error {
    anyhow::anyhow!(messages::backup_expired(Language::SimplifiedChinese))
}

fn validation_failed(language: Language) -> anyhow::Error {
    anyhow::anyhow!(messages::backup_validation_failed(language))
}

fn archive_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        messages::backup_absolute_file(Language::SimplifiedChinese)
    );
    Ok(())
}

fn open_backup_file(path: &Path) -> std::io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn backup_transfer_directory(language: Language) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    let builder = builder.prefix("clash-remote-backup-");
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700))
    };
    builder
        .tempdir()
        .map_err(|_| anyhow::anyhow!(messages::backup_write_failed(language)))
}

async fn read_backup_archive(path: PathBuf, language: Language) -> Result<PortableSnapshot> {
    tokio::task::spawn_blocking(move || {
        let file = open_backup_file(&path)
            .map_err(|_| anyhow::anyhow!(messages::backup_read_failed(language)))?;
        read_zip(file).map_err(|_| anyhow::anyhow!(messages::backup_archive_invalid(language)))
    })
    .await?
}

async fn await_backup<T>(
    language: Language,
    disconnected: &mut Option<watch::Receiver<bool>>,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    if let Some(disconnected) = disconnected {
        tokio::select! {
            biased;
            _ = disconnected.wait_for(|flag| *flag) => bail!(messages::backup_cancelled(language)),
            result = operation => result,
        }
    } else {
        operation.await
    }
}

async fn await_backup_transfer<T>(
    language: Language,
    cancellation: &mut watch::Receiver<()>,
    disconnected: &mut Option<watch::Receiver<bool>>,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        _ = cancellation.changed() => bail!(messages::backup_transfer_cancelled(language)),
        _ = downloads::wait_for_disconnect(disconnected) => {
            bail!(messages::backup_transfer_cancelled(language))
        }
        result = operation => result,
    }
}

impl Engine {
    pub fn portable_snapshot(&self) -> Result<PortableSnapshot> {
        ensure!(!self.is_remote(), "backup capture requires the owner");
        self.settings.require_mutable()?;
        PortableSnapshot::from_store(&self.store, &self.settings)
    }

    pub async fn create_backup_file(shared: &Arc<OwnerMutex<Self>>, path: PathBuf) -> Result<()> {
        archive_path(&path)?;
        let (snapshot, language) = {
            let engine = shared.lock().await;
            let language = engine.settings.language.resolve_desktop();
            let snapshot = engine
                .portable_snapshot()
                .map_err(|_| anyhow::anyhow!(messages::backup_capture_failed(language)))?;
            (snapshot, language)
        };
        tokio::task::spawn_blocking(move || {
            let parent = path.parent().expect("absolute backup file has parent");
            let mut output = tempfile::NamedTempFile::new_in(parent)
                .map_err(|_| anyhow::anyhow!(messages::backup_write_failed(language)))?;
            write_zip(output.as_file_mut(), &snapshot)
                .map_err(|_| anyhow::anyhow!(messages::backup_write_failed(language)))?;
            output
                .as_file()
                .sync_all()
                .map_err(|_| anyhow::anyhow!(messages::backup_write_failed(language)))?;
            output.persist_noclobber(path).map_err(|error| {
                anyhow::anyhow!(if error.error.kind() == ErrorKind::AlreadyExists {
                    messages::backup_destination_exists(language)
                } else {
                    messages::backup_write_failed(language)
                })
            })?;
            Ok(())
        })
        .await?
    }

    pub async fn preview_backup_file(
        shared: &Arc<OwnerMutex<Self>>,
        path: PathBuf,
        scope: RestoreScope,
        disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<RestorePreview> {
        archive_path(&path)?;
        let (ticket, language) = {
            let mut engine = shared.lock().await;
            (
                engine.begin_restore()?,
                engine.settings.language.resolve_desktop(),
            )
        };
        let snapshot = read_backup_archive(path, language).await?;
        Self::finish_backup_preview(shared, ticket, snapshot, scope, language, disconnected).await
    }

    pub async fn upload_remote_backup(
        shared: &Arc<OwnerMutex<Self>>,
        destination: BackupDestination,
        auth: BackupAuth,
        mut disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<BackupReceipt> {
        let (language, mut cancellation) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            (
                engine.settings.language.resolve_desktop(),
                engine.backup_transfers.subscribe(),
            )
        };
        let staging = backup_transfer_directory(language)?;
        let archive = staging.path().join("backup.zip");
        Self::create_backup_file(shared, archive.clone()).await?;
        // Wait for the blocking file reads before the private temporary directory can be removed.
        let archive = remote::read_upload_archive(&destination, &archive)
            .await
            .map_err(|error| remote::localize_error(language, error))?;
        await_backup_transfer(language, &mut cancellation, &mut disconnected, async {
            remote::upload_archive(&destination, archive, auth)
                .await
                .map_err(|error| remote::localize_error(language, error))
        })
        .await
    }

    pub async fn preview_remote_backup(
        shared: &Arc<OwnerMutex<Self>>,
        receipt: BackupReceipt,
        scope: RestoreScope,
        auth: BackupAuth,
        disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<RestorePreview> {
        Self::preview_remote_backup_from(shared, scope, disconnected, move || async move {
            remote::download_archive(&receipt, auth).await
        })
        .await
    }

    async fn preview_remote_backup_from<F, Download>(
        shared: &Arc<OwnerMutex<Self>>,
        scope: RestoreScope,
        mut disconnected: Option<watch::Receiver<bool>>,
        download: F,
    ) -> Result<RestorePreview>
    where
        F: FnOnce() -> Download,
        Download: Future<Output = Result<Vec<u8>>>,
    {
        let (ticket, language, mut cancellation) = {
            let mut engine = shared.lock().await;
            (
                engine.begin_restore()?,
                engine.settings.language.resolve_desktop(),
                engine.backup_transfers.subscribe(),
            )
        };
        let archive =
            await_backup_transfer(language, &mut cancellation, &mut disconnected, async {
                download()
                    .await
                    .map_err(|error| remote::localize_error(language, error))
            })
            .await?;
        let staging = backup_transfer_directory(language)?;
        let snapshot = remote::stage_download(staging.path().join("backup.zip"), archive)
            .await
            .map_err(|error| remote::localize_error(language, error))?;
        await_backup_transfer(
            language,
            &mut cancellation,
            &mut disconnected,
            Self::finish_backup_preview(shared, ticket, snapshot, scope, language, None),
        )
        .await
    }

    async fn finish_backup_preview(
        shared: &Arc<OwnerMutex<Self>>,
        ticket: Uuid,
        snapshot: PortableSnapshot,
        scope: RestoreScope,
        language: Language,
        mut disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<RestorePreview> {
        if disconnected.as_ref().is_some_and(|flag| *flag.borrow()) {
            bail!(messages::backup_cancelled(language));
        }
        let validation = {
            let engine = shared.lock().await;
            engine.restore_validation(ticket, snapshot, scope)?
        };
        let restore = await_backup(language, &mut disconnected, validation.validate()).await?;
        shared.lock().await.accept_restore(restore)
    }

    pub async fn prepare_restore(
        &mut self,
        snapshot: PortableSnapshot,
        scope: RestoreScope,
    ) -> Result<RestorePreview> {
        let ticket = self.begin_restore()?;
        let validation = self.restore_validation(ticket, snapshot, scope)?;
        self.accept_restore(validation.validate().await?)
    }

    fn begin_restore(&mut self) -> Result<Uuid> {
        ensure!(!self.is_remote(), "restore preview requires the owner");
        self.settings.require_mutable()?;
        let ticket = Uuid::new_v4();
        self.restore = RestoreSession {
            latest: Some((ticket, self.view_revision())),
            pending: None,
        };
        Ok(ticket)
    }

    fn restore_validation(
        &self,
        ticket: Uuid,
        snapshot: PortableSnapshot,
        scope: RestoreScope,
    ) -> Result<RestoreValidation> {
        self.settings.require_mutable()?;
        ensure!(
            self.restore.latest == Some((ticket, self.view_revision())),
            expired()
        );
        match fs::symlink_metadata(self.store.root.join("settings.json")) {
            Ok(metadata) if metadata.is_file() => {
                self.require_current_override_settings()
                    .map_err(|_| expired())?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            _ => return Err(expired()),
        }
        ensure!(
            self.store
                .profiles()
                .is_ok_and(|profiles| profiles == self.profiles),
            expired()
        );
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let plan = RestorePlan::new(snapshot, scope, &self.settings, &self.profiles, now)?;
        let affected_profiles: BTreeSet<_> = plan
            .profiles
            .iter()
            .filter(|profile| plan.affects_profile(&self.settings, profile))
            .map(|profile| profile.id.clone())
            .collect();
        let active = self
            .settings
            .active_profile
            .clone()
            .filter(|id| affected_profiles.contains(id));
        let language = self.settings.language.resolve_desktop();
        let catalog = Catalog::load(&self.store.root).map_err(|_| validation_failed(language))?;
        let running = active.is_some() && self.running();
        if let Some(active) = &active {
            ensure!(
                !self.running() || !self.private_missing(&catalog, active),
                messages::backup_rule_set_restart_required(language)
            );
        }
        let base = self
            .restore_base(&affected_profiles)
            .map_err(|_| expired())?;
        let mut warnings = vec![messages::backup_local_assets_not_included(language).to_owned()];
        if plan.global_override.is_some() {
            let warning = if plan.settings.global_override_enabled {
                messages::backup_replace_enabled_override(language)
            } else {
                messages::backup_replace_disabled_override(language)
            };
            warnings.push(warning.to_owned());
        }
        let preview = RestorePreview {
            ticket,
            base_revision: self.view_revision(),
            profiles_to_add: plan.profiles_to_add,
            profiles_to_update: plan.profiles_to_update,
            renamed: plan.renamed.clone(),
            warnings,
        };
        Ok(RestoreValidation {
            restore: PreparedRestore {
                preview,
                base,
                plan,
                affected_profiles,
                active_payload: None,
                providers: BTreeMap::new(),
            },
            store: self.store.clone(),
            resources: self.resources.clone(),
            catalog,
            active,
            running,
            language,
        })
    }

    fn accept_restore(&mut self, restore: PreparedRestore) -> Result<RestorePreview> {
        self.settings.require_mutable()?;
        ensure!(
            self.restore.latest == Some((restore.preview.ticket, restore.preview.base_revision))
                && self.view_revision() == restore.preview.base_revision
                && self
                    .restore_base(&restore.affected_profiles)
                    .is_ok_and(|base| base == restore.base)
                && restore.providers_are_current(&self.store.runtime()),
            expired()
        );
        let result = restore.preview.clone();
        self.restore.pending = Some(restore);
        Ok(result)
    }

    pub async fn apply_restore(&mut self, ticket: Uuid, expected: u64) -> Result<()> {
        if self
            .remote_mutate(ControlCommand::BackupApply { ticket, expected })
            .await?
        {
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        self.settings.require_mutable()?;
        ensure!(
            self.restore
                .pending
                .as_ref()
                .is_some_and(|restore| restore.preview.ticket == ticket),
            expired()
        );
        let restore = self
            .restore
            .pending
            .take()
            .expect("matching restore ticket");
        ensure!(
            restore.preview.base_revision == expected
                && expected == self.view_revision()
                && self
                    .restore_base(&restore.affected_profiles)
                    .is_ok_and(|base| base == restore.base)
                && restore.providers_are_current(&self.store.runtime()),
            expired()
        );
        let PreparedRestore {
            plan,
            active_payload,
            ..
        } = restore;
        if !plan.has_changes(&self.settings) {
            return Ok(());
        }
        let language = self.settings.language.resolve_desktop();
        let mut transaction = plan
            .stage(&self.store, &self.settings)
            .map_err(|_| anyhow::anyhow!(messages::backup_stage_failed(language)))?;
        if let Some(payload) = &active_payload {
            let catalog =
                Catalog::load(&self.store.root).map_err(|_| validation_failed(language))?;
            let active = self.settings.active_profile.clone();
            self.commit_profile_with_catalog(
                transaction,
                &super::ProfilePayload::plain(payload.clone()),
                active.as_deref(),
                ProfileCommitMode::BackupRestore,
                &catalog,
                &catalog,
            )
            .await?;
        } else {
            transaction.prepare()?;
            if let Err(error) = transaction.commit_with_logs(&self.logs) {
                return Err(
                    Recovery::after_attempt(transaction.rollback().is_ok(), true)
                        .with_failure(ApplyStage::Commit, &error),
                );
            }
        }
        self.settings = plan.settings;
        self.profiles = plan.profiles;
        self.subscription_failure = None;
        self.subscription_updates.cancel();
        self.invalidate_views();
        Ok(())
    }

    fn restore_base(&self, affected_profiles: &BTreeSet<String>) -> Result<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(Sha256::digest(serde_json::to_vec(&self.settings)?));
        hash.update(Sha256::digest(serde_json::to_vec(&self.profiles)?));
        for name in [
            "settings.json",
            "profiles.json",
            "merge.yaml",
            "rule-sets.json",
            "runtime/config.yaml",
        ] {
            hash_backup_input(&mut hash, &self.store.root.join(name))?;
        }
        for id in affected_profiles {
            hash_backup_input(&mut hash, &self.store.profile_path(id)?)?;
        }
        if let Some(id) = &self.settings.active_profile
            && !affected_profiles.contains(id)
        {
            hash_backup_input(&mut hash, &self.store.profile_path(id)?)?;
        }
        Ok(hash.finalize().into())
    }

    pub(super) async fn validate_private_backup_payload(&self, payload: &str) -> Result<()> {
        let language = self.settings.language.resolve_desktop();
        let core = self.core().map_err(|_| validation_failed(language))?;
        validate_private_payload(&core, &self.store.runtime(), payload, language).await
    }

    pub(super) async fn backup_selections(&self) -> Result<Vec<BackupSelection>> {
        BackupSelection::capture(&self.api).await
    }

    pub(super) async fn replay_backup_selections(
        &self,
        selections: &[BackupSelection],
        restoring: bool,
    ) -> Result<()> {
        BackupSelection::replay(&self.api, selections, restoring)
            .await
            .map_err(|error| {
                if error.is::<UnavailableBackupSelection>() {
                    validation_failed(self.settings.language.resolve_desktop())
                } else {
                    error
                }
            })
    }
}

fn hash_backup_input(hash: &mut Sha256, path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            let (digest, _) = peko_client_core::file_hash::hash_file(path)?;
            hash.update([1]);
            hash.update(digest.as_bytes());
        }
        Err(error) if error.kind() == ErrorKind::NotFound => hash.update([0]),
        _ => bail!("配置文件无法读取"),
    }
    Ok(())
}

impl PreparedRestore {
    fn providers_are_current(&self, runtime: &Path) -> bool {
        self.providers.is_empty()
            || runtime.canonicalize().is_ok_and(|root| {
                self.providers.iter().all(|(path, expected)| {
                    ProviderFingerprint::read(&root, path).is_ok_and(|found| found == *expected)
                })
            })
    }
}

impl ProviderFingerprint {
    fn read(root: &Path, path: &Path) -> std::io::Result<Self> {
        // Match the pinned core's maximum accepted local provider payload.
        const LIMIT: u64 = 128 * 1024 * 1024;
        let resolved = root.join(path).canonicalize()?;
        if !resolved.starts_with(root) {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "provider outside runtime directory",
            ));
        }
        let file = open_backup_file(&resolved)?;
        if file.metadata()?.len() > LIMIT {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "provider exceeds Meow file limit",
            ));
        }
        let mut file = file.take(LIMIT + 1);
        let mut buffer = [0u8; 64 * 1024];
        let mut hash = Sha256::new();
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hash.update(&buffer[..read]);
        }
        if file.limit() == 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "provider exceeds Meow file limit",
            ));
        }
        Ok(Self {
            resolved,
            digest: hash.finalize().into(),
        })
    }
}

impl RestoreValidation {
    async fn validate(mut self) -> Result<PreparedRestore> {
        let plan = &self.restore.plan;
        if self.restore.affected_profiles.is_empty() {
            return Ok(self.restore);
        }
        let core =
            assets::core_path(&self.resources).map_err(|_| validation_failed(self.language))?;
        let runtime = self.store.runtime();
        if self.running {
            let previous = read_runtime_config(&runtime.join("config.yaml"))
                .map_err(|_| validation_failed(self.language))?;
            observe_local_providers(
                &runtime,
                &previous,
                self.language,
                &mut self.restore.providers,
            )?;
        }
        let global_override = if !plan.settings.global_override_enabled {
            None
        } else if let Some(text) = &plan.global_override {
            Some(
                overrides::GlobalOverride::parse(text)
                    .map_err(|_| validation_failed(self.language))?,
            )
        } else {
            overrides::GlobalOverride::applied(&self.store, true, false)
                .map_err(|_| validation_failed(self.language))?
        };
        for profile in &plan.profiles {
            let id = &profile.id;
            if !self.restore.affected_profiles.contains(id) {
                continue;
            }
            let stored_source;
            let source = if let Some(source) = plan.sources.get(id) {
                source
            } else {
                stored_source = read_profile(&self.store.profile_path(id)?)
                    .map_err(|_| validation_failed(self.language))?;
                &stored_source
            };
            let payload =
                self.payload(id, source, profile.is_default(), global_override.as_ref())?;
            observe_local_providers(
                &runtime,
                &payload,
                self.language,
                &mut self.restore.providers,
            )?;
            validate_private_payload(&core, &runtime, &payload, self.language).await?;
            if self.active.as_ref() == Some(id) {
                self.restore.active_payload = Some(payload);
            }
        }
        Ok(self.restore)
    }

    fn payload(
        &self,
        id: &str,
        source: &str,
        builtin: bool,
        global_override: Option<&overrides::GlobalOverride>,
    ) -> Result<String> {
        for binding in self.catalog.view(id).bindings {
            self.catalog
                .find(binding.set_id)
                .and_then(|set| set.snapshot_bytes(&self.store.runtime()))
                .map_err(|_| anyhow::anyhow!(messages::backup_provider_missing(self.language)))?;
        }
        Engine::profile_payload_with_catalog(
            &self.store,
            source,
            &self.restore.plan.settings,
            id,
            builtin,
            global_override,
            &self.catalog,
        )
        .map_err(|_| validation_failed(self.language))
    }
}

fn observe_local_providers(
    runtime: &Path,
    payload: &str,
    language: Language,
    observed: &mut BTreeMap<PathBuf, ProviderFingerprint>,
) -> Result<()> {
    let map = crate::config::rule_sets::parse_managed_yaml(payload)
        .map_err(|_| validation_failed(language))?;
    let missing = || anyhow::anyhow!(messages::backup_provider_missing(language));
    let root = runtime.canonicalize().map_err(|_| missing())?;
    for section in ["rule-providers", "proxy-providers"] {
        if let Some(providers) = map[section].as_mapping() {
            for provider in providers.values() {
                if provider["type"].as_str() == Some("file") {
                    let path = provider["path"].as_str().ok_or_else(missing)?;
                    if let Entry::Vacant(entry) = observed.entry(PathBuf::from(path)) {
                        let input =
                            ProviderFingerprint::read(&root, entry.key()).map_err(|_| missing())?;
                        entry.insert(input);
                    }
                }
            }
        }
    }
    Ok(())
}

async fn validate_private_payload(
    core: &Path,
    runtime: &Path,
    payload: &str,
    language: Language,
) -> Result<()> {
    // Meow's offline check reads providers from -d, while the temporary YAML
    // can live outside the Store. Do not publish or log the compiler output.
    let (status, _, _) = Engine::run_validation(
        Engine::validation_for_core(core),
        payload,
        runtime,
        &std::env::temp_dir(),
    )
    .await
    .map_err(|_| validation_failed(language))?;
    ensure!(status.success(), validation_failed(language));
    Ok(())
}

#[cfg(test)]
mod tests;
