use super::{Engine, ProfileCommitMode};
use crate::{
    config::{
        PROFILE_LIMIT, RUNTIME_LIMIT, Settings, Store, overrides, read_profile, rule_sets::Catalog,
    },
    network::{DownloadPorts, available_routes, request_error},
    profile_script_worker,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use peko_client_core::config::profile_extensions::{
    AppliedProfileExtension, ExtensionDiff, MAX_SCRIPT_BYTES, ProfileExtension, ProviderSource,
    ScriptApproval, ScriptDraft, profile_extension_diff, validate_profile_extension_references,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;
use yaml_serde::Mapping;

const STALE: &str = "订阅扩展预览已失效，请重新预览";
const INVALID: &str = "订阅扩展候选未通过内核校验";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileExtensionDocument {
    pub draft: ProfileExtension,
    pub base_revision: u64,
    pub editable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileExtensionPreviewResult {
    pub diff: ExtensionDiff,
    pub base_revision: u64,
    pub sha256: String,
}

pub(super) struct PreparedProfileExtension {
    profile_id: String,
    draft: ProfileExtension,
    baseline: [u8; 32],
    materials: ExtensionMaterials,
    payload: String,
    pinned_len: usize,
    global_site_len: usize,
    preview: ProfileExtensionPreviewResult,
}

impl PreparedProfileExtension {
    pub(super) fn require_current(&self, owner: &Engine) -> Result<()> {
        owner.require_current_extension(
            &self.profile_id,
            &self.draft,
            self.preview.base_revision,
            self.baseline,
        )?;
        Ok(())
    }
}

struct ExtensionInputs {
    original: String,
    local_sources: BTreeMap<Uuid, String>,
    script: Option<String>,
    baseline: [u8; 32],
}

struct ExtensionMaterials {
    source: String,
    provider_sources: BTreeMap<Uuid, String>,
}

impl Engine {
    pub fn save_script_draft(&mut self, draft: ScriptDraft) -> Result<()> {
        self.settings.require_mutable()?;
        self.store.save_script_draft(&draft)
    }

    pub fn read_approved_script(&self, approval: &ScriptApproval) -> Result<String> {
        self.store.read_approved_script(approval)
    }

    pub fn profile_extension_document(&self, id: &str) -> Result<ProfileExtensionDocument> {
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .context("订阅不存在")?;
        Ok(ProfileExtensionDocument {
            draft: self
                .settings
                .profile_extensions
                .get(id)
                .map(|entry| entry.draft.clone())
                .unwrap_or_default(),
            base_revision: self.view_revision(),
            editable: !profile.is_default() && self.settings.claude_protection.is_none(),
        })
    }

    pub async fn fetch_profile_script(
        shared: &Arc<Mutex<Self>>,
        url: Url,
        script_id: Option<Uuid>,
        mut disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<ScriptDraft> {
        require_https(&url)?;
        let (mut job, ports) = {
            let owner = shared.lock().await;
            owner.settings.require_mutable()?;
            (
                owner.subscription_updates.begin("订阅正在更新，请稍候")?,
                owner.download_ports_for_extension(),
            )
        };
        let source = job
            .download(download_script(&url, ports), &mut disconnected)
            .await?;
        let draft = ScriptDraft {
            id: script_id.unwrap_or_else(Uuid::new_v4),
            content_sha256: hex(Sha256::digest(source.as_bytes())),
            source,
            origin: Some(url),
        };
        let mut owner = shared.lock().await;
        job.ensure_current(&disconnected)?;
        owner.save_script_draft(draft.clone())?;
        Ok(draft)
    }

    pub async fn preview_profile_extension(
        shared: &Arc<Mutex<Self>>,
        profile_id: String,
        draft: ProfileExtension,
        expected: u64,
        mut disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<ProfileExtensionPreviewResult> {
        let (mut job, inputs, ports) = {
            let mut owner = shared.lock().await;
            ensure!(!owner.is_remote(), "订阅扩展预览需要由后台所有者处理");
            owner.settings.require_mutable()?;
            ensure!(owner.view_revision() == expected, STALE);
            let job = owner.subscription_updates.begin("订阅正在更新，请稍候")?;
            owner.extension_preview = None;
            let inputs = owner.extension_inputs(&profile_id, &draft)?;
            (job, inputs, owner.download_ports_for_extension())
        };
        let ExtensionInputs {
            original,
            local_sources,
            script,
            baseline,
        } = inputs;
        let provider_sources = job
            .download(
                complete_provider_sources(&draft, local_sources, ports),
                &mut disconnected,
            )
            .await?;
        let materials = job
            .download(
                ExtensionMaterials::compose(&original, &draft, provider_sources, script.as_deref()),
                &mut disconnected,
            )
            .await?;
        let ((payload, pinned_len, global_site_len), resources, directory, api) = {
            let owner = shared.lock().await;
            job.ensure_current(&disconnected)?;
            owner.require_current_extension(&profile_id, &draft, expected, baseline)?;
            (
                owner.extension_payload_segments(&profile_id, &materials.source)?,
                owner.resources.clone(),
                owner.store.runtime(),
                owner.running().then(|| owner.api.clone()),
            )
        };
        job.download(
            check_extension_payload(&resources, &directory, api.as_ref(), &payload),
            &mut disconnected,
        )
        .await?;
        let preview = ProfileExtensionPreviewResult {
            diff: profile_extension_diff(&original, &materials.source)?,
            base_revision: expected,
            sha256: preview_digest(baseline, &draft, &materials, &payload)?,
        };
        let mut owner = shared.lock().await;
        job.ensure_current(&disconnected)?;
        owner.require_current_extension(&profile_id, &draft, expected, baseline)?;
        owner.extension_preview = Some(PreparedProfileExtension {
            profile_id,
            draft,
            baseline,
            materials,
            payload,
            pinned_len,
            global_site_len,
            preview: preview.clone(),
        });
        Ok(preview)
    }

    pub async fn apply_profile_extension(
        &mut self,
        profile_id: &str,
        draft: ProfileExtension,
        expected: u64,
        preview_sha256: &str,
    ) -> Result<()> {
        self.settings.require_mutable()?;
        ensure!(
            self.extension_preview
                .as_ref()
                .is_some_and(|pending| pending.profile_id == profile_id
                    && pending.draft == draft
                    && pending.preview.base_revision == expected
                    && pending.preview.sha256 == preview_sha256),
            STALE
        );
        let pending = self
            .extension_preview
            .take()
            .expect("matching extension preview");
        let _transition = self.store.protection_transition_lock()?;
        let original =
            self.require_current_extension(profile_id, &draft, expected, pending.baseline)?;
        let (fresh_payload, pinned_len, global_site_len) =
            self.extension_payload_segments(profile_id, &pending.materials.source)?;
        ensure!(
            fresh_payload == pending.payload
                && pinned_len == pending.pinned_len
                && global_site_len == pending.global_site_len,
            STALE
        );

        let mut settings = self.settings.clone();
        if draft == ProfileExtension::default() {
            settings.profile_extensions.remove(profile_id);
        } else {
            let stored = pending
                .materials
                .persist(&self.store, profile_id, &original, draft)?;
            settings
                .profile_extensions
                .insert(profile_id.into(), Arc::new(stored));
        }
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        let active = self
            .settings
            .active_profile
            .clone()
            .filter(|id| id == profile_id);
        let payload = super::ProfilePayload::compile_with_segments(
            &self.store,
            Some(self.profiles.as_slice()),
            &pending.materials.source,
            pending.payload.clone(),
            pinned_len,
            global_site_len,
            &settings,
            profile_id,
            self.desktop_rule_ingress(),
        )?;
        self.commit_profile_extension(transaction, &payload, active.as_deref(), Some(&pending))
            .await?;
        self.settings = settings;
        self.subscription_updates.cancel();
        self.invalidate_views();
        Ok(())
    }

    pub fn cancel_profile_extension(&mut self, preview_sha256: &str) {
        if self
            .extension_preview
            .as_ref()
            .is_some_and(|pending| pending.preview.sha256 == preview_sha256)
        {
            self.extension_preview = None;
        }
    }

    /// A refresh may re-run only the already approved script. Remote provider
    /// snapshots remain at their reviewed versions until an explicit preview.
    pub(super) async fn refresh_profile_extension(
        &self,
        id: &str,
        raw: &str,
        next: &mut Settings,
    ) -> Result<()> {
        let Some(entry) = self
            .settings
            .profile_extensions
            .get(id)
            .filter(|entry| entry.draft.requires_snapshot())
        else {
            return Ok(());
        };
        let inputs = self.extension_inputs(id, &entry.draft)?;
        let mut sources = inputs.local_sources;
        if let Some(custom) = &entry.draft.custom {
            for provider in &custom.providers {
                if matches!(provider.source, ProviderSource::Https { .. }) {
                    let digest = entry
                        .provider_sha256(provider.id)
                        .context("节点来源快照缺失，请重新预览")?;
                    let raw = self
                        .store
                        .read_profile_provider_snapshot(provider.id, digest)?;
                    sources.insert(provider.id, raw);
                }
            }
        }
        let materials =
            ExtensionMaterials::compose(raw, &entry.draft, sources, inputs.script.as_deref())
                .await?;
        let payload = self.extension_payload(id, &materials.source)?;
        self.validate_profile_extension_payload(&payload).await?;
        let record = materials.persist(&self.store, id, raw, entry.draft.clone())?;
        next.profile_extensions.insert(id.into(), Arc::new(record));
        Ok(())
    }

    fn extension_inputs(&self, id: &str, draft: &ProfileExtension) -> Result<ExtensionInputs> {
        let document = self.profile_extension_document(id)?;
        ensure!(document.editable, "当前订阅不可修改扩展");
        draft.validate_sources()?;
        let original = read_profile(&self.store.profile_path(id)?)?;
        let script = draft
            .active_script()?
            .map(|approval| self.read_approved_script(approval))
            .transpose()?;
        let mut local_sources = BTreeMap::new();
        let mut total_bytes = 0;
        if let Some(custom) = &draft.custom {
            for (index, provider) in custom.providers.iter().enumerate() {
                match &provider.source {
                    ProviderSource::ProfileSnapshot { profile_id } => {
                        ensure!(
                            profile_id != id
                                && self
                                    .profiles
                                    .iter()
                                    .any(|profile| profile.id == *profile_id),
                            "providers[{}] 引用的本地订阅不存在或引用了自身",
                            index + 1,
                        );
                        let raw = read_profile(&self.store.profile_path(profile_id)?)
                            .map_err(|_| anyhow!("providers[{}] 无法读取本地订阅", index + 1))?;
                        total_bytes += raw.len();
                        ensure!(total_bytes <= PROFILE_LIMIT, "节点来源合计超过 10 MiB 限制");
                        ensure!(
                            local_sources.insert(provider.id, raw).is_none(),
                            "节点来源 ID 重复"
                        );
                    }
                    ProviderSource::Https { url } => require_https(url)?,
                }
            }
        }
        let mut hash = Sha256::new();
        hash.update(serde_json::to_vec(&(
            &self.settings,
            &self.profiles,
            self.child.as_ref().and_then(|child| child.id()),
        ))?);
        hash.update(Sha256::digest(original.as_bytes()));
        if let Some(script) = &script {
            hash.update(Sha256::digest(script.as_bytes()));
        }
        for (id, source) in &local_sources {
            hash.update(id.as_bytes());
            hash.update(Sha256::digest(source.as_bytes()));
        }
        for name in [
            "settings.json",
            "profiles.json",
            "merge.yaml",
            "rule-sets.json",
        ] {
            hash.update(file_digest(&self.store.root.join(name))?);
        }
        Ok(ExtensionInputs {
            original,
            local_sources,
            script,
            baseline: hash.finalize().into(),
        })
    }

    fn require_current_extension(
        &self,
        id: &str,
        draft: &ProfileExtension,
        revision: u64,
        baseline: [u8; 32],
    ) -> Result<String> {
        self.settings.require_mutable()?;
        ensure!(revision == self.view_revision(), STALE);
        let inputs = self
            .extension_inputs(id, draft)
            .map_err(|_| anyhow!(STALE))?;
        ensure!(inputs.baseline == baseline, STALE);
        Ok(inputs.original)
    }

    fn extension_payload(&self, id: &str, source: &str) -> Result<String> {
        Ok(self.extension_payload_segments(id, source)?.0)
    }

    fn extension_payload_segments(&self, id: &str, source: &str) -> Result<(String, usize, usize)> {
        let catalog = Catalog::load(&self.store.root)?;
        for binding in catalog.view(id).bindings {
            catalog
                .find(binding.set_id)?
                .snapshot_bytes(&self.store.runtime())?;
        }
        let over = overrides::GlobalOverride::applied(
            &self.store,
            self.settings.global_override_enabled,
            false,
        )?;
        let (payload, pinned_len, global_site_len) = Self::compiled_profile_payload_segments(
            &self.store,
            source,
            &self.settings,
            id,
            false,
            over.as_ref(),
            &catalog,
            Some(self.profiles.as_slice()),
        )?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let previous = self
            .store
            .profile_extension_source(id, &raw, &self.settings)
            .unwrap_or(std::borrow::Cow::Borrowed(&raw));
        validate_profile_extension_references(&previous, &payload)?;
        Ok((payload, pinned_len, global_site_len))
    }

    pub(super) async fn validate_profile_extension_payload(&self, payload: &str) -> Result<()> {
        let api = self.running().then(|| self.api.clone());
        check_extension_payload(
            &self.resources,
            &self.store.runtime(),
            api.as_ref(),
            payload,
        )
        .await
    }

    pub(super) async fn commit_profile_extension(
        &mut self,
        transaction: crate::profile_transaction::Transaction,
        payload: &super::ProfilePayload,
        active: Option<&str>,
        pending: Option<&PreparedProfileExtension>,
    ) -> Result<()> {
        let catalog = Catalog::load(&self.store.root)?;
        self.commit_profile_with_catalog(
            transaction,
            payload,
            active,
            ProfileCommitMode::Extension(pending),
            &catalog,
            &catalog,
        )
        .await
    }

    fn download_ports_for_extension(&self) -> Option<DownloadPorts> {
        self.running().then_some(self.settings.download_ports())
    }
}

impl ExtensionMaterials {
    async fn compose(
        raw: &str,
        draft: &ProfileExtension,
        provider_sources: BTreeMap<Uuid, String>,
        script: Option<&str>,
    ) -> Result<Self> {
        let total_bytes: usize = provider_sources.values().map(String::len).sum();
        ensure!(total_bytes <= PROFILE_LIMIT, "节点来源合计超过 10 MiB 限制");
        let sources = provider_sources
            .iter()
            .map(|(id, raw)| {
                let map = crate::config::parse_profile(raw)
                    .map_err(|_| anyhow!("节点来源 YAML 格式无效"))?;
                ensure!(
                    map.get("proxy-providers")
                        .is_none_or(|value| value.is_null()
                            || value.as_mapping().is_some_and(Mapping::is_empty)),
                    "自建配置的来源包含未解析的动态节点提供者"
                );
                Ok((*id, map))
            })
            .collect::<Result<_>>()?;
        let base = draft.base_source(raw, &sources)?;
        let output = if let Some(script) = script {
            Some(profile_script_worker::evaluate(script, &draft.script_input(&base)?).await?)
        } else {
            None
        };
        Ok(Self {
            source: draft.compose(&base, output.as_ref())?.into_owned(),
            provider_sources,
        })
    }

    fn persist(
        &self,
        store: &Store,
        id: &str,
        original: &str,
        draft: ProfileExtension,
    ) -> Result<AppliedProfileExtension> {
        let mut digests = BTreeMap::new();
        if let Some(custom) = &draft.custom {
            for provider in &custom.providers {
                let raw = self
                    .provider_sources
                    .get(&provider.id)
                    .context("节点来源快照缺失，请重新预览")?;
                let digest = if matches!(provider.source, ProviderSource::Https { .. }) {
                    store.save_profile_provider_snapshot(provider.id, raw)?
                } else {
                    hex(Sha256::digest(raw.as_bytes()))
                };
                digests.insert(provider.id, digest);
            }
        }
        store.persist_profile_extension(id, original, draft, &self.source, digests)
    }
}

async fn complete_provider_sources(
    draft: &ProfileExtension,
    mut sources: BTreeMap<Uuid, String>,
    ports: Option<DownloadPorts>,
) -> Result<BTreeMap<Uuid, String>> {
    let mut total_bytes: usize = sources.values().map(String::len).sum();
    if let Some(custom) = &draft.custom {
        for (index, provider) in custom.providers.iter().enumerate() {
            if let ProviderSource::Https { url } = &provider.source {
                let raw = peko_client_core::subscription::download_https_routes(
                    url,
                    &available_routes(ports, "https"),
                )
                .await
                .map_err(|_| anyhow!("providers[{}] 无法下载节点来源", index + 1))?
                .raw;
                total_bytes += raw.len();
                ensure!(total_bytes <= PROFILE_LIMIT, "节点来源合计超过 10 MiB 限制");
                ensure!(
                    sources.insert(provider.id, raw).is_none(),
                    "节点来源 ID 重复"
                );
            }
        }
    }
    Ok(sources)
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    peko_client_core::file_hash::hex(bytes)
}

fn preview_digest(
    baseline: [u8; 32],
    draft: &ProfileExtension,
    materials: &ExtensionMaterials,
    payload: &str,
) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(Uuid::new_v4().as_bytes());
    hash.update(baseline);
    hash.update(serde_json::to_vec(draft)?);
    hash.update(Sha256::digest(payload.as_bytes()));
    for (id, raw) in &materials.provider_sources {
        hash.update(id.as_bytes());
        hash.update(Sha256::digest(raw.as_bytes()));
    }
    Ok(hex(hash.finalize()))
}

fn file_digest(path: &Path) -> Result<[u8; 32]> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok([0; 32]),
        Err(error) => return Err(error.into()),
    };
    ensure!(meta.is_file() && meta.len() <= RUNTIME_LIMIT as u64, STALE);
    let mut input = fs::File::open(path)?.take(RUNTIME_LIMIT as u64 + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let length = input.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        hash.update(&buffer[..length]);
    }
    ensure!(input.limit() != 0, STALE);
    Ok(hash.finalize().into())
}

async fn check_extension_payload(
    resources: &Path,
    directory: &Path,
    api: Option<&crate::api::Api>,
    payload: &str,
) -> Result<()> {
    if let Some(api) = api {
        match api.validate_config(payload).await {
            Ok(crate::api::ValidateConfigOutcome::Valid) => return Ok(()),
            Ok(crate::api::ValidateConfigOutcome::Rejected(_)) => bail!(INVALID),
            Ok(crate::api::ValidateConfigOutcome::Unsupported) | Err(_) => {}
        }
    }
    let core = crate::assets::core_path(resources).map_err(|_| anyhow!(INVALID))?;
    let (status, _, _) = Engine::run_validation(
        Engine::validation_for_core(&core),
        payload,
        directory,
        &std::env::temp_dir(),
    )
    .await
    .map_err(|_| anyhow!(INVALID))?;
    ensure!(status.success(), INVALID);
    Ok(())
}

fn require_https(url: &Url) -> Result<()> {
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none(),
        "订阅扩展来源必须是 HTTPS URL"
    );
    Ok(())
}

async fn download_script(url: &Url, ports: Option<DownloadPorts>) -> Result<String> {
    let mut error = anyhow!("没有可用的订阅脚本下载路由");
    for route in available_routes(ports, "https") {
        let attempt = async {
            let client = route
                .apply(peko_client_core::network::client_builder())?
                .https_only(true)
                .referer(false)
                .timeout(Duration::from_secs(15))
                .build()?;
            let mut response = client
                .get(url.clone())
                .send()
                .await
                .map_err(|error| request_error(error, "订阅脚本"))?;
            let status = response.status();
            ensure!(status.is_success(), "订阅脚本下载返回 HTTP {status}");
            ensure!(
                response
                    .content_length()
                    .is_none_or(|length| length <= MAX_SCRIPT_BYTES as u64),
                "订阅脚本超过 1 MiB 限制"
            );
            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|error| request_error(error, "订阅脚本"))?
            {
                ensure!(
                    chunk.len() <= MAX_SCRIPT_BYTES - bytes.len(),
                    "订阅脚本超过 1 MiB 限制"
                );
                bytes.extend_from_slice(&chunk);
            }
            let source = String::from_utf8(bytes).context("订阅脚本必须是 UTF-8 文本")?;
            ensure!(!source.trim().is_empty(), "订阅脚本不能为空");
            Ok::<_, anyhow::Error>(source)
        }
        .await;
        match attempt {
            Ok(source) => return Ok(source),
            Err(failure) => error = failure,
        }
    }
    bail!("订阅脚本下载失败：{error}")
}
#[cfg(test)]
mod tests {
    use super::super::test_support;
    use crate::config::Store;
    use peko_client_core::config::profile_extensions::{ScriptApproval, ScriptDraft};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    #[tokio::test]
    #[ignore = "requires pinned Meow resources in COR_RULE_SET_TEST_RESOURCES"]
    async fn profile_extension_preview_reports_stale_candidate() {
        use crate::{
            config::{
                Profile,
                profile_extensions::{ProfileExtension, StandardExtension},
            },
            engine::Engine,
        };
        use std::{collections::BTreeMap, sync::Arc};
        use tokio::sync::Mutex;

        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().into()).unwrap();
        let mut engine = test_support::fixture(store.clone());
        engine.resources = std::env::var_os("COR_RULE_SET_TEST_RESOURCES")
            .unwrap()
            .into();
        let id = Uuid::new_v4().to_string();
        engine.profiles.push(Profile {
            age_secret_key: None,
            id: id.clone(),
            name: "fixture".into(),
            source: "fixture.yaml".into(),
            updated: 0,
            usage: None,
            builtin: false,
        });
        let input = "proxies: [{name: Node, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,Node']\n";
        let path = store.profile_path(&id).unwrap();
        std::fs::write(&path, input).unwrap();
        store.save_profiles(&engine.profiles).unwrap();
        store.save_settings(&engine.settings).unwrap();
        let settings_before = std::fs::read(store.root.join("settings.json")).unwrap();
        let owner = Arc::new(Mutex::new(engine));
        let draft = ProfileExtension {
            standard: StandardExtension {
                rename: BTreeMap::from([("Node".into(), "Renamed".into())]),
                ..Default::default()
            },
            ..Default::default()
        };
        let preview = Engine::preview_profile_extension(&owner, id.clone(), draft.clone(), 0, None)
            .await
            .unwrap();
        std::fs::write(&path, format!("{input}# changed while confirming\n")).unwrap();
        let error = owner
            .lock()
            .await
            .apply_profile_extension(&id, draft.clone(), 0, &preview.sha256)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("重新预览"), "{error:#}");
        assert_eq!(
            settings_before,
            std::fs::read(store.root.join("settings.json")).unwrap()
        );

        let second = Engine::preview_profile_extension(&owner, id.clone(), draft.clone(), 0, None)
            .await
            .unwrap();
        owner
            .lock()
            .await
            .apply_profile_extension(&id, draft.clone(), 0, &second.sha256)
            .await
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let state = store.load_settings().unwrap();
        let effective = store.profile_extension_source(&id, &raw, &state).unwrap();
        assert!(raw.contains("MATCH,Node"));
        assert!(raw.contains("changed while confirming"));
        assert!(effective.contains("MATCH,Renamed"));
        assert!(
            owner
                .lock()
                .await
                .apply_profile_extension(&id, draft, 0, &second.sha256)
                .await
                .is_err()
        );
    }

    fn draft(id: Uuid, source: &str) -> ScriptDraft {
        ScriptDraft {
            id,
            source: source.into(),
            origin: Some("https://example.test/routing.js".parse().unwrap()),
            content_sha256: peko_client_core::file_hash::hex(Sha256::digest(source.as_bytes())),
        }
    }

    #[test]
    fn script_update_requires_approval_for_the_new_digest() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().into()).unwrap();
        let mut engine = test_support::fixture(store.clone());
        let id = Uuid::new_v4();
        let first = draft(id, "function main(c){return c;}");
        let next = draft(id, "function main(c){c.rules=[];return c;}");
        let first_approval = ScriptApproval {
            script_id: id,
            content_sha256: first.content_sha256.clone(),
        };
        let next_approval = ScriptApproval {
            script_id: id,
            content_sha256: next.content_sha256.clone(),
        };

        engine.save_script_draft(first.clone()).unwrap();
        assert_eq!(
            engine.read_approved_script(&first_approval).unwrap(),
            first.source
        );
        assert!(engine.read_approved_script(&next_approval).is_err());
        engine.save_script_draft(next.clone()).unwrap();
        engine.save_script_draft(first.clone()).unwrap();
        let mut impostor = first.clone();
        impostor.source = next.source.clone();
        assert!(engine.save_script_draft(impostor).is_err());
        assert!(
            engine
                .read_approved_script(&ScriptApproval {
                    script_id: Uuid::new_v4(),
                    content_sha256: first.content_sha256.clone(),
                })
                .is_err()
        );
        assert!(
            engine
                .read_approved_script(&ScriptApproval {
                    script_id: id,
                    content_sha256: "../../settings.json".into(),
                })
                .is_err()
        );

        let reopened = test_support::fixture(store);
        assert_eq!(
            reopened.read_approved_script(&first_approval).unwrap(),
            first.source
        );
        assert_eq!(
            reopened.read_approved_script(&next_approval).unwrap(),
            next.source
        );
    }

    #[test]
    fn a_corrupt_script_snapshot_is_never_used_for_an_approval() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().into()).unwrap();
        let mut engine = test_support::fixture(store.clone());
        let first = draft(Uuid::new_v4(), "function main(c){return c;}");
        let approval = ScriptApproval {
            script_id: first.id,
            content_sha256: first.content_sha256.clone(),
        };
        engine.save_script_draft(first.clone()).unwrap();
        let path = store.root.join("profile-scripts").join(format!(
            "{}-{}.json",
            approval.script_id, approval.content_sha256
        ));
        let mut tampered = first.clone();
        tampered.source = "function main(){return {};}".into();
        std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(engine.read_approved_script(&approval).is_err());
        assert!(engine.save_script_draft(first).is_err());
        assert_eq!(
            std::fs::read(path).unwrap(),
            serde_json::to_vec(&tampered).unwrap()
        );
    }
}
