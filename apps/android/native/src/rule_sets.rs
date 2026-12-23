use super::*;
use config::rule_set_presets::{
    DUSTINWIN_PRESETS, DUSTINWIN_RULESET_RELEASE_API, DUSTINWIN_SCHEMES, PresetTargetRole,
    ReleaseAssetInfo, RuleSetPreset, asset_name, asset_url, download_verified_asset,
    dustinwin_asset_for_set, fetch_release_assets, find_preset, find_scheme, parse_sha256_digest,
    preset_tag, sha256_bytes,
};
use config::rule_sets::{
    Behavior, Binding, Catalog, Format, RuleSet, RuleSetId, RuleSetImport, RuleSetSource,
    SNAPSHOT_LIMIT, refresh_error_in,
};
use config::{
    FakeIpFilterPreset, atomic_write, fake_ip_preset_dir, fake_ip_preset_path,
    fake_ip_preset_sha256_path,
};

fn validate_candidate_rule_provider(
    definition: &meow_config::raw::RawRuleProvider,
    bytes: &[u8],
) -> Result<()> {
    const CANDIDATE_NAME: &str = "candidate";
    let raw_providers =
        std::collections::HashMap::from([(CANDIDATE_NAME.to_owned(), definition.clone())]);
    let mut prefetched = meow_config::rule_provider::PrefetchedPayloads::new();
    prefetched.insert(CANDIDATE_NAME.to_owned(), bytes.to_vec());
    let mut dropped = meow_config::DroppedProviders::default();
    let cache_dir = std::path::Path::new("/peko-rule-provider-validation");
    let loaded = meow_config::rule_provider::load_providers_prefetched(
        &raw_providers,
        Some(cache_dir),
        &meow_rules::ParserContext::empty(),
        None,
        &|_| None,
        &prefetched,
        None,
        true,
        &mut dropped,
    )?;
    ensure!(
        loaded.contains_key(CANDIDATE_NAME) && dropped.is_empty(),
        "Rule provider payload failed validation"
    );
    Ok(())
}

pub(super) fn validate_snapshot(set: &RuleSet, bytes: &[u8]) -> Result<()> {
    let definition = meow_config::raw::RawRuleProvider {
        provider_type: "file".into(),
        behavior: set.behavior.as_str().into(),
        format: Some(set.format.as_str().into()),
        path: Some(set.snapshot_path()),
        url: None,
        interval: None,
        proxy: None,
        header: None,
        payload: None,
        extra: Default::default(),
    };
    validate_candidate_rule_provider(&definition, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_provider_validation_uses_the_declared_file_format() {
        let mut set = Catalog::default()
            .candidate(
                &RuleSetImport {
                    id: None,
                    label: "IP routes".into(),
                    source: RuleSetSource::LocalSnapshot,
                    format: Format::Yaml,
                    behavior: Behavior::IpCidr,
                    preset: None,
                },
                b"payload: ['192.0.2.0/24']\n",
                0,
            )
            .unwrap();
        assert!(validate_snapshot(&set, b"payload: ['192.0.2.0/24']\n").is_ok());
        assert!(validate_snapshot(&set, b"payload: []\nrules: ['ignored.invalid']\n").is_ok());
        assert!(validate_snapshot(&set, b"rules: ['192.0.2.0/24']\n").is_err());
        assert!(
            validate_snapshot(&set, b"payload: ['invalid']\nrules: ['192.0.2.0/24']\n").is_err()
        );
        assert!(validate_snapshot(&set, b"192.0.2.0/24\n").is_err());

        set.format = Format::Text;
        assert!(validate_snapshot(&set, b"# comment\n192.0.2.0/24\n").is_ok());
        assert!(validate_snapshot(&set, b"rules: ['192.0.2.0/24']\n").is_err());
    }
}

pub(super) struct Input {
    generation: u64,
    profile: String,
    draft: RuleSetImport,
}

pub(super) struct Pick {
    pub request: i32,
    input: Option<Input>,
}

impl Pick {
    pub fn cancel(&mut self) {
        self.input = None;
    }
}

pub(super) struct ReadResult {
    pub generation: u64,
    pub id: RuleSetId,
    pub text: String,
}

pub(super) struct BatchJob {
    pub generation: u64,
    pub profile: String,
    pub scheme_bindings: Option<(String, Vec<(String, String)>)>,
}

pub(super) struct BatchOutcome {
    pub items: Vec<(RuleSetImport, Vec<u8>)>,
    pub unchanged_ids: Vec<RuleSetId>,
    pub reused_ids: Vec<RuleSetId>,
    pub skipped_unchanged: usize,
    pub failed_ids: Vec<RuleSetId>,
    pub failed_labels: Vec<String>,
    pub fake_ip_preset_update: Option<(FakeIpFilterPreset, Vec<u8>, [u8; 32])>,
    pub is_refresh_all: bool,
}

pub(super) async fn fetch_dustinwin_release_assets(
    routes: &[core::network::Route],
) -> Result<std::collections::BTreeMap<String, ReleaseAssetInfo>> {
    let mut assets = None;
    let mut last_err = anyhow::anyhow!("Release metadata unavailable");
    for route in routes {
        match fetch_release_assets(DUSTINWIN_RULESET_RELEASE_API, std::slice::from_ref(route)).await
        {
            Ok(list) => {
                assets = Some(list);
                break;
            }
            Err(err) => last_err = err,
        }
    }
    Ok(assets
        .ok_or(last_err)?
        .into_iter()
        .map(|asset| (asset.name.clone(), asset))
        .collect())
}

pub(super) async fn fetch_fake_ip_preset_if_changed(
    runtime: &std::path::Path,
    preset: FakeIpFilterPreset,
    asset_map: &std::collections::BTreeMap<String, ReleaseAssetInfo>,
    routes: &[core::network::Route],
) -> Result<Option<(Vec<u8>, [u8; 32])>> {
    let file_name = preset.file_name().context("无效 Fake-IP 过滤预设")?;
    let asset = asset_map
        .get(file_name)
        .with_context(|| format!("规则集发布缺少 {file_name}"))?;
    let remote_digest = parse_sha256_digest(asset.digest.as_deref())?;
    if let (Some(dest_path), Some(sha_path)) = (
        fake_ip_preset_path(runtime, preset),
        fake_ip_preset_sha256_path(runtime, preset),
    ) && let Ok(saved_hex) = std::fs::read_to_string(&sha_path)
        && saved_hex
            .trim()
            .eq_ignore_ascii_case(&core::file_hash::hex(remote_digest))
        && let Ok(existing_bytes) = std::fs::read(&dest_path)
        && sha256_bytes(&existing_bytes) == remote_digest
    {
        return Ok(None);
    }
    let mut downloaded = Err(anyhow::anyhow!("No download route"));
    for route in routes {
        downloaded = download_verified_asset(asset, std::slice::from_ref(route), false).await;
        if downloaded.is_ok() {
            break;
        }
    }
    let bytes = downloaded?;
    let definition = meow_config::raw::RawRuleProvider {
        provider_type: "file".into(),
        behavior: "domain".into(),
        format: Some("mrs".into()),
        path: Some(format!("fakeip-presets/{file_name}")),
        url: None,
        interval: None,
        proxy: None,
        header: None,
        payload: None,
        extra: Default::default(),
    };
    validate_candidate_rule_provider(&definition, &bytes)?;
    Ok(Some((bytes, remote_digest)))
}

pub(super) fn write_fake_ip_preset_with_rollback<F: FnOnce() -> Result<()>>(
    runtime: &std::path::Path,
    preset: FakeIpFilterPreset,
    bytes: &[u8],
    digest: [u8; 32],
    commit: F,
) -> Result<()> {
    let dest_path = fake_ip_preset_path(runtime, preset).context("无效 Fake-IP 过滤预设")?;
    let sha_path = fake_ip_preset_sha256_path(runtime, preset).context("无效 Fake-IP 过滤预设")?;
    let prev_dest = std::fs::read(&dest_path).ok();
    let prev_sha = std::fs::read(&sha_path).ok();
    let restore = || {
        match &prev_dest {
            Some(prev) => {
                let _ = atomic_write(&dest_path, prev);
            }
            None => {
                let _ = std::fs::remove_file(&dest_path);
            }
        }
        match &prev_sha {
            Some(prev) => {
                let _ = atomic_write(&sha_path, prev);
            }
            None => {
                let _ = std::fs::remove_file(&sha_path);
            }
        }
    };
    std::fs::create_dir_all(fake_ip_preset_dir(runtime))?;
    atomic_write(&dest_path, bytes)?;
    let hex = core::file_hash::hex(digest);
    if let Err(error) = atomic_write(&sha_path, hex.as_bytes()) {
        restore();
        return Err(error);
    }
    if let Err(error) = commit() {
        restore();
        return Err(error);
    }
    Ok(())
}

pub(super) fn preset_options(language: config::Language) -> Vec<(String, String)> {
    DUSTINWIN_PRESETS
        .iter()
        .filter(|preset| preset.routing_eligible)
        .map(|preset| (preset.slug.to_owned(), preset.name(language).to_owned()))
        .collect()
}

pub(super) fn scheme_options(language: config::Language) -> Vec<(String, String)> {
    DUSTINWIN_SCHEMES
        .iter()
        .map(|scheme| (scheme.id.to_owned(), scheme.name(language).to_owned()))
        .collect()
}

pub(super) fn complete_batch(
    state: &mut State,
    job: BatchJob,
    outcome: Result<BatchOutcome>,
) -> Result<()> {
    crate::protection_intent::check(
        MobileIntent::RuleSet,
        "refresh",
        state.session.settings.claude_protection.is_some(),
        state.protection_change.is_some() || state.saved_protection_recovery.is_active(),
        state.presentation_language,
    )?;
    ensure!(job.profile == state.session.rule_profile, "Profile changed");
    state
        .session
        .rule_set_catalog()?
        .check_generation(job.generation)?;
    let outcome = outcome?;
    let language = state.presentation_language;
    let mut updated = 0usize;
    let refs: Vec<(&RuleSetImport, &[u8])> = outcome
        .items
        .iter()
        .map(|(draft, bytes)| (draft, bytes.as_slice()))
        .collect();
    let bindings_arg = job
        .scheme_bindings
        .as_ref()
        .map(|(profile, list)| (profile.as_str(), list.as_slice()));
    if !refs.is_empty() || bindings_arg.is_some() {
        let imported = state.session.import_rule_set_batch(
            job.generation,
            &refs,
            &outcome.unchanged_ids,
            &outcome.reused_ids,
            bindings_arg,
        )?;
        updated = imported.imported.len();
    }
    if !outcome.failed_ids.is_empty()
        || (refs.is_empty() && bindings_arg.is_none() && !outcome.unchanged_ids.is_empty())
    {
        let current_gen = state.session.rule_set_catalog()?.generation;
        let unchanged = if refs.is_empty() && bindings_arg.is_none() {
            outcome.unchanged_ids.as_slice()
        } else {
            &[]
        };
        state
            .session
            .record_rule_set_batch_status(current_gen, unchanged, &outcome.failed_ids)?;
    }
    let mut failed_extra = 0usize;
    if let Some((preset, bytes, digest)) = outcome.fake_ip_preset_update
        && preset == state.session.settings.fake_ip_filter_preset
    {
        match write_fake_ip_preset_with_rollback(
            &state.session.store.runtime(),
            preset,
            &bytes,
            digest,
            || state.session.reload_fake_ip_filter_preset(),
        ) {
            Ok(()) => updated += 1,
            Err(_) => failed_extra += 1,
        }
    }
    let failed = outcome.failed_labels.len() + failed_extra;
    let notice = if outcome.is_refresh_all {
        let skipped = outcome.skipped_unchanged;
        match language {
            config::Language::SimplifiedChinese => {
                format!("全部刷新完成：更新 {updated} 项，未变化 {skipped} 项，失败 {failed} 项")
            }
            _ => format!(
                "Refresh all finished: {updated} updated, {skipped} unchanged, {failed} failed"
            ),
        }
    } else {
        let skipped = outcome.skipped_unchanged;
        match language {
            config::Language::SimplifiedChinese => {
                format!("已完成预设导入：更新 {updated} 项，复用未变化 {skipped} 项")
            }
            _ => format!("Preset import finished: {updated} updated, {skipped} unchanged"),
        }
    };
    state.rule_set_notice = notice.clone();
    state.notice = notice;
    state.notice_error = failed > 0;
    Ok(())
}

fn parse_preset_format(raw: &str, language: config::Language) -> Result<Format> {
    match raw.trim() {
        "" | "yaml" | "mrs" => Ok(Format::Mrs),
        "text" => Ok(Format::Text),
        _ => anyhow::bail!(
            "{}",
            language.text(
                "DustinWin 预设规则集仅支持 mrs 或 text 格式",
                "DustinWin rule set presets only support mrs or text format",
            )
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_preset_batch(
    state: &mut State,
    generation: u64,
    profile: String,
    catalog: &Catalog,
    presets: Vec<&'static RuleSetPreset>,
    format: Format,
    scheme_bindings: Option<(String, Vec<(String, String)>)>,
    updates: &mpsc::Sender<Update>,
    language: config::Language,
) -> Result<()> {
    let runtime = state.session.store.runtime();
    let mut plan = Vec::with_capacity(presets.len());
    for preset in presets {
        let tag = preset_tag(preset.slug, format);
        let existing = catalog.find_by_preset(&tag).cloned();
        let snapshot_ok = existing
            .as_ref()
            .is_some_and(|set| set.snapshot_bytes(&runtime).is_ok());
        let label = existing
            .as_ref()
            .map_or_else(|| preset.name(language).to_owned(), |s| s.label.clone());
        plan.push((preset, tag, existing, snapshot_ok, label));
    }
    let ports = state
        .session
        .running
        .then_some(state.session.settings.download_ports());
    let updates = updates.clone();
    let request = profile_picker::next_id().context("Rule set download unavailable")?;
    let job = BatchJob {
        generation,
        profile,
        scheme_bindings,
    };
    state.rule_set_download = Some((
        request,
        tokio::spawn(async move {
            let outcome = async {
                let routes = core::network::download_routes(ports, None);
                let asset_map = fetch_dustinwin_release_assets(&routes).await?;
                let mut items = Vec::new();
                let mut unchanged_ids = Vec::new();
                let mut reused_ids = Vec::new();
                let mut skipped_unchanged = 0usize;
                for (preset, tag, existing, snapshot_ok, label) in plan {
                    let file_name = asset_name(preset.slug, format)?;
                    let asset = asset_map
                        .get(&file_name)
                        .with_context(|| format!("规则集发布缺少 {file_name}"))?;
                    let remote_digest = parse_sha256_digest(asset.digest.as_deref())?;
                    if let Some(set) = &existing
                        && snapshot_ok
                        && set.revision == Some(remote_digest)
                    {
                        unchanged_ids.push(set.id);
                        reused_ids.push(set.id);
                        skipped_unchanged += 1;
                        continue;
                    }
                    let mut downloaded = Err(anyhow::anyhow!("No download route"));
                    for route in &routes {
                        downloaded =
                            download_verified_asset(asset, std::slice::from_ref(route), false)
                                .await;
                        if downloaded.is_ok() {
                            break;
                        }
                    }
                    let bytes = downloaded?;
                    let draft = RuleSetImport {
                        id: existing.as_ref().map(|set| set.id),
                        label,
                        source: RuleSetSource::Https(asset_url(preset.slug, format)?),
                        format,
                        behavior: preset.behavior,
                        preset: Some(tag),
                    };
                    items.push((draft, bytes));
                }
                Ok(BatchOutcome {
                    items,
                    unchanged_ids,
                    reused_ids,
                    skipped_unchanged,
                    failed_ids: Vec::new(),
                    failed_labels: Vec::new(),
                    fake_ip_preset_update: None,
                    is_refresh_all: false,
                })
            }
            .await;
            let _ = updates
                .send(Update::RuleSetBatch(request, job, outcome))
                .await;
        }),
    ));
    Ok(())
}

fn spawn_refresh_all(
    state: &mut State,
    generation: u64,
    profile: String,
    catalog: &Catalog,
    updates: &mpsc::Sender<Update>,
    language: config::Language,
) -> Result<()> {
    let runtime = state.session.store.runtime();
    let targets: Vec<_> = catalog
        .sets
        .iter()
        .filter(|set| {
            dustinwin_asset_for_set(set).is_some() || matches!(set.source, RuleSetSource::Https(_))
        })
        .map(|set| {
            let dustinwin_asset = dustinwin_asset_for_set(set);
            let snapshot_ok = set.snapshot_bytes(&runtime).is_ok();
            (set.clone(), dustinwin_asset, snapshot_ok)
        })
        .collect();
    let active_fake_ip_preset = state.session.settings.fake_ip_filter_preset;
    ensure!(
        !targets.is_empty() || active_fake_ip_preset != FakeIpFilterPreset::None,
        "{}",
        language.text("暂无可刷新的远程规则集", "No remote rule sets to refresh")
    );
    let need_release = targets.iter().any(|(_, asset, _)| asset.is_some())
        || active_fake_ip_preset != FakeIpFilterPreset::None;
    let ports = state
        .session
        .running
        .then_some(state.session.settings.download_ports());
    let updates = updates.clone();
    let request = profile_picker::next_id().context("Rule set download unavailable")?;
    let job = BatchJob {
        generation,
        profile,
        scheme_bindings: None,
    };
    state.rule_set_download = Some((
        request,
        tokio::spawn(async move {
            let outcome = async {
                let routes = core::network::download_routes(ports, None);
                let asset_map: std::collections::BTreeMap<String, ReleaseAssetInfo> =
                    if need_release {
                        fetch_dustinwin_release_assets(&routes).await?
                    } else {
                        Default::default()
                    };
                let mut items = Vec::new();
                let mut unchanged_ids = Vec::new();
                let mut failed_ids = Vec::new();
                let mut failed_labels = Vec::new();
                for (set, dustinwin_asset, snapshot_ok) in targets {
                    let step: Result<Option<Vec<u8>>> = if let Some(file_name) = dustinwin_asset {
                        match asset_map
                            .get(&file_name)
                            .with_context(|| format!("规则集发布缺少 {file_name}"))
                        {
                            Ok(asset) => match parse_sha256_digest(asset.digest.as_deref()) {
                                Ok(digest) if snapshot_ok && set.revision == Some(digest) => {
                                    Ok(None)
                                }
                                Ok(_) => {
                                    let mut downloaded = Err(anyhow::anyhow!("No download route"));
                                    for route in &routes {
                                        downloaded = download_verified_asset(
                                            asset,
                                            std::slice::from_ref(route),
                                            false,
                                        )
                                        .await;
                                        if downloaded.is_ok() {
                                            break;
                                        }
                                    }
                                    downloaded.map(Some)
                                }
                                Err(err) => Err(err),
                            },
                            Err(err) => Err(err),
                        }
                    } else if let RuleSetSource::Https(url) = &set.source {
                        let mut downloaded = Err(anyhow::anyhow!("No download route"));
                        for route in &routes {
                            downloaded =
                                config::rule_sets::download_snapshot_route(url, route, false).await;
                            if downloaded.is_ok() {
                                break;
                            }
                        }
                        downloaded.map(|bytes| {
                            if snapshot_ok && set.revision == Some(sha256_bytes(&bytes)) {
                                None
                            } else {
                                Some(bytes)
                            }
                        })
                    } else {
                        Ok(None)
                    };
                    match step {
                        Ok(Some(bytes)) => {
                            let draft = RuleSetImport {
                                id: Some(set.id),
                                label: set.label.clone(),
                                source: set.source.clone(),
                                format: set.format,
                                behavior: set.behavior,
                                preset: set.preset.clone(),
                            };
                            items.push((draft, bytes));
                        }
                        Ok(None) => unchanged_ids.push(set.id),
                        Err(_) => {
                            failed_ids.push(set.id);
                            failed_labels.push(set.label.clone());
                        }
                    }
                }
                let mut fake_ip_preset_update = None;
                let mut skipped_extra = 0usize;
                if active_fake_ip_preset != FakeIpFilterPreset::None {
                    match fetch_fake_ip_preset_if_changed(
                        &runtime,
                        active_fake_ip_preset,
                        &asset_map,
                        &routes,
                    )
                    .await
                    {
                        Ok(Some((bytes, digest))) => {
                            fake_ip_preset_update = Some((active_fake_ip_preset, bytes, digest));
                        }
                        Ok(None) => skipped_extra += 1,
                        Err(_) => {
                            failed_labels.push(active_fake_ip_preset.label(language).to_owned());
                        }
                    }
                }
                Ok(BatchOutcome {
                    items,
                    skipped_unchanged: unchanged_ids.len() + skipped_extra,
                    unchanged_ids,
                    reused_ids: Vec::new(),
                    failed_ids,
                    failed_labels,
                    fake_ip_preset_update,
                    is_refresh_all: true,
                })
            }
            .await;
            let _ = updates
                .send(Update::RuleSetBatch(request, job, outcome))
                .await;
        }),
    ));
    Ok(())
}

pub(super) fn options(
    catalog: &Catalog,
    profile: &str,
    language: config::Language,
) -> Vec<(String, String, String)> {
    catalog
        .sets
        .iter()
        .map(|set| {
            let source = match set.source {
                RuleSetSource::LocalSnapshot => language.text("本地文档", "Local document"),
                RuleSetSource::Https(_) => "HTTPS",
            };
            let mut details = vec![format!(
                "{} · {} · {source}",
                set.format.as_str(),
                set.behavior.as_str()
            )];
            if let Some(binding) = catalog
                .view(profile)
                .bindings
                .iter()
                .find(|binding| binding.set_id == set.id)
            {
                details.push(format!(
                    "{} · {}",
                    language.text("已绑定", "Bound"),
                    binding.target
                ));
            }
            if let Some(status) = catalog.status.get(&set.id) {
                if let Some(success) = status.last_success_unix {
                    let summary = core::subscription::summary(None, success, language);
                    if !summary.is_empty() {
                        details.push(summary);
                    }
                }
                if let Some(error) = &status.last_error {
                    details.push(refresh_error_in(error, language).into());
                }
            }
            (set.id.0.to_string(), set.label.clone(), details.join("\n"))
        })
        .collect()
}

pub(super) fn picked(state: &mut State, value: &Value, kind: &str) -> Result<()> {
    let pick = state
        .rule_set_picker
        .take()
        .context("Missing document request")?;
    EVENTS.finish_file(pick.request);
    let Some(input) = pick.input else {
        return Ok(());
    };
    if kind == "file-cancelled" {
        return Ok(());
    }
    let bytes = (|| {
        ensure!(
            kind == "file",
            "{}",
            value["message"]
                .as_str()
                .unwrap_or("Document import failed")
        );
        let content = value["content"]
            .as_str()
            .context("Missing document bytes")?;
        ensure!(
            content.len() <= SNAPSHOT_LIMIT.div_ceil(3) * 4,
            "Rule sets are limited to 8 MiB"
        );
        Ok(BASE64.decode(content)?)
    })();
    complete(state, input, bytes)
}

pub(super) fn complete(state: &mut State, input: Input, bytes: Result<Vec<u8>>) -> Result<()> {
    crate::protection_intent::check(
        MobileIntent::RuleSet,
        "refresh",
        state.session.settings.claude_protection.is_some(),
        state.protection_change.is_some() || state.saved_protection_recovery.is_active(),
        state.presentation_language,
    )?;
    ensure!(
        input.profile == state.session.rule_profile,
        "Profile changed"
    );
    state
        .session
        .rule_set_catalog()?
        .check_generation(input.generation)?;
    match bytes {
        Ok(bytes) => {
            state
                .session
                .import_rule_set(input.generation, &input.draft, &bytes)?;
        }
        Err(error) => {
            if let Some(id) = input.draft.id
                && let Err(status_error) =
                    state
                        .session
                        .record_rule_set_failure(input.generation, id, &error)
            {
                return Err(error.context(format!(
                    "Could not save rule set refresh status: {status_error:#}"
                )));
            }
            return Err(error);
        }
    }
    Ok(())
}

pub(super) fn action(
    state: &mut State,
    action: &str,
    input: &str,
    updates: &mpsc::Sender<Update>,
) -> Result<()> {
    ensure!(input.len() <= 16 * 1024, "Invalid rule set form");
    let fields: Vec<_> = input.split('\n').collect();
    ensure!(
        fields.len() == 8 || fields.len() == 11,
        "Invalid rule set form"
    );
    let [revision, profile, id, label, format, behavior, url, target] = [
        fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7],
    ];
    let preset_key = fields.get(8).copied().unwrap_or_default().trim();
    let scheme_id = fields.get(9).copied().unwrap_or_default().trim();
    let scheme_proxy = fields.get(10).copied().unwrap_or_default().trim();
    let generation: u64 = revision.parse()?;
    let catalog = state.session.rule_set_catalog()?;
    catalog.check_generation(generation)?;
    ensure!(*profile == state.session.rule_profile, "Profile changed");
    let selected = || -> Result<RuleSetId> { Ok(RuleSetId(id.parse()?)) };
    if matches!(action, "preview" | "references") {
        let set = catalog.find(selected()?)?;
        let text = if action == "preview" {
            let bytes = state.session.preview_rule_set(generation, set.id)?;
            let preview = match set.format {
                Format::Mrs => format!("MRS · {} B", bytes.len()),
                _ => String::from_utf8(bytes)?.chars().take(2048).collect(),
            };
            format!("{}\n{preview}", set.label)
        } else {
            let refs = catalog.references(set.id);
            let names: Vec<_> = state
                .session
                .profiles
                .iter()
                .filter(|p| refs.contains(&p.id.as_str()))
                .map(|p| p.display_name(state.presentation_language))
                .collect();
            if names.is_empty() {
                state
                    .presentation_language
                    .text("无引用", "No references")
                    .into()
            } else {
                names.join("\n")
            }
        };
        state.rule_set_result = Some(ReadResult {
            generation,
            id: set.id,
            text,
        });
        return Ok(());
    }
    ensure!(
        state.rule_set_download.is_none() && state.rule_set_picker.is_none(),
        "Rule set import is in progress"
    );
    state.session.settings.require_mutable()?;
    state.rule_set_notice.clear();
    let language = state.presentation_language;
    match action {
        "remove" => return state.session.remove_rule_set(generation, selected()?),
        "bind" | "unbind" => {
            let id = selected()?;
            catalog.find(id)?;
            let mut bindings = catalog.view(profile).bindings.to_vec();
            if action == "unbind" {
                bindings.retain(|b| b.set_id != id);
            } else if let Some(binding) = bindings.iter_mut().find(|b| b.set_id == id) {
                binding.target = target.to_string();
            } else {
                bindings.push(Binding {
                    set_id: id,
                    target: target.to_string(),
                });
            }
            return state.session.bind_rule_sets(generation, profile, bindings);
        }
        "import-preset" => {
            let format = parse_preset_format(format, language)?;
            let preset = find_preset(preset_key)
                .filter(|p| p.routing_eligible)
                .with_context(|| {
                    language.text(
                        "未知 DustinWin 预设规则集",
                        "Unknown DustinWin rule set preset",
                    )
                })?;
            return spawn_preset_batch(
                state,
                generation,
                profile.to_string(),
                &catalog,
                vec![preset],
                format,
                None,
                updates,
                language,
            );
        }
        "apply-scheme" => {
            let format = parse_preset_format(format, language)?;
            let scheme = find_scheme(scheme_id).with_context(|| {
                language.text(
                    "未知 DustinWin 分流方案",
                    "Unknown DustinWin routing scheme",
                )
            })?;
            ensure!(
                !scheme_proxy.is_empty() && !scheme_proxy.contains([',', '\r', '\n', '\0']),
                "{}",
                language.text("请选择有效目标策略", "Choose a valid target policy")
            );
            let mut presets = Vec::with_capacity(scheme.keys.len());
            let mut targets = Vec::with_capacity(scheme.keys.len());
            for slug in scheme.keys {
                let preset = find_preset(slug).context("方案中的预设规则集不存在")?;
                let target = match preset.default_role {
                    PresetTargetRole::Direct => "DIRECT".to_owned(),
                    PresetTargetRole::Reject => "REJECT".to_owned(),
                    PresetTargetRole::Proxy => scheme_proxy.to_owned(),
                };
                targets.push((preset_tag(preset.slug, format), target));
                presets.push(preset);
            }
            return spawn_preset_batch(
                state,
                generation,
                profile.to_string(),
                &catalog,
                presets,
                format,
                Some((profile.to_string(), targets)),
                updates,
                language,
            );
        }
        "refresh-all" => {
            return spawn_refresh_all(
                state,
                generation,
                profile.to_string(),
                &catalog,
                updates,
                language,
            );
        }
        _ => {}
    }
    let draft = match action {
        "refresh" => {
            let set = catalog.find(selected()?)?;
            RuleSetImport {
                id: Some(set.id),
                label: set.label.clone(),
                source: set.source.clone(),
                format: set.format,
                behavior: set.behavior,
                preset: set.preset.clone(),
            }
        }
        "document" | "https" => RuleSetImport {
            id: None,
            label: label.to_string(),
            source: if action == "document" {
                RuleSetSource::LocalSnapshot
            } else {
                RuleSetSource::Https(url.parse()?)
            },
            format: match format {
                "yaml" => Format::Yaml,
                "text" => Format::Text,
                "mrs" => Format::Mrs,
                _ => anyhow::bail!("Invalid rule set format"),
            },
            behavior: match behavior {
                "domain" => Behavior::Domain,
                "ipcidr" => Behavior::IpCidr,
                "classical" => Behavior::Classical,
                _ => anyhow::bail!("Invalid rule set behavior"),
            },
            preset: None,
        },
        _ => anyhow::bail!("Unknown rule set operation"),
    };
    ensure!(
        !draft.label.trim().is_empty() && !draft.label.chars().any(char::is_control),
        "Invalid rule set name"
    );
    ensure!(
        (draft.format, draft.behavior) != (Format::Mrs, Behavior::Classical),
        "MRS supports domain and ipcidr"
    );
    let input = Input {
        generation,
        profile: profile.to_string(),
        draft,
    };
    if let RuleSetSource::Https(url) = &input.draft.source {
        ensure!(
            url.scheme() == "https" && url.has_host(),
            "HTTPS URL required"
        );
        let ports = state
            .session
            .running
            .then_some(state.session.settings.download_ports());
        let url = url.clone();
        let updates = updates.clone();
        let request = profile_picker::next_id().context("Rule set download unavailable")?;
        state.rule_set_download = Some((
            request,
            tokio::spawn(async move {
                let routes = core::network::download_routes(ports, None);
                let mut result = Err(anyhow::anyhow!("No download route"));
                for route in &routes {
                    result = config::rule_sets::download_snapshot_route(&url, route, false).await;
                    if result.is_ok() {
                        break;
                    }
                }
                let _ = updates
                    .send(Update::RuleSetDownload(request, input, result))
                    .await;
            }),
        ));
    } else {
        ensure!(
            state.theme_picker.is_none()
                && state.profile_picker.pending().is_none()
                && !state.backup.busy(),
            "Document picker is already open"
        );
        let request = profile_picker::next_id().context("Document picker unavailable")?;
        EVENTS.expect_file(request);
        if let Err(error) = state
            .session
            .native
            .request(json!({"op":"pick-file","request":request,"ruleSet":true}))
        {
            EVENTS.finish_file(request);
            return Err(error);
        }
        state.rule_set_picker = Some(Pick {
            request,
            input: Some(input),
        });
    }
    Ok(())
}
