use super::rule_sets::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

pub const SNAPSHOT_LIMIT: usize = 8 * 1024 * 1024;

pub const REFRESH_FAILED_SNAPSHOT_KEPT: &str = "更新失败，已保留上次成功的快照";
pub const REFRESH_FAILED_RECOVERY_UNCONFIRMED: &str =
    "更新失败，运行配置未确认恢复，请检查内核状态";

pub fn refresh_error_in(message: &str, language: super::Language) -> &str {
    match message {
        REFRESH_FAILED_SNAPSHOT_KEPT => language.text(
            message,
            "Refresh failed. The last successful snapshot was kept.",
        ),
        REFRESH_FAILED_RECOVERY_UNCONFIRMED => language.text(
            message,
            "Refresh failed. Check the core because runtime recovery could not be confirmed.",
        ),
        _ => message,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleSetImport {
    pub id: Option<RuleSetId>,
    pub label: String,
    pub source: RuleSetSource,
    pub format: Format,
    pub behavior: Behavior,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetStatus {
    pub id: RuleSetId,
    pub last_success_unix: Option<u64>,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_activation: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub generation: u64,
    pub sets: Vec<RuleSet>,
    pub bindings: BTreeMap<String, Vec<Binding>>,
    pub status: BTreeMap<RuleSetId, RuleSetStatus>,
}

impl Catalog {
    pub fn load(root: &Path) -> Result<Self> {
        let file = match fs::File::open(root.join("rule-sets.json")) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        let catalog: Self = serde_json::from_reader(file)?;
        let mut ids = BTreeSet::new();
        for set in &catalog.sets {
            set.validate()?;
            ensure!(
                set.revision.is_some() && ids.insert(set.id),
                "无效规则集目录"
            );
        }
        ensure!(
            catalog
                .bindings
                .values()
                .flatten()
                .all(|b| ids.contains(&b.set_id)),
            "规则集绑定不存在"
        );
        Ok(catalog)
    }

    pub fn view(&self, profile: &str) -> RuleSetView<'_> {
        RuleSetView {
            sets: &self.sets,
            bindings: self
                .bindings
                .get(profile)
                .map(Vec::as_slice)
                .unwrap_or_default(),
        }
    }

    pub fn check_generation(&self, expected: u64) -> Result<()> {
        ensure!(
            self.generation == expected,
            "规则集目录已更改，请刷新后重试"
        );
        Ok(())
    }

    pub fn find(&self, id: RuleSetId) -> Result<&RuleSet> {
        self.sets
            .iter()
            .find(|s| s.id == id)
            .context("规则集不存在")
    }

    pub fn find_by_preset(&self, preset_tag: &str) -> Option<&RuleSet> {
        self.sets
            .iter()
            .find(|s| s.preset.as_deref() == Some(preset_tag))
    }

    pub fn record_unchanged(&mut self, id: RuleSetId, now: u64) {
        let pending_activation = self.status.get(&id).is_some_and(|s| s.pending_activation);
        self.status.insert(
            id,
            RuleSetStatus {
                id,
                last_success_unix: Some(now),
                last_error: None,
                pending_activation,
            },
        );
    }

    pub fn references(&self, id: RuleSetId) -> Vec<&str> {
        self.bindings
            .iter()
            .filter(|(_, bindings)| bindings.iter().any(|b| b.set_id == id))
            .map(|(key, _)| key.as_str())
            .collect()
    }

    pub fn candidate(&self, draft: &RuleSetImport, bytes: &[u8], expected: u64) -> Result<RuleSet> {
        self.check_generation(expected)?;
        if let Some(id) = draft.id {
            self.find(id)?;
        }
        ensure!(
            !bytes.is_empty() && bytes.len() <= SNAPSHOT_LIMIT,
            "规则集须在 8 MiB 以内"
        );
        let set = RuleSet {
            id: draft.id.unwrap_or_else(|| RuleSetId(Uuid::new_v4())),
            label: draft.label.trim().to_owned(),
            source: draft.source.clone(),
            format: draft.format,
            behavior: draft.behavior,
            revision: Some(Sha256::digest(bytes).into()),
            preset: draft.preset.clone(),
        };
        set.validate()?;
        ensure!(!set.label.is_empty(), "规则集名称不能为空");
        match set.format {
            Format::Mrs => ensure!(
                bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]),
                "无效 MRS 文件"
            ),
            Format::Yaml => {
                let value = parse_managed_yaml(std::str::from_utf8(bytes)?)?;
                ensure!(
                    value
                        .get("payload")
                        .and_then(|v| v.as_sequence())
                        .is_some_and(|v| v.iter().all(|x| x.as_str().is_some())),
                    "YAML 规则集需要字符串 payload 列表"
                );
            }
            Format::Text => {
                let text = std::str::from_utf8(bytes)?;
                ensure!(
                    !text.contains('\0')
                        && text.lines().any(|line| {
                            let line = line.trim();
                            !line.is_empty() && !line.starts_with('#')
                        }),
                    "无效文本规则集"
                );
                ensure!(
                    !text
                        .lines()
                        .any(|line| line.trim_start().starts_with("payload:")),
                    "文本规则集不能使用 YAML payload"
                );
            }
        }
        Ok(set)
    }

    pub fn advance(&mut self) -> Result<()> {
        self.generation = self.generation.checked_add(1).context("目录版本已耗尽")?;
        Ok(())
    }

    pub fn select(&mut self, set: RuleSet, now: u64) -> Result<()> {
        self.advance()?;
        self.status.insert(
            set.id,
            RuleSetStatus {
                id: set.id,
                last_success_unix: Some(now),
                last_error: None,
                pending_activation: false,
            },
        );
        if let Some(old) = self.sets.iter_mut().find(|s| s.id == set.id) {
            *old = set;
        } else {
            self.sets.push(set);
        }
        Ok(())
    }

    pub fn remove(&mut self, id: RuleSetId) -> Result<()> {
        ensure!(self.references(id).is_empty(), "规则集仍被订阅使用");
        self.find(id)?;
        self.advance()?;
        self.sets.retain(|s| s.id != id);
        self.status.remove(&id);
        Ok(())
    }
}

pub fn read_snapshot(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ensure!(fs::metadata(path)?.is_file(), "规则集来源必须是普通文件");
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    ensure!(file.metadata()?.is_file(), "规则集来源必须是文件");
    file.take(SNAPSHOT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= SNAPSHOT_LIMIT, "规则集超过 8 MiB");
    Ok(bytes)
}

/// Derive all managed destinations from typed IDs and digests inside a real cache directory.
pub fn cache_directory(runtime: &Path) -> Result<PathBuf> {
    let canonical = runtime.canonicalize()?;
    let dir = canonical.join("rule-sets");
    match fs::symlink_metadata(&dir) {
        Ok(meta) => ensure!(
            meta.is_dir() && dir.canonicalize()? == dir,
            "无效规则集缓存目录"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(dir)
}

impl RuleSet {
    pub fn install_snapshot(&self, runtime: &Path, bytes: &[u8]) -> Result<bool> {
        self.write_snapshot(runtime, bytes, false)
    }

    /// Restore a catalogued revision from independently validated bytes of the same digest.
    pub fn restore_snapshot(&self, runtime: &Path, bytes: &[u8]) -> Result<bool> {
        self.write_snapshot(runtime, bytes, true)
    }

    fn write_snapshot(&self, runtime: &Path, bytes: &[u8], repair: bool) -> Result<bool> {
        ensure!(bytes.len() <= SNAPSHOT_LIMIT, "规则集超过 8 MiB");
        ensure!(
            self.revision == Some(Sha256::digest(bytes).into()),
            "规则集快照校验失败"
        );
        let dir = cache_directory(runtime)?;
        fs::create_dir_all(&dir)?;
        let path = runtime.canonicalize()?.join(self.snapshot_path());
        let mut temp = NamedTempFile::new_in(&dir)?;
        temp.write_all(bytes)?;
        temp.as_file().sync_all()?;
        match temp.persist_noclobber(&path) {
            Ok(_) => Ok(true),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                match self.snapshot_bytes(runtime) {
                    Ok(_) => Ok(false),
                    Err(error) if !repair => Err(error),
                    Err(_) => {
                        ensure!(
                            fs::symlink_metadata(&path)?.is_file()
                                && path.canonicalize()?.parent() == Some(dir.as_path()),
                            "无效规则集快照路径"
                        );
                        e.file.persist(&path).map_err(|error| error.error)?;
                        Ok(true)
                    }
                }
            }
            Err(e) => Err(e.error.into()),
        }
    }

    pub fn snapshot_bytes(&self, runtime: &Path) -> Result<Vec<u8>> {
        let dir = cache_directory(runtime)?;
        let path = runtime.canonicalize()?.join(self.snapshot_path());
        ensure!(
            fs::symlink_metadata(&path)?.is_file()
                && path.canonicalize()?.parent() == Some(dir.as_path()),
            "无效规则集快照路径"
        );
        let bytes = read_snapshot(&path)?;
        ensure!(
            self.revision == Some(Sha256::digest(&bytes).into()),
            "规则集快照校验失败"
        );
        Ok(bytes)
    }
}

fn resolved_destination(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(path.canonicalize()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(resolved_destination(
            path.parent().context("无效 provider 路径")?,
        )?
        .join(path.file_name().context("无效 provider 文件名")?)),
        Err(e) => Err(e.into()),
    }
}

impl Catalog {
    /// Check the final effective mapping. Only the key/path pair actually injected for a binding owns its file.
    pub fn protect_paths(
        &self,
        config: &yaml_serde::Mapping,
        runtime: &Path,
        profile: &str,
    ) -> Result<()> {
        if self.sets.is_empty() {
            return Ok(());
        }
        let runtime = runtime.canonicalize()?;
        let cache = cache_directory(&runtime)?;
        for section in ["proxy-providers", "rule-providers"] {
            let Some(providers) = config.get(section).and_then(|v| v.as_mapping()) else {
                continue;
            };
            for (name, provider) in providers {
                let Some(kind @ ("file" | "http")) = provider.get("type").and_then(|v| v.as_str())
                else {
                    continue;
                };
                let name = name.as_str().context("无效 provider 名称")?;
                let path = match provider.get("path").filter(|v| !v.is_null()) {
                    Some(path) => path.as_str().context("无效 provider 路径")?.to_owned(),
                    None if section == "rule-providers" => format!("rule-providers/{name}.yaml"),
                    None if kind == "http" => format!("provider_{name}.yaml"),
                    None => continue,
                };
                if section == "rule-providers"
                    && self.view(profile).bindings.iter().any(|b| {
                        self.find(b.set_id).is_ok_and(|s| {
                            kind == "file"
                                && name == format!("peko-set-{}", s.id.0)
                                && Path::new(&path)
                                    .components()
                                    .filter(|c| *c != std::path::Component::CurDir)
                                    .eq(Path::new(&s.snapshot_path())
                                        .components()
                                        .filter(|c| *c != std::path::Component::CurDir))
                        })
                    })
                {
                    continue;
                }
                let joined = runtime.join(&path);
                let dest = resolved_destination(&joined)?;
                ensure!(dest.starts_with(&runtime), "Provider 路径必须位于运行目录");
                let in_cache = dest.ancestors().any(|ancestor| {
                    ancestor == cache
                        || (cfg!(windows)
                            && ancestor.as_os_str().eq_ignore_ascii_case(cache.as_os_str()))
                        || (cache.exists()
                            && ancestor.exists()
                            && same_file::is_same_file(ancestor, &cache).unwrap_or(false))
                });
                let mut aliases_snapshot = false;
                if dest.is_file() && cache.is_dir() {
                    let file = same_file::Handle::from_path(&dest)?;
                    for entry in fs::read_dir(&cache)? {
                        let entry = entry?;
                        if entry.file_type()?.is_file()
                            && same_file::Handle::from_path(entry.path())? == file
                        {
                            aliases_snapshot = true;
                            break;
                        }
                    }
                }
                ensure!(
                    !in_cache && !aliases_snapshot,
                    "Provider 路径与受管规则集缓存冲突"
                );
            }
        }
        Ok(())
    }
}

pub async fn download_snapshot_route(
    url: &reqwest::Url,
    route: &crate::network::Route,
    retry_slow: bool,
) -> Result<Vec<u8>> {
    let client = route
        .apply(
            crate::network::client_builder()
                .https_only(true)
                .connect_timeout(std::time::Duration::from_secs(15))
                .read_timeout(std::time::Duration::from_secs(30))
                .timeout(std::time::Duration::from_secs(45)),
        )?
        .build()?;
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| e.without_url())?;
    ensure!(
        response.status().is_success(),
        "规则集下载失败 HTTP {}",
        response.status()
    );
    crate::download::require_complete_response(&response)?;
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= SNAPSHOT_LIMIT as u64),
        "规则集超过 8 MiB"
    );
    let mut bytes = Vec::new();
    let mut watchdog = crate::download::Watchdog::new(retry_slow);
    while let Some(chunk) = watchdog
        .chunk(&mut response)
        .await
        .context("规则集传输失败")?
    {
        let chunk = chunk.as_ref();
        ensure!(
            chunk.len() <= SNAPSHOT_LIMIT - bytes.len(),
            "规则集超过 8 MiB"
        );
        bytes.extend_from_slice(chunk);
    }
    Ok(bytes)
}
