//! Unified plugin registry, built-in catalog, package detection, and clean snapshot swap.

use super::git::{
    GitHostKind, GitSourceSpec, MAX_EXTRACTED_BYTES, MAX_EXTRACTED_FILES, SnapshotStats,
    VersionTrack, compute_tree_digest,
};
use crate::{
    config::{Language, Store, atomic_write},
    file_hash,
    import_plugins::{load_plugin_from_dir, validate_plugin_id},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub const PEKO_CHROME_PLUGIN_ID: &str = "peko.chrome-extension";
pub const PEKO_CHROME_PLUGIN_REPO: &str = "https://github.com/Ive4/Peko-Chrome-Plugin";
pub const PEKO_CHROME_PLUGIN_SLUG: &str = "Ive4/Peko-Chrome-Plugin";
const REGISTRY_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    ImportPlugin,
    BrowserExtension,
    Generic,
}

impl PluginKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImportPlugin => "import_plugin",
            Self::BrowserExtension => "browser_extension",
            Self::Generic => "generic",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BuiltinPluginSpec {
    pub id: &'static str,
    pub kind: PluginKind,
    pub name_zh: &'static str,
    pub name_en: &'static str,
    pub description_zh: &'static str,
    pub description_en: &'static str,
    pub repo_url: &'static str,
    pub repo_slug: &'static str,
    pub aliases: &'static [&'static str],
}

static BUILTIN_PLUGINS: [BuiltinPluginSpec; 1] = [BuiltinPluginSpec {
    id: PEKO_CHROME_PLUGIN_ID,
    kind: PluginKind::BrowserExtension,
    name_zh: "Peko 浏览器伴侣扩展",
    name_en: "Peko Browser Companion Extension",
    description_zh: "适用于 Chrome / Edge / Brave 的浏览器代理伴侣扩展；支持按 Git 版本拉取更新并在本地仅保留当前版本。",
    description_en: "Browser companion extension for Chrome / Edge / Brave, versioned via Git snapshots without keeping local .git history.",
    repo_url: PEKO_CHROME_PLUGIN_REPO,
    repo_slug: PEKO_CHROME_PLUGIN_SLUG,
    aliases: &[
        "chrome",
        "chrome-extension",
        "browser",
        "browser-extension",
        "peko-chrome-plugin",
        "peko.chrome-extension",
    ],
}];

pub fn builtin_plugins() -> &'static [BuiltinPluginSpec] {
    &BUILTIN_PLUGINS
}

pub fn resolve_builtin_alias(input: &str) -> Option<&'static BuiltinPluginSpec> {
    let trimmed = input.trim().trim_end_matches('/').trim_end_matches(".git");
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    BUILTIN_PLUGINS.iter().find(|spec| {
        spec.id.eq_ignore_ascii_case(&lower)
            || spec.repo_slug.eq_ignore_ascii_case(&lower)
            || spec.repo_url.eq_ignore_ascii_case(&lower)
            || spec
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(&lower))
    })
}

pub fn match_builtin_by_source(source: &GitSourceSpec) -> Option<&'static BuiltinPluginSpec> {
    if source.host_kind != GitHostKind::GitHub || source.subdir.is_some() {
        return None;
    }
    BUILTIN_PLUGINS
        .iter()
        .find(|spec| spec.repo_slug.eq_ignore_ascii_case(&source.repo_slug))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPluginTracking {
    pub source: GitSourceSpec,
    pub track: VersionTrack,
    pub installed_commit: String,
    #[serde(default)]
    pub installed_ref: String,
    #[serde(default)]
    pub installed_tag: Option<String>,
    #[serde(default)]
    pub latest_commit: Option<String>,
    #[serde(default)]
    pub latest_ref: Option<String>,
    #[serde(default)]
    pub latest_tag: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<u64>,
    #[serde(default)]
    pub available_branches: Vec<String>,
    #[serde(default)]
    pub available_tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPluginRecord {
    pub id: String,
    pub kind: PluginKind,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub install_rel_dir: String,
    pub source_input: String,
    #[serde(default)]
    pub local_source_path: Option<String>,
    #[serde(default)]
    pub git: Option<GitPluginTracking>,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub file_count: usize,
    #[serde(default)]
    pub total_bytes: u64,
    pub installed_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRegistry {
    pub version: u32,
    #[serde(default)]
    pub plugins: BTreeMap<String, ManagedPluginRecord>,
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self {
            version: REGISTRY_VERSION,
            plugins: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPluginView {
    pub id: String,
    pub kind: PluginKind,
    pub name: String,
    pub version: String,
    pub description: String,
    pub installed: bool,
    pub builtin: bool,
    pub install_path: Option<String>,
    pub source_input: String,
    pub repo_url: Option<String>,
    pub git: Option<GitPluginTracking>,
    pub update_available: bool,
    pub approved: bool,
    pub enabled: bool,
    pub before_activate: bool,
    pub schemes: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub content_sha256: String,
    pub installed_at: Option<u64>,
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub in_store: bool,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub store_source: String,
    #[serde(default)]
    pub official: bool,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub catalog_version: String,
}

#[derive(Clone, Debug)]
pub struct DetectedPlugin {
    pub id: String,
    pub kind: PluginKind,
    pub name: String,
    pub version: String,
    pub description: String,
}

#[derive(Deserialize)]
struct GenericManifest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

fn sanitize_plugin_id_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('.').trim_matches('-');
    if trimmed.is_empty() {
        "plugin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn derive_plugin_id(
    prefix: &str,
    source_hint: Option<&GitSourceSpec>,
    dir: &Path,
) -> Result<String> {
    let base = match source_hint {
        Some(spec) => match &spec.subdir {
            Some(sub) => format!(
                "{}.{}",
                spec.repo_slug.replace('/', "."),
                sub.replace('/', ".")
            ),
            None => spec.repo_slug.replace('/', "."),
        },
        None => dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("local")
            .to_owned(),
    };
    let clean_base = sanitize_plugin_id_component(&base);
    let mut candidate = format!("{prefix}.{clean_base}");
    if candidate.len() > 64 {
        candidate.truncate(64);
        candidate = candidate.trim_end_matches('.').to_owned();
    }
    validate_plugin_id(&candidate)?;
    Ok(candidate)
}

fn read_chrome_locale_messages(dir: &Path) -> BTreeMap<String, String> {
    let locales_dir = dir.join("_locales");
    if !locales_dir.is_dir() {
        return BTreeMap::new();
    }
    let mut candidates = vec![
        locales_dir.join("zh_CN").join("messages.json"),
        locales_dir.join("zh").join("messages.json"),
        locales_dir.join("en").join("messages.json"),
        locales_dir.join("en_US").join("messages.json"),
    ];
    if let Ok(entries) = fs::read_dir(&locales_dir) {
        for entry in entries.flatten() {
            let p = entry.path().join("messages.json");
            if p.is_file() && !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
    for path in candidates {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let mut out = BTreeMap::new();
        for (key, val) in map {
            if let Some(msg) = val.get("message").and_then(|v| v.as_str()) {
                out.insert(key, msg.to_owned());
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    BTreeMap::new()
}

fn resolve_chrome_msg(raw: &str, messages: &BTreeMap<String, String>) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
        && let Some(resolved) = messages.get(inner).or_else(|| {
            messages
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(inner))
                .map(|(_, v)| v)
        })
    {
        return resolved.clone();
    }
    trimmed.to_owned()
}

pub fn detect_plugin_package(
    dir: &Path,
    source_hint: Option<&GitSourceSpec>,
    explicit_kind: Option<PluginKind>,
    explicit_id: Option<&str>,
    fallback_version: Option<&str>,
) -> Result<DetectedPlugin> {
    if let Some(id) = explicit_id {
        validate_plugin_id(id)?;
    }
    let manifest_path = dir.join("manifest.json");
    if manifest_path.is_file() {
        let bytes = fs::read(&manifest_path)
            .with_context(|| format!("无法读取 {}", manifest_path.display()))?;
        let value: Value = serde_json::from_slice(&bytes).context("无法解析 manifest.json")?;
        let is_import = explicit_kind == Some(PluginKind::ImportPlugin)
            || (explicit_kind.is_none() && value.get("api_version").is_some());
        if is_import {
            let (manifest, _, _, _) = load_plugin_from_dir(dir)?;
            if let Some(id) = explicit_id {
                ensure!(
                    manifest.id == id,
                    "指定插件 ID（{id}）与导入插件清单 ID（{}）不一致",
                    manifest.id
                );
            }
            return Ok(DetectedPlugin {
                id: manifest.id,
                kind: PluginKind::ImportPlugin,
                name: manifest.name,
                version: manifest.version,
                description: manifest.description,
            });
        }

        let is_chrome = explicit_kind == Some(PluginKind::BrowserExtension)
            || value
                .get("manifest_version")
                .and_then(|v| v.as_u64())
                .is_some_and(|v| matches!(v, 2 | 3));
        if is_chrome {
            ensure!(
                value
                    .get("manifest_version")
                    .and_then(|v| v.as_u64())
                    .is_some_and(|v| matches!(v, 2 | 3)),
                "浏览器扩展 manifest.json 必须包含 manifest_version (2 或 3)"
            );
            let messages = read_chrome_locale_messages(dir);
            let id = match explicit_id {
                Some(id) => id.to_owned(),
                None => match source_hint.and_then(match_builtin_by_source) {
                    Some(builtin) => builtin.id.to_owned(),
                    None => derive_plugin_id("browser", source_hint, dir)?,
                },
            };
            let raw_name = value.get("name").and_then(|v| v.as_str()).unwrap_or(&id);
            let name = resolve_chrome_msg(raw_name, &messages);
            let version = value
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(fallback_version)
                .unwrap_or("0.0.0")
                .to_owned();
            let description = value
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| resolve_chrome_msg(s, &messages))
                .unwrap_or_default();
            let resolved_name = if name.is_empty() { id.clone() } else { name };
            return Ok(DetectedPlugin {
                id,
                kind: PluginKind::BrowserExtension,
                name: resolved_name,
                version,
                description,
            });
        }
    }

    if explicit_kind == Some(PluginKind::ImportPlugin) {
        bail!("未找到有效的 Peko 导入插件 manifest.json（需要 api_version: 2）");
    }
    if explicit_kind == Some(PluginKind::BrowserExtension) {
        bail!("未找到有效的浏览器扩展 manifest.json（需要 manifest_version: 2 或 3）");
    }

    let meta_path = dir.join("peko-plugin.json");
    let meta = if meta_path.is_file() {
        let bytes = fs::read(&meta_path)?;
        Some(
            serde_json::from_slice::<GenericManifest>(&bytes)
                .context("无法解析 peko-plugin.json")?,
        )
    } else {
        let pkg_path = dir.join("package.json");
        if pkg_path.is_file() {
            fs::read(&pkg_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<GenericManifest>(&bytes).ok())
        } else {
            None
        }
    };

    let id = match explicit_id {
        Some(id) => id.to_owned(),
        None => match meta.as_ref().and_then(|m| m.id.as_deref()) {
            Some(declared) => {
                validate_plugin_id(declared)?;
                declared.to_owned()
            }
            None => derive_plugin_id("plugin", source_hint, dir)?,
        },
    };
    let default_name = match source_hint {
        Some(spec) => spec
            .subdir
            .as_deref()
            .and_then(|s| s.rsplit('/').next())
            .or_else(|| spec.repo_slug.rsplit('/').next())
            .unwrap_or(&id)
            .to_owned(),
        None => dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&id)
            .to_owned(),
    };
    let name = meta
        .as_ref()
        .and_then(|m| m.name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_name)
        .to_owned();
    let version = meta
        .as_ref()
        .and_then(|m| m.version.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(fallback_version)
        .unwrap_or("0.0.0")
        .to_owned();
    let description = meta
        .as_ref()
        .and_then(|m| m.description.as_deref())
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    Ok(DetectedPlugin {
        id,
        kind: PluginKind::Generic,
        name,
        version,
        description,
    })
}

pub fn assert_no_git_recursive(dir: &Path) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let name = entry.file_name();
            ensure!(
                name != ".git",
                "安全校验失败：插件本地目录不允许保留 .git 数据（{}）",
                entry.path().display()
            );
            let meta = fs::symlink_metadata(entry.path())?;
            ensure!(
                !meta.file_type().is_symlink(),
                "安全校验失败：插件目录不允许包含符号链接（{}）",
                entry.path().display()
            );
            if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

pub fn compute_dir_stats(dir: &Path, skip_approval_file: bool) -> Result<SnapshotStats> {
    assert_no_git_recursive(dir)?;
    let mut file_hashes = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(dir)?;
            if skip_approval_file && rel == Path::new("approval.json") {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                ensure!(
                    file_hashes.len() < MAX_EXTRACTED_FILES,
                    "插件文件数量超过上限"
                );
                let (sha, size) = file_hash::hash_file(&path)?;
                total_bytes = total_bytes.saturating_add(size);
                ensure!(
                    total_bytes <= MAX_EXTRACTED_BYTES as u64,
                    "插件目录总大小超过限制"
                );
                let rel_posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                file_hashes.insert(rel_posix, sha);
            }
        }
    }
    Ok(SnapshotStats {
        file_count: file_hashes.len(),
        total_bytes,
        content_sha256: compute_tree_digest(&file_hashes),
    })
}

fn ensure_safe_plugins_dir(root: &Path, rel: &str) -> Result<PathBuf> {
    let base = root.canonicalize().context("无法解析数据目录")?;
    let target = base.join(rel);
    match fs::symlink_metadata(&target) {
        Ok(meta) => ensure!(
            !meta.file_type().is_symlink() && meta.is_dir() && target.canonicalize()? == target,
            "插件存储目录安全校验失败"
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&target)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
            }
        }
        Err(err) => return Err(err.into()),
    }
    Ok(target)
}

fn sync_dir_in_place(src_root: &Path, dst_root: &Path) -> Result<()> {
    fs::create_dir_all(dst_root)?;
    let mut desired_files = BTreeSet::new();
    let mut stack = vec![src_root.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(src_root)?.to_path_buf();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                fs::create_dir_all(dst_root.join(&rel))?;
                stack.push(path);
            } else if meta.is_file() {
                let target = dst_root.join(&rel);
                let bytes = fs::read(&path)?;
                atomic_write(&target, &bytes)?;
                desired_files.insert(rel);
            }
        }
    }
    prune_stale_entries(dst_root, dst_root, &desired_files)?;
    Ok(())
}

fn prune_stale_entries(
    root: &Path,
    current: &Path,
    desired_files: &BTreeSet<PathBuf>,
) -> Result<bool> {
    let mut has_kept = false;
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(root)?;
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            let dir_kept = prune_stale_entries(root, &path, desired_files)?;
            if dir_kept {
                has_kept = true;
            } else {
                let _ = fs::remove_dir(&path);
            }
        } else if desired_files.contains(rel) {
            has_kept = true;
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(has_kept)
}

pub(crate) fn remove_registry_entry_if_present(store: &Store, plugin_id: &str) -> Result<()> {
    let mut registry = store.load_plugin_registry()?;
    if registry.plugins.remove(plugin_id).is_some() {
        store.save_plugin_registry(&registry)?;
    }
    Ok(())
}

impl Store {
    pub fn plugins_root_dir(&self) -> Result<PathBuf> {
        ensure_safe_plugins_dir(&self.root, "plugins")
    }

    pub fn plugin_registry_path(&self) -> Result<PathBuf> {
        Ok(self.plugins_root_dir()?.join("registry.json"))
    }

    pub fn install_rel_dir_for(&self, kind: PluginKind, id: &str) -> Result<String> {
        validate_plugin_id(id)?;
        Ok(match kind {
            PluginKind::ImportPlugin => format!("import-plugins/installed/{id}"),
            PluginKind::BrowserExtension => format!("plugins/browser-extensions/{id}"),
            PluginKind::Generic => format!("plugins/packages/{id}"),
        })
    }

    pub fn install_dir_for(&self, kind: PluginKind, id: &str) -> Result<PathBuf> {
        validate_plugin_id(id)?;
        match kind {
            PluginKind::ImportPlugin => Ok(self.import_plugins_installed_dir()?.join(id)),
            PluginKind::BrowserExtension => {
                Ok(ensure_safe_plugins_dir(&self.root, "plugins/browser-extensions")?.join(id))
            }
            PluginKind::Generic => {
                Ok(ensure_safe_plugins_dir(&self.root, "plugins/packages")?.join(id))
            }
        }
    }

    pub fn load_plugin_registry(&self) -> Result<PluginRegistry> {
        let path = self.plugin_registry_path()?;
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("无法解析插件版本注册表"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PluginRegistry::default()),
            Err(err) => Err(err.into()),
        }
    }

    pub fn save_plugin_registry(&self, registry: &PluginRegistry) -> Result<()> {
        let path = self.plugin_registry_path()?;
        let bytes = serde_json::to_vec_pretty(registry)?;
        atomic_write(&path, &bytes)
    }

    /// Atomically replace the target plugin directory from a clean staged directory,
    /// guaranteeing zero `.git` files on disk and preserving stable paths for browser extensions.
    pub fn replace_plugin_dir_clean(
        &self,
        kind: PluginKind,
        id: &str,
        staging_dir: &Path,
        preserve_import_approval: bool,
    ) -> Result<PathBuf> {
        validate_plugin_id(id)?;
        assert_no_git_recursive(staging_dir)?;

        if kind == PluginKind::ImportPlugin {
            let was_active = self
                .load_import_plugin(id)
                .ok()
                .is_some_and(|p| p.is_active());
            self.install_import_plugin(staging_dir)?;
            if preserve_import_approval && was_active {
                self.set_import_plugin_enabled(id, true)?;
            }
            let target = self.install_dir_for(kind, id)?;
            assert_no_git_recursive(&target)?;
            return Ok(target);
        }

        let target = self.install_dir_for(kind, id)?;
        let parent = target.parent().context("目标插件目录缺少父路径")?;
        fs::create_dir_all(parent)?;

        let local_stage = parent.join(format!(".staging-{}", uuid::Uuid::new_v4().simple()));
        super::git::copy_clean_snapshot_dir(staging_dir, &local_stage)?;

        if !target.exists() {
            if let Err(err) = fs::rename(&local_stage, &target) {
                let _ = fs::remove_dir_all(&local_stage);
                return Err(err).context("无法完成插件目录安装");
            }
            assert_no_git_recursive(&target)?;
            return Ok(target);
        }

        let backup = parent.join(format!(".backup-{}", uuid::Uuid::new_v4().simple()));
        match fs::rename(&target, &backup) {
            Ok(()) => {
                if let Err(err) = fs::rename(&local_stage, &target) {
                    let _ = fs::rename(&backup, &target);
                    let _ = fs::remove_dir_all(&local_stage);
                    return Err(err).context("无法切换插件目录到最新版本");
                }
                let _ = fs::remove_dir_all(&backup);
            }
            Err(_) => {
                // On Windows a browser may hold an open directory handle; update files cleanly in place.
                let sync_result = sync_dir_in_place(&local_stage, &target);
                let _ = fs::remove_dir_all(&local_stage);
                sync_result?;
            }
        }
        assert_no_git_recursive(&target)?;
        Ok(target)
    }

    pub fn list_managed_plugins(&self) -> Result<Vec<ManagedPluginView>> {
        let registry = self.load_plugin_registry()?;
        let import_plugins = self.list_import_plugins().unwrap_or_default();
        let import_map: BTreeMap<String, _> = import_plugins
            .into_iter()
            .map(|item| (item.manifest.id.clone(), item))
            .collect();

        let mut views = Vec::new();
        let mut seen_ids = BTreeSet::new();

        for (id, record) in &registry.plugins {
            let install_dir = self.root.join(&record.install_rel_dir);
            if !install_dir.is_dir() {
                continue;
            }
            let resolved_path = install_dir
                .canonicalize()
                .unwrap_or_else(|_| install_dir.clone())
                .to_string_lossy()
                .into_owned();
            let update_available = record.git.as_ref().is_some_and(|git| {
                git.latest_commit
                    .as_ref()
                    .is_some_and(|latest| latest != &git.installed_commit)
            });
            let repo_url = record
                .git
                .as_ref()
                .map(|g| g.source.repo_display_url().to_owned())
                .or_else(|| {
                    BUILTIN_PLUGINS
                        .iter()
                        .find(|b| b.id == id)
                        .map(|b| b.repo_url.to_owned())
                });
            let builtin = BUILTIN_PLUGINS.iter().any(|b| b.id == id);

            if record.kind == PluginKind::ImportPlugin {
                let Some(import_item) = import_map.get(id) else {
                    continue;
                };
                seen_ids.insert(id.clone());
                views.push(ManagedPluginView {
                    id: id.clone(),
                    kind: PluginKind::ImportPlugin,
                    name: import_item.manifest.name.clone(),
                    version: import_item.manifest.version.clone(),
                    description: import_item.manifest.description.clone(),
                    installed: true,
                    builtin,
                    install_path: Some(resolved_path),
                    source_input: record.source_input.clone(),
                    repo_url,
                    git: record.git.clone(),
                    update_available,
                    approved: import_item.approved,
                    enabled: import_item.enabled,
                    before_activate: import_item.manifest.lifecycle.before_activate,
                    schemes: import_item.manifest.matcher.schemes.clone(),
                    allowed_hosts: import_item
                        .manifest
                        .permissions
                        .network
                        .allowed_hosts
                        .clone(),
                    file_count: record.file_count,
                    total_bytes: record.total_bytes,
                    content_sha256: record.content_sha256.clone(),
                    installed_at: Some(record.installed_at),
                    updated_at: Some(record.updated_at),
                    in_store: false,
                    author: String::new(),
                    tags: Vec::new(),
                    store_source: String::new(),
                    official: false,
                    homepage: None,
                    catalog_version: String::new(),
                });
            } else {
                seen_ids.insert(id.clone());
                let (name, version, description) = match detect_plugin_package(
                    &install_dir,
                    None,
                    Some(record.kind),
                    Some(id),
                    Some(&record.version),
                ) {
                    Ok(detected) => (detected.name, detected.version, detected.description),
                    Err(_) => (
                        record.name.clone(),
                        record.version.clone(),
                        record.description.clone(),
                    ),
                };
                views.push(ManagedPluginView {
                    id: id.clone(),
                    kind: record.kind,
                    name,
                    version,
                    description,
                    installed: true,
                    builtin,
                    install_path: Some(resolved_path),
                    source_input: record.source_input.clone(),
                    repo_url,
                    git: record.git.clone(),
                    update_available,
                    approved: true,
                    enabled: true,
                    before_activate: false,
                    schemes: Vec::new(),
                    allowed_hosts: Vec::new(),
                    file_count: record.file_count,
                    total_bytes: record.total_bytes,
                    content_sha256: record.content_sha256.clone(),
                    installed_at: Some(record.installed_at),
                    updated_at: Some(record.updated_at),
                    in_store: false,
                    author: String::new(),
                    tags: Vec::new(),
                    store_source: String::new(),
                    official: false,
                    homepage: None,
                    catalog_version: String::new(),
                });
            }
        }

        // Reconcile any import plugin installed through legacy paths not yet recorded in registry.json.
        for (id, import_item) in import_map {
            if seen_ids.contains(&id) {
                continue;
            }
            let install_dir = self.install_dir_for(PluginKind::ImportPlugin, &id)?;
            let stats = compute_dir_stats(&install_dir, true).ok();
            views.push(ManagedPluginView {
                id: id.clone(),
                kind: PluginKind::ImportPlugin,
                name: import_item.manifest.name.clone(),
                version: import_item.manifest.version.clone(),
                description: import_item.manifest.description.clone(),
                installed: true,
                builtin: false,
                install_path: Some(
                    install_dir
                        .canonicalize()
                        .unwrap_or(install_dir)
                        .to_string_lossy()
                        .into_owned(),
                ),
                source_input: String::new(),
                repo_url: None,
                git: None,
                update_available: false,
                approved: import_item.approved,
                enabled: import_item.enabled,
                before_activate: import_item.manifest.lifecycle.before_activate,
                schemes: import_item.manifest.matcher.schemes.clone(),
                allowed_hosts: import_item
                    .manifest
                    .permissions
                    .network
                    .allowed_hosts
                    .clone(),
                file_count: stats.as_ref().map_or(2, |s| s.file_count),
                total_bytes: stats.as_ref().map_or(0, |s| s.total_bytes),
                content_sha256: stats.map(|s| s.content_sha256).unwrap_or_default(),
                installed_at: None,
                updated_at: None,
                in_store: false,
                author: String::new(),
                tags: Vec::new(),
                store_source: String::new(),
                official: false,
                homepage: None,
                catalog_version: String::new(),
            });
        }

        views.sort_by(|a, b| {
            kind_sort_rank(a.kind)
                .cmp(&kind_sort_rank(b.kind))
                .then_with(|| b.builtin.cmp(&a.builtin))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(views)
    }

    pub fn list_managed_plugins_with_store(
        &self,
        language: Language,
    ) -> Result<Vec<ManagedPluginView>> {
        let mut views = self.list_managed_plugins()?;
        let catalog = self.load_plugin_store_catalog()?;
        let catalog_map: BTreeMap<String, super::catalog::PluginCatalogEntry> = catalog
            .entries
            .into_iter()
            .map(|entry| (entry.id.clone(), entry))
            .collect();

        for view in &mut views {
            if let Some(entry) = catalog_map.get(&view.id) {
                view.in_store = true;
                view.author.clone_from(&entry.author);
                view.tags.clone_from(&entry.tags);
                view.store_source.clone_from(&entry.store_source);
                view.official = entry.official;
                view.homepage.clone_from(&entry.homepage);
                view.catalog_version.clone_from(&entry.version);
                if view.repo_url.is_none() {
                    view.repo_url = entry.homepage.clone().or_else(|| {
                        entry.repo.as_ref().and_then(|repo| {
                            crate::plugins::git::parse_git_source(repo)
                                .ok()
                                .flatten()
                                .map(|parsed| parsed.source.repo_display_url().to_owned())
                        })
                    });
                }
            }
        }

        for (id, entry) in &catalog_map {
            if views.iter().any(|item| &item.id == id) {
                continue;
            }
            let repo_url = entry.homepage.clone().or_else(|| {
                entry.repo.as_ref().and_then(|repo| {
                    crate::plugins::git::parse_git_source(repo)
                        .ok()
                        .flatten()
                        .map(|parsed| parsed.source.repo_display_url().to_owned())
                })
            });
            let localized_name = entry.localized_name(language);
            let localized_desc = entry.localized_description(language);
            views.push(ManagedPluginView {
                id: entry.id.clone(),
                kind: entry.kind,
                name: if localized_name.is_empty() {
                    entry.id.clone()
                } else {
                    localized_name.to_owned()
                },
                version: entry.version.clone(),
                description: localized_desc.to_owned(),
                installed: false,
                builtin: entry.id == PEKO_CHROME_PLUGIN_ID,
                install_path: None,
                source_input: entry.source_spec.clone(),
                repo_url,
                git: None,
                update_available: false,
                approved: false,
                enabled: false,
                before_activate: false,
                schemes: Vec::new(),
                allowed_hosts: Vec::new(),
                file_count: 0,
                total_bytes: 0,
                content_sha256: String::new(),
                installed_at: None,
                updated_at: None,
                in_store: true,
                author: entry.author.clone(),
                tags: entry.tags.clone(),
                store_source: entry.store_source.clone(),
                official: entry.official,
                homepage: entry.homepage.clone(),
                catalog_version: entry.version.clone(),
            });
        }

        for spec in BUILTIN_PLUGINS {
            if views.iter().any(|item| item.id == spec.id) {
                continue;
            }
            views.push(ManagedPluginView {
                id: spec.id.to_owned(),
                kind: spec.kind,
                name: match language {
                    Language::SimplifiedChinese => spec.name_zh.to_owned(),
                    Language::English => spec.name_en.to_owned(),
                },
                version: String::new(),
                description: match language {
                    Language::SimplifiedChinese => spec.description_zh.to_owned(),
                    Language::English => spec.description_en.to_owned(),
                },
                installed: false,
                builtin: true,
                install_path: None,
                source_input: spec.repo_url.to_owned(),
                repo_url: Some(spec.repo_url.to_owned()),
                git: None,
                update_available: false,
                approved: false,
                enabled: false,
                before_activate: false,
                schemes: Vec::new(),
                allowed_hosts: Vec::new(),
                file_count: 0,
                total_bytes: 0,
                content_sha256: String::new(),
                installed_at: None,
                updated_at: None,
                in_store: true,
                author: "Ive4".to_owned(),
                tags: Vec::new(),
                store_source: super::catalog::DEFAULT_PLUGIN_STORE_SLUG.to_owned(),
                official: true,
                homepage: Some(spec.repo_url.to_owned()),
                catalog_version: String::new(),
            });
        }
        views.sort_by(|a, b| {
            b.official
                .cmp(&a.official)
                .then_with(|| kind_sort_rank(a.kind).cmp(&kind_sort_rank(b.kind)))
                .then_with(|| b.builtin.cmp(&a.builtin))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(views)
    }

    pub fn list_managed_plugins_with_catalog(
        &self,
        language: Language,
    ) -> Result<Vec<ManagedPluginView>> {
        self.list_managed_plugins_with_store(language)
    }

    pub fn load_managed_plugin(&self, plugin_id: &str) -> Result<ManagedPluginView> {
        validate_plugin_id(plugin_id)?;
        self.list_managed_plugins()?
            .into_iter()
            .find(|item| item.id == plugin_id)
            .with_context(|| format!("未安装插件：{plugin_id}"))
    }

    pub fn remove_managed_plugin(&self, plugin_id: &str) -> Result<()> {
        validate_plugin_id(plugin_id)?;
        let mut registry = self.load_plugin_registry()?;
        let mut removed = false;

        if let Some(record) = registry.plugins.remove(plugin_id) {
            let dir = self.root.join(&record.install_rel_dir);
            if dir.exists() {
                fs::remove_dir_all(&dir)?;
            }
            self.save_plugin_registry(&registry)?;
            removed = true;
        }

        let import_dir = self.import_plugins_installed_dir()?.join(plugin_id);
        if import_dir.exists() {
            fs::remove_dir_all(&import_dir)?;
            removed = true;
        }

        for kind in [PluginKind::BrowserExtension, PluginKind::Generic] {
            let dir = self.install_dir_for(kind, plugin_id)?;
            if dir.exists() {
                fs::remove_dir_all(&dir)?;
                removed = true;
            }
        }

        ensure!(removed, "未安装插件：{plugin_id}");
        Ok(())
    }
}

fn kind_sort_rank(kind: PluginKind) -> u8 {
    match kind {
        PluginKind::BrowserExtension => 0,
        PluginKind::ImportPlugin => 1,
        PluginKind::Generic => 2,
    }
}
