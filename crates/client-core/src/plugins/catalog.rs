//! Plugin Store catalog discovery, validation, local caching, and multi-source management.

use super::git::{
    GitHostKind, GitSourceSpec, discover_remote_refs, download_bounded, parse_git_source,
    valid_git_ref, valid_subdir,
};
use super::store::{PEKO_CHROME_PLUGIN_ID, PEKO_CHROME_PLUGIN_SLUG, PluginKind};
use crate::{
    config::{Language, Store, atomic_write},
    import_plugins::{manifest::is_blocked_local_host, validate_plugin_id},
    network::Route,
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

pub const DEFAULT_PLUGIN_STORE_REPO: &str = "https://github.com/Ive4/Clash-Plugins";
pub const DEFAULT_PLUGIN_STORE_SLUG: &str = "Ive4/Clash-Plugins";
pub const PLUGIN_STORE_CATALOG_FILE: &str = "plugins.json";
pub const PLUGIN_STORE_SCHEMA_VERSION: u32 = 1;
pub const MAX_CATALOG_BYTES: usize = 512 * 1024;
pub const MAX_CATALOG_ENTRIES: usize = 200;
pub const MAX_STORE_SOURCES: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginStoreMeta {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub name_en: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub description_en: String,
    #[serde(default)]
    pub homepage: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCatalogEntry {
    pub id: String,
    pub kind: PluginKind,
    pub name: String,
    #[serde(default)]
    pub name_en: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub description_en: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub subdir: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub official: bool,
    pub source_spec: String,
    #[serde(default)]
    pub store_source: String,
}

impl PluginCatalogEntry {
    pub fn localized_name(&self, language: Language) -> &str {
        match language {
            Language::SimplifiedChinese => {
                if !self.name.trim().is_empty() {
                    self.name.trim()
                } else {
                    self.name_en.trim()
                }
            }
            Language::English => {
                if !self.name_en.trim().is_empty() {
                    self.name_en.trim()
                } else {
                    self.name.trim()
                }
            }
        }
    }

    pub fn localized_description(&self, language: Language) -> &str {
        match language {
            Language::SimplifiedChinese => {
                if !self.description.trim().is_empty() {
                    self.description.trim()
                } else {
                    self.description_en.trim()
                }
            }
            Language::English => {
                if !self.description_en.trim().is_empty() {
                    self.description_en.trim()
                } else {
                    self.description.trim()
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginStoreCatalogCache {
    pub version: u32,
    #[serde(default)]
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub entries: Vec<PluginCatalogEntry>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl Default for PluginStoreCatalogCache {
    fn default() -> Self {
        Self {
            version: PLUGIN_STORE_SCHEMA_VERSION,
            updated_at: None,
            sources: vec![DEFAULT_PLUGIN_STORE_SLUG.to_owned()],
            entries: default_fallback_catalog(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginStoreSourcesConfig {
    pub version: u32,
    #[serde(default)]
    pub custom_sources: Vec<String>,
}

impl Default for PluginStoreSourcesConfig {
    fn default() -> Self {
        Self {
            version: PLUGIN_STORE_SCHEMA_VERSION,
            custom_sources: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct RawCatalogDocument {
    schema_version: u32,
    #[serde(default)]
    store: PluginStoreMeta,
    #[serde(default)]
    plugins: Vec<RawCatalogPlugin>,
}

#[derive(Deserialize)]
struct RawCatalogPlugin {
    id: String,
    kind: PluginKind,
    name: String,
    #[serde(default)]
    name_en: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    description_en: String,
    #[serde(default)]
    author: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    subdir: Option<String>,
    #[serde(default)]
    git_ref: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    official: bool,
}

pub fn default_fallback_catalog() -> Vec<PluginCatalogEntry> {
    vec![
        PluginCatalogEntry {
            id: PEKO_CHROME_PLUGIN_ID.to_owned(),
            kind: PluginKind::BrowserExtension,
            name: "Peko 浏览器伴侣扩展".to_owned(),
            name_en: "Peko Browser Companion Extension".to_owned(),
            description: "适用于 Chrome / Edge / Brave 的浏览器代理伴侣扩展，支持查看当前站点代理状态与按站点动态分流。".to_owned(),
            description_en: "Browser companion extension for Chrome / Edge / Brave to inspect active-site proxy routing and adjust per-site rules.".to_owned(),
            author: "Ive4".to_owned(),
            version: "1.0.0".to_owned(),
            tags: vec![
                "browser".to_owned(),
                "chrome".to_owned(),
                "edge".to_owned(),
                "rules".to_owned(),
            ],
            repo: Some(PEKO_CHROME_PLUGIN_SLUG.to_owned()),
            subdir: None,
            git_ref: None,
            homepage: Some("https://github.com/Ive4/Peko-Chrome-Plugin".to_owned()),
            official: true,
            source_spec: PEKO_CHROME_PLUGIN_SLUG.to_owned(),
            store_source: DEFAULT_PLUGIN_STORE_SLUG.to_owned(),
        },
        PluginCatalogEntry {
            id: "ive4.nextin".to_owned(),
            kind: PluginKind::ImportPlugin,
            name: "Nextin 订阅导入".to_owned(),
            name_en: "Nextin Subscription Importer".to_owned(),
            description: "导入 Nextin 订阅链接，或登录服务商面板获取 Mihomo 配置和套餐用量（支持启用前自动刷新与重新认证）。".to_owned(),
            description_en: "Import Nextin links or sign in to provider panels to fetch Mihomo configs and quota usage with before-activate refresh.".to_owned(),
            author: "Ive4".to_owned(),
            version: "0.2.0".to_owned(),
            tags: vec![
                "subscription".to_owned(),
                "panel".to_owned(),
                "import".to_owned(),
            ],
            repo: None,
            subdir: Some("nextin".to_owned()),
            git_ref: None,
            homepage: Some("https://github.com/Ive4/Clash-Plugins/tree/main/nextin".to_owned()),
            official: true,
            source_spec: "https://github.com/Ive4/Clash-Plugins/tree/main/nextin".to_owned(),
            store_source: DEFAULT_PLUGIN_STORE_SLUG.to_owned(),
        },
    ]
}

fn validate_https_url(raw: &str, label: &str, allow_local_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).with_context(|| format!("{label} 格式无效"))?;
    let is_local_http = allow_local_http
        && parsed.scheme().eq_ignore_ascii_case("http")
        && parsed.host_str() == Some("127.0.0.1");
    ensure!(
        parsed.scheme().eq_ignore_ascii_case("https") || is_local_http,
        "{label} 仅支持 HTTPS 地址"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{label} 不能包含凭据"
    );
    if !is_local_http {
        let host = parsed
            .host_str()
            .with_context(|| format!("{label} 缺少主机名"))?;
        ensure!(
            !is_blocked_local_host(host),
            "{label} 不能指向本机回环或链路本地地址"
        );
    }
    Ok(trimmed.to_owned())
}

pub fn is_official_store_source(source: &str) -> bool {
    let trimmed = source.trim().trim_end_matches('/').trim_end_matches(".git");
    trimmed.eq_ignore_ascii_case(DEFAULT_PLUGIN_STORE_SLUG)
        || trimmed.eq_ignore_ascii_case(DEFAULT_PLUGIN_STORE_REPO)
        || trimmed.eq_ignore_ascii_case(
            "https://raw.githubusercontent.com/Ive4/Clash-Plugins/main/plugins.json",
        )
}

pub fn normalize_store_source_input(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "请输入插件商店源地址或 Git 仓库");
    if is_official_store_source(trimmed) {
        return Ok(DEFAULT_PLUGIN_STORE_SLUG.to_owned());
    }
    if let Ok(url) = Url::parse(trimmed)
        && url.path().to_ascii_lowercase().ends_with(".json")
    {
        return validate_https_url(trimmed, "插件商店 JSON 地址", false);
    }
    if let Some(parsed) = parse_git_source(trimmed)? {
        return Ok(parsed
            .source
            .display_source(parsed.requested_ref.as_deref()));
    }
    bail!("仅支持 HTTPS Git 仓库（如 owner/repo）或 HTTPS plugins.json 链接");
}

fn format_git_source_with_subdir(
    git_spec: &GitSourceSpec,
    subdir: Option<&str>,
    git_ref: Option<&str>,
) -> Result<String> {
    if let Some(sub) = subdir {
        ensure!(valid_subdir(sub), "插件子目录路径无效：{sub}");
    }
    if let Some(r) = git_ref {
        ensure!(valid_git_ref(r), "插件 Git 引用无效：{r}");
    }
    let full_subdir = match (&git_spec.subdir, subdir) {
        (Some(base), Some(sub)) => Some(format!("{base}/{sub}")),
        (Some(base), None) => Some(base.clone()),
        (None, Some(sub)) => Some(sub.to_owned()),
        (None, None) => None,
    };
    let mut spec = git_spec.clone();
    spec.subdir = full_subdir;
    if spec.host_kind == GitHostKind::GitHub {
        return Ok(spec.display_source(git_ref));
    }
    if let Some(sub) = spec.subdir.as_deref() {
        let target_ref = git_ref.unwrap_or("main");
        return match spec.host_kind {
            GitHostKind::GitLab => Ok(format!(
                "{}/-/tree/{target_ref}/{sub}",
                spec.repo_display_url()
            )),
            GitHostKind::Gitea | GitHostKind::GitHub | GitHostKind::Generic => Ok(format!(
                "{}/tree/{target_ref}/{sub}",
                spec.repo_display_url()
            )),
        };
    }
    Ok(spec.display_source(git_ref))
}

fn resolve_entry_source_spec(
    entry: &RawCatalogPlugin,
    origin_source: &str,
    origin_git: Option<(&GitSourceSpec, &str)>,
    allow_local_http: bool,
) -> Result<String> {
    let subdir = entry
        .subdir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let git_ref = entry
        .git_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(sub) = subdir {
        ensure!(valid_subdir(sub), "插件 {} 子目录无效：{sub}", entry.id);
    }
    if let Some(r) = git_ref {
        ensure!(valid_git_ref(r), "插件 {} Git 引用无效：{r}", entry.id);
    }

    if let Some(repo) = entry
        .repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if allow_local_http && repo.starts_with("http://127.0.0.1:") {
            let mut out = repo.trim_end_matches('/').to_owned();
            if let Some(sub) = subdir {
                let target_ref = git_ref.unwrap_or("main");
                out = format!("{out}/tree/{target_ref}/{sub}");
            } else if let Some(r) = git_ref {
                out = format!("{out}@{r}");
            }
            return Ok(out);
        }
        let parsed = parse_git_source(repo)?
            .with_context(|| format!("插件 {} 的 repo 必须是有效的 Git 仓库", entry.id))?;
        let effective_ref = git_ref.or(parsed.requested_ref.as_deref());
        return format_git_source_with_subdir(&parsed.source, subdir, effective_ref);
    }

    if let Some(sub) = subdir {
        if let Some((origin_spec, default_ref)) = origin_git {
            if origin_spec.host_kind == GitHostKind::GitHub && git_ref.is_none() {
                let full_sub = match &origin_spec.subdir {
                    Some(base) => format!("{base}/{sub}"),
                    None => sub.to_owned(),
                };
                return Ok(format!(
                    "{}/tree/{default_ref}/{full_sub}",
                    origin_spec.repo_display_url()
                ));
            }
            return format_git_source_with_subdir(
                origin_spec,
                Some(sub),
                Some(git_ref.unwrap_or(default_ref)),
            );
        }
        let origin_path = Path::new(origin_source);
        if origin_path.is_dir() {
            let root = origin_path
                .canonicalize()
                .context("无法解析本地商店根目录")?;
            let target = root
                .join(sub)
                .canonicalize()
                .with_context(|| format!("插件 {} 子目录不存在：{sub}", entry.id))?;
            ensure!(
                target.starts_with(&root),
                "插件 {} 子目录越界：{sub}",
                entry.id
            );
            return Ok(target.to_string_lossy().into_owned());
        }
    }

    bail!("插件 {} 缺少可解析的安装源（repo 或 subdir）", entry.id);
}

pub fn parse_and_validate_catalog(
    bytes: &[u8],
    origin_source: &str,
    origin_git: Option<(&GitSourceSpec, &str)>,
) -> Result<(PluginStoreMeta, Vec<PluginCatalogEntry>)> {
    parse_and_validate_catalog_inner(bytes, origin_source, origin_git, false)
}

fn parse_and_validate_catalog_inner(
    bytes: &[u8],
    origin_source: &str,
    origin_git: Option<(&GitSourceSpec, &str)>,
    allow_local_http: bool,
) -> Result<(PluginStoreMeta, Vec<PluginCatalogEntry>)> {
    ensure!(
        bytes.len() <= MAX_CATALOG_BYTES,
        "插件商店目录文件超过大小限制（512 KiB）"
    );
    let mut doc: RawCatalogDocument =
        serde_json::from_slice(bytes).context("无法解析插件商店目录 plugins.json")?;
    ensure!(
        doc.schema_version == PLUGIN_STORE_SCHEMA_VERSION,
        "不支持的插件商店目录版本：{}（仅支持 schema_version = {}）",
        doc.schema_version,
        PLUGIN_STORE_SCHEMA_VERSION
    );
    ensure!(
        doc.plugins.len() <= MAX_CATALOG_ENTRIES,
        "插件商店条目数量超过限制（最多 {} 项）",
        MAX_CATALOG_ENTRIES
    );

    if let Some(homepage) = doc.store.homepage.as_deref() {
        let trimmed = homepage.trim();
        if trimmed.is_empty() {
            doc.store.homepage = None;
        } else {
            doc.store.homepage = Some(validate_https_url(
                trimmed,
                "商店主页地址",
                allow_local_http,
            )?);
        }
    }

    let mut seen_ids = BTreeSet::new();
    let mut entries = Vec::with_capacity(doc.plugins.len());
    for raw in doc.plugins {
        let id = raw.id.trim().to_owned();
        validate_plugin_id(&id)?;
        ensure!(seen_ids.insert(id.clone()), "插件商店目录包含重复 ID：{id}");

        let name = raw.name.trim().to_owned();
        let name_en = raw.name_en.trim().to_owned();
        ensure!(
            !name.is_empty() || !name_en.is_empty(),
            "插件 {id} 缺少显示名称"
        );
        ensure!(
            name.len() <= 128 && name_en.len() <= 128,
            "插件 {id} 名称过长"
        );

        let homepage = match raw
            .homepage
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(url) => Some(validate_https_url(url, "插件主页地址", allow_local_http)?),
            None => None,
        };
        let source_spec =
            resolve_entry_source_spec(&raw, origin_source, origin_git, allow_local_http)?;

        let tags: Vec<String> = raw
            .tags
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty() && t.len() <= 32)
            .take(12)
            .collect();

        entries.push(PluginCatalogEntry {
            id,
            kind: raw.kind,
            name: if name.is_empty() {
                name_en.clone()
            } else {
                name
            },
            name_en,
            description: raw.description.trim().to_owned(),
            description_en: raw.description_en.trim().to_owned(),
            author: raw.author.trim().to_owned(),
            version: raw.version.trim().to_owned(),
            tags,
            repo: raw
                .repo
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            subdir: raw
                .subdir
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            git_ref: raw
                .git_ref
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            homepage,
            official: raw.official && is_official_store_source(origin_source),
            source_spec,
            store_source: origin_source.to_owned(),
        });
    }

    Ok((doc.store, entries))
}

pub async fn fetch_store_catalog_from_source(
    source: &str,
    routes: &[Route],
    allow_local_http: bool,
) -> Result<(PluginStoreMeta, Vec<PluginCatalogEntry>)> {
    let trimmed = source.trim();
    ensure!(!trimmed.is_empty(), "商店源地址不能为空");

    let local_path = Path::new(trimmed);
    if local_path.is_dir() {
        let catalog_path = local_path.join(PLUGIN_STORE_CATALOG_FILE);
        let bytes = fs::read(&catalog_path)
            .with_context(|| format!("找不到本地插件商店目录文件：{}", catalog_path.display()))?;
        return parse_and_validate_catalog_inner(&bytes, trimmed, None, allow_local_http);
    }
    if local_path.is_file() {
        let bytes = fs::read(local_path)
            .with_context(|| format!("无法读取插件商店文件：{}", local_path.display()))?;
        let parent = local_path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| trimmed.to_owned());
        return parse_and_validate_catalog_inner(&bytes, &parent, None, allow_local_http);
    }

    if let Ok(url) = Url::parse(trimmed)
        && url.path().to_ascii_lowercase().ends_with(".json")
    {
        let validated = validate_https_url(trimmed, "插件商店 JSON 地址", allow_local_http)?;
        let bytes = download_bounded(
            &validated,
            Some("application/json"),
            Some("Peko-PluginStore/1.0"),
            MAX_CATALOG_BYTES,
            routes,
            allow_local_http,
        )
        .await?
        .with_context(|| format!("未找到插件商店目录文件：{validated}"))?;
        return parse_and_validate_catalog_inner(&bytes, &validated, None, allow_local_http);
    }

    let git_spec = if allow_local_http && trimmed.starts_with("http://127.0.0.1:") {
        GitSourceSpec {
            host_kind: GitHostKind::Generic,
            repo_url: trimmed.trim_end_matches('/').to_owned(),
            repo_slug: "local/store".to_owned(),
            subdir: None,
        }
    } else {
        let parsed =
            parse_git_source(trimmed)?.with_context(|| format!("无法识别插件商店源：{trimmed}"))?;
        parsed.source
    };

    let refs = discover_remote_refs(&git_spec, routes).await?;
    let default_ref = refs
        .default_branch
        .as_deref()
        .or_else(|| refs.branches.first().map(|b| b.name.as_str()))
        .unwrap_or("main");
    let catalog_rel = match &git_spec.subdir {
        Some(sub) => format!("{sub}/{PLUGIN_STORE_CATALOG_FILE}"),
        None => PLUGIN_STORE_CATALOG_FILE.to_owned(),
    };
    let raw_url = git_spec
        .raw_file_url(default_ref, &catalog_rel)
        .with_context(|| {
            format!(
                "暂不支持从 {} 拉取原始 plugins.json，请使用 GitHub/GitLab/Gitea 或直接填写 plugins.json 的 HTTPS 链接",
                git_spec.repo_display_url()
            )
        })?;
    let bytes = download_bounded(
        &raw_url,
        Some("application/json"),
        Some("Peko-PluginStore/1.0"),
        MAX_CATALOG_BYTES,
        routes,
        allow_local_http,
    )
    .await?
    .with_context(|| format!("仓库未包含根目录 {catalog_rel}：{raw_url}"))?;

    parse_and_validate_catalog_inner(
        &bytes,
        trimmed,
        Some((&git_spec, default_ref)),
        allow_local_http,
    )
}

impl Store {
    pub fn plugin_store_catalog_path(&self) -> Result<std::path::PathBuf> {
        Ok(self.plugins_root_dir()?.join("store-catalog.json"))
    }

    pub fn plugin_store_sources_path(&self) -> Result<std::path::PathBuf> {
        Ok(self.plugins_root_dir()?.join("store-sources.json"))
    }

    pub fn load_plugin_store_sources(&self) -> Result<Vec<String>> {
        let path = self.plugin_store_sources_path()?;
        let config: PluginStoreSourcesConfig = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("无法解析插件商店源配置")?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                PluginStoreSourcesConfig::default()
            }
            Err(err) => return Err(err.into()),
        };
        let mut sources = vec![DEFAULT_PLUGIN_STORE_SLUG.to_owned()];
        for custom in config.custom_sources {
            let trimmed = custom.trim();
            if !trimmed.is_empty()
                && !is_official_store_source(trimmed)
                && !sources.iter().any(|s| s.eq_ignore_ascii_case(trimmed))
            {
                sources.push(trimmed.to_owned());
            }
        }
        Ok(sources)
    }

    fn save_plugin_store_sources(&self, custom_sources: Vec<String>) -> Result<()> {
        let path = self.plugin_store_sources_path()?;
        let bytes = serde_json::to_vec_pretty(&PluginStoreSourcesConfig {
            version: PLUGIN_STORE_SCHEMA_VERSION,
            custom_sources,
        })?;
        atomic_write(&path, &bytes)
    }

    pub fn add_plugin_store_source(&self, source: &str) -> Result<Vec<String>> {
        let normalized = normalize_store_source_input(source)?;
        ensure!(
            !is_official_store_source(&normalized),
            "官方插件商店源已内置，无需重复添加"
        );
        let current = self.load_plugin_store_sources()?;
        ensure!(
            current.len() < MAX_STORE_SOURCES,
            "自定义商店源数量已达上限（最多 {} 个）",
            MAX_STORE_SOURCES
        );
        if current.iter().any(|s| s.eq_ignore_ascii_case(&normalized)) {
            return Ok(current);
        }
        let mut custom: Vec<String> = current.into_iter().skip(1).collect();
        custom.push(normalized);
        self.save_plugin_store_sources(custom)?;
        self.load_plugin_store_sources()
    }

    pub fn remove_plugin_store_source(&self, source: &str) -> Result<Vec<String>> {
        let trimmed = source.trim();
        ensure!(
            !is_official_store_source(trimmed),
            "不能移除内置官方插件商店源"
        );
        let current = self.load_plugin_store_sources()?;
        let before = current.len();
        let custom: Vec<String> = current
            .into_iter()
            .skip(1)
            .filter(|s| !s.eq_ignore_ascii_case(trimmed))
            .collect();
        ensure!(custom.len() + 1 < before, "未找到商店源：{trimmed}");
        self.save_plugin_store_sources(custom)?;
        self.load_plugin_store_sources()
    }

    pub fn load_plugin_store_catalog(&self) -> Result<PluginStoreCatalogCache> {
        let path = self.plugin_store_catalog_path()?;
        let mut cache = match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice::<PluginStoreCatalogCache>(&bytes).unwrap_or_default()
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                PluginStoreCatalogCache::default()
            }
            Err(err) => return Err(err.into()),
        };
        if cache.entries.is_empty() {
            cache.entries = default_fallback_catalog();
        }
        if cache.sources.is_empty() {
            cache.sources = self.load_plugin_store_sources()?;
        }
        Ok(cache)
    }

    pub fn save_plugin_store_catalog(&self, cache: &PluginStoreCatalogCache) -> Result<()> {
        let path = self.plugin_store_catalog_path()?;
        let bytes = serde_json::to_vec_pretty(cache)?;
        atomic_write(&path, &bytes)
    }
}

pub async fn refresh_plugin_store_catalog(
    store: &Store,
    routes: &[Route],
) -> Result<PluginStoreCatalogCache> {
    let sources = store.load_plugin_store_sources()?;
    let prior = store.load_plugin_store_catalog().unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut by_id: BTreeMap<String, PluginCatalogEntry> = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut any_succeeded = false;

    for source in &sources {
        match fetch_store_catalog_from_source(source, routes, false).await {
            Ok((_meta, entries)) => {
                any_succeeded = true;
                for entry in entries {
                    by_id.entry(entry.id.clone()).or_insert(entry);
                }
            }
            Err(err) => {
                warnings.push(format!("{source}：{err:#}"));
                for prev in prior
                    .entries
                    .iter()
                    .filter(|item| item.store_source.eq_ignore_ascii_case(source))
                {
                    by_id.entry(prev.id.clone()).or_insert_with(|| prev.clone());
                }
                if is_official_store_source(source) {
                    for fallback in default_fallback_catalog() {
                        by_id.entry(fallback.id.clone()).or_insert(fallback);
                    }
                }
            }
        }
    }

    ensure!(any_succeeded, "刷新插件商店失败（{}）", warnings.join("；"));

    let mut entries: Vec<PluginCatalogEntry> = by_id.into_values().collect();
    entries.sort_by(|a, b| b.official.cmp(&a.official).then_with(|| a.id.cmp(&b.id)));

    let cache = PluginStoreCatalogCache {
        version: PLUGIN_STORE_SCHEMA_VERSION,
        updated_at: Some(now),
        sources,
        entries,
        warnings,
    };
    store.save_plugin_store_catalog(&cache)?;
    Ok(cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn pkt_line(payload: &str) -> Vec<u8> {
        let len = payload.len() + 4;
        let mut out = format!("{len:04x}").into_bytes();
        out.extend_from_slice(payload.as_bytes());
        out
    }

    #[test]
    fn parse_validates_official_catalog_and_resolves_subdir_and_external_repo() {
        let raw = serde_json::to_vec(&json!({
            "schema_version": 1,
            "store": {
                "id": "ive4.peko-official",
                "name": "Peko 官方插件商店",
                "name_en": "Peko Official Plugin Store",
                "homepage": "https://github.com/Ive4/Clash-Plugins"
            },
            "plugins": [
                {
                    "id": "peko.chrome-extension",
                    "kind": "browser_extension",
                    "name": "Peko 浏览器伴侣扩展",
                    "name_en": "Peko Browser Companion Extension",
                    "description": "浏览器伴侣扩展",
                    "author": "Ive4",
                    "version": "1.0.0",
                    "tags": ["browser", "chrome"],
                    "repo": "Ive4/Peko-Chrome-Plugin",
                    "homepage": "https://github.com/Ive4/Peko-Chrome-Plugin",
                    "official": true
                },
                {
                    "id": "ive4.nextin",
                    "kind": "import_plugin",
                    "name": "Nextin 订阅导入",
                    "description": "导入 Nextin",
                    "author": "Ive4",
                    "version": "0.2.0",
                    "tags": ["import"],
                    "subdir": "nextin",
                    "official": true
                }
            ]
        }))
        .unwrap();

        let origin = GitSourceSpec {
            host_kind: GitHostKind::GitHub,
            repo_url: DEFAULT_PLUGIN_STORE_REPO.to_owned(),
            repo_slug: DEFAULT_PLUGIN_STORE_SLUG.to_owned(),
            subdir: None,
        };
        let (meta, entries) =
            parse_and_validate_catalog(&raw, DEFAULT_PLUGIN_STORE_SLUG, Some((&origin, "main")))
                .unwrap();
        assert_eq!(meta.id, "ive4.peko-official");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].source_spec, "Ive4/Peko-Chrome-Plugin");
        assert!(entries[0].official);
        assert_eq!(
            entries[1].source_spec,
            "https://github.com/Ive4/Clash-Plugins/tree/main/nextin"
        );
        assert!(entries[1].official);
    }

    #[test]
    fn parse_rejects_traversal_non_https_and_duplicate_ids() {
        let origin = GitSourceSpec {
            host_kind: GitHostKind::GitHub,
            repo_url: DEFAULT_PLUGIN_STORE_REPO.to_owned(),
            repo_slug: DEFAULT_PLUGIN_STORE_SLUG.to_owned(),
            subdir: None,
        };
        let bad_subdir = serde_json::to_vec(&json!({
            "schema_version": 1,
            "plugins": [{
                "id": "bad.sub",
                "kind": "generic",
                "name": "Bad",
                "subdir": "../secret"
            }]
        }))
        .unwrap();
        assert!(
            parse_and_validate_catalog(&bad_subdir, "owner/repo", Some((&origin, "main"))).is_err()
        );

        let bad_homepage = serde_json::to_vec(&json!({
            "schema_version": 1,
            "plugins": [{
                "id": "bad.http",
                "kind": "generic",
                "name": "Bad",
                "repo": "owner/repo",
                "homepage": "http://example.com"
            }]
        }))
        .unwrap();
        assert!(
            parse_and_validate_catalog(&bad_homepage, "owner/repo", Some((&origin, "main")))
                .is_err()
        );

        let dup = serde_json::to_vec(&json!({
            "schema_version": 1,
            "plugins": [
                {"id": "dup.id", "kind": "generic", "name": "A", "repo": "owner/a"},
                {"id": "dup.id", "kind": "generic", "name": "B", "repo": "owner/b"}
            ]
        }))
        .unwrap();
        assert!(parse_and_validate_catalog(&dup, "owner/repo", Some((&origin, "main"))).is_err());
    }

    #[tokio::test]
    async fn fetch_catalog_from_local_http_git_and_local_dir() {
        let catalog_bytes = serde_json::to_vec(&json!({
            "schema_version": 1,
            "store": { "id": "mock.store", "name": "Mock Store" },
            "plugins": [{
                "id": "mock.tool",
                "kind": "generic",
                "name": "Mock Tool",
                "version": "1.2.3",
                "repo": "Ive4/Peko-Chrome-Plugin",
                "official": true
            }]
        }))
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = catalog_bytes.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let served = served.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, ctype, body) = if path.contains("/info/refs") {
                        let mut out = Vec::new();
                        out.extend(pkt_line("# service=git-upload-pack\n"));
                        out.extend(b"0000");
                        let sha = "1111111111111111111111111111111111111111";
                        out.extend(pkt_line(&format!(
                            "{sha} HEAD\0symref=HEAD:refs/heads/main agent=git/2.45.0\n"
                        )));
                        out.extend(pkt_line(&format!("{sha} refs/heads/main\n")));
                        out.extend(b"0000");
                        ("200 OK", "application/x-git-upload-pack-advertisement", out)
                    } else if path == "/owner/store/raw/main/plugins.json" {
                        ("200 OK", "application/json", served)
                    } else {
                        ("404 Not Found", "text/plain", b"not found".to_vec())
                    };
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                });
            }
        });

        let url = format!("http://127.0.0.1:{port}/owner/store");
        let (meta, entries) = fetch_store_catalog_from_source(&url, &[], true)
            .await
            .unwrap();
        assert_eq!(meta.id, "mock.store");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "mock.tool");
        // Non-official store source cannot self-mark entries as official.
        assert!(!entries[0].official);
        handle.abort();

        // Local directory store with subdir plugin
        let temp = tempfile::tempdir().unwrap();
        let sub = temp.path().join("demo");
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            sub.join("peko-plugin.json"),
            br#"{"id":"local.demo","name":"Demo","version":"0.1.0"}"#,
        )
        .unwrap();
        fs::write(
            temp.path().join("plugins.json"),
            serde_json::to_vec(&json!({
                "schema_version": 1,
                "store": { "id": "local.store", "name": "Local Store" },
                "plugins": [{
                    "id": "local.demo",
                    "kind": "generic",
                    "name": "Local Demo",
                    "subdir": "demo"
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let (local_meta, local_entries) =
            fetch_store_catalog_from_source(&temp.path().to_string_lossy(), &[], false)
                .await
                .unwrap();
        assert_eq!(local_meta.id, "local.store");
        assert_eq!(local_entries.len(), 1);
        assert!(local_entries[0].source_spec.ends_with("demo"));
    }

    #[test]
    fn store_sources_and_fallback_catalog_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store {
            root: temp.path().to_path_buf(),
        };
        let initial_sources = store.load_plugin_store_sources().unwrap();
        assert_eq!(initial_sources, vec![DEFAULT_PLUGIN_STORE_SLUG.to_owned()]);

        // Adding duplicate official source is rejected; removing official source is rejected.
        assert!(
            store
                .add_plugin_store_source("https://github.com/Ive4/Clash-Plugins")
                .is_err()
        );
        assert!(
            store
                .remove_plugin_store_source(DEFAULT_PLUGIN_STORE_SLUG)
                .is_err()
        );

        let updated = store
            .add_plugin_store_source("owner/custom-plugins")
            .unwrap();
        assert_eq!(
            updated,
            vec![DEFAULT_PLUGIN_STORE_SLUG, "owner/custom-plugins"]
        );

        let after_remove = store
            .remove_plugin_store_source("owner/custom-plugins")
            .unwrap();
        assert_eq!(after_remove, vec![DEFAULT_PLUGIN_STORE_SLUG]);

        let cache = store.load_plugin_store_catalog().unwrap();
        assert!(cache.entries.iter().any(|e| e.id == PEKO_CHROME_PLUGIN_ID));
        assert!(cache.entries.iter().any(|e| e.id == "ive4.nextin"));
    }
}
