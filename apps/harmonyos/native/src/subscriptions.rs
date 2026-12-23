//! Multi-subscription manager under `<filesDir>/profiles/index.json` + `items/<id>.yaml`,
//! keeping legacy `<filesDir>/profiles/imported.yaml` atomically synced with the active profile.

use crate::profile::{IMPORTED_PROFILE, lock_profile, prepare_profile_yaml, profile_settings};
use anyhow::{Context, Result, bail, ensure};
use peko_client_core::{
    config::{self, PROFILE_LIMIT, Store},
    import_plugins::ProfilePluginBinding,
    network::download_routes as build_routes,
    subscription::{AgeSecretKey, UNNAMED_NAME, download_routes},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;

const INDEX_PATH: &str = "profiles/index.json";
const ITEMS_DIR: &str = "profiles/items";
const MAX_INDEX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 128;
const HARMONY_ACTIVE_PLUGIN_SLOT: &str = "imported";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileUsage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub source_type: String,
    pub url: String,
    pub updated_at: u64,
    pub byte_size: usize,
    pub node_count: usize,
    pub group_count: usize,
    pub rule_count: usize,
    pub usage: Option<ProfileUsage>,
    pub plugin_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileRecord {
    id: String,
    name: String,
    source_type: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    updated_at: u64,
    #[serde(default)]
    byte_size: usize,
    #[serde(default)]
    node_count: usize,
    #[serde(default)]
    group_count: usize,
    #[serde(default)]
    rule_count: usize,
    #[serde(default)]
    usage: Option<ProfileUsage>,
    #[serde(default)]
    plugin_id: Option<String>,
    /// Stored privately in `index.json` for `profile_refresh`; never exposed to UI JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    age_key: Option<String>,
}

impl ProfileRecord {
    fn to_summary(&self) -> ProfileSummary {
        ProfileSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            source_type: self.source_type.clone(),
            url: self.url.clone(),
            updated_at: self.updated_at,
            byte_size: self.byte_size,
            node_count: self.node_count,
            group_count: self.group_count,
            rule_count: self.rule_count,
            usage: self.usage.clone(),
            plugin_id: self.plugin_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileIndex {
    #[serde(default = "default_index_version")]
    version: u32,
    #[serde(default)]
    active_id: Option<String>,
    #[serde(default)]
    profiles: Vec<ProfileRecord>,
}

fn default_index_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default)]
pub struct ProfileListOutcome {
    pub active_id: Option<String>,
    pub profiles: Vec<ProfileSummary>,
}

#[derive(Debug, Clone)]
pub struct ProfileMutationOutcome {
    pub id: String,
    pub active_id: Option<String>,
    pub profile: ProfileSummary,
    pub active_changed: bool,
}

#[derive(Debug, Clone)]
pub struct ProfileSelectOutcome {
    pub active_id: String,
    pub changed: bool,
}

#[derive(Debug, Clone)]
pub struct ProfileDeleteOutcome {
    pub id: String,
    pub active_id: Option<String>,
    pub active_changed: bool,
}

#[derive(Debug, Clone)]
pub struct ProfileYamlOutcome {
    pub id: String,
    pub name: String,
    pub yaml: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct YamlStats {
    byte_size: usize,
    node_count: usize,
    group_count: usize,
    rule_count: usize,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn item_path(root: &Path, id: &str) -> Result<PathBuf> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    Ok(root.join(ITEMS_DIR).join(format!("{id}.yaml")))
}

fn new_profile_id() -> String {
    format!("p-{}", Uuid::new_v4().simple())
}

fn sanitize_name(raw: Option<&str>, fallback: &str) -> String {
    let trimmed = raw.map(str::trim).unwrap_or("");
    let chosen = if trimmed.is_empty() {
        fallback.trim()
    } else {
        trimmed
    };
    let chosen = if chosen.is_empty() {
        UNNAMED_NAME
    } else {
        chosen
    };
    chosen.chars().take(MAX_NAME_CHARS).collect()
}

pub fn parse_usage(header: Option<&str>) -> Option<ProfileUsage> {
    let raw = header?;
    let (mut upload, mut download, mut total, mut expire) = (None, None, None, None);
    for field in raw.split(';') {
        let Some((key, value)) = field.trim().split_once('=') else {
            continue;
        };
        let value_str = value.trim();
        let parsed = value_str
            .parse::<u64>()
            .ok()
            .or_else(|| value_str.parse::<f64>().ok().filter(|v| *v >= 0.0).map(|v| v as u64));
        let Some(number) = parsed else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = Some(number),
            "download" => download = Some(number),
            "total" => total = Some(number),
            "expire" => expire = Some(number),
            _ => {}
        }
    }
    if upload.is_none() && download.is_none() && total.is_none() && expire.is_none() {
        return None;
    }
    Some(ProfileUsage {
        upload: upload.unwrap_or(0),
        download: download.unwrap_or(0),
        total: total.unwrap_or(0),
        expire: expire.unwrap_or(0),
    })
}

fn inspect_yaml_stats(raw: &str) -> (YamlStats, Option<String>) {
    let parsed = crate::profile_yaml::parse(raw)
        .or_else(|_| yaml_serde::from_str::<yaml_serde::Value>(raw).map_err(anyhow::Error::from));
    let mut stats = YamlStats {
        byte_size: raw.len(),
        ..Default::default()
    };
    let mut name = None;
    if let Ok(doc) = parsed {
        if let Some(nodes) = doc["proxies"].as_sequence() {
            stats.node_count = nodes.len();
        }
        if let Some(groups) = doc["proxy-groups"].as_sequence() {
            stats.group_count = groups.len();
        }
        if let Some(rules) = doc["rules"].as_sequence() {
            stats.rule_count = rules.len();
        }
        name = doc["profile-title"]
            .as_str()
            .or_else(|| doc["name"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    (stats, name)
}

fn read_index_raw(root: &Path) -> Result<Option<ProfileIndex>> {
    let path = root.join(INDEX_PATH);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Unable to open profile index"),
    };
    let mut bytes = Vec::new();
    file.take(MAX_INDEX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_INDEX_BYTES,
        "Profile index exceeds size limit"
    );
    let index: ProfileIndex = serde_json::from_slice(&bytes).context("Invalid profile index JSON")?;
    Ok(Some(index))
}

fn write_index_raw(root: &Path, index: &ProfileIndex) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(index)?;
    config::atomic_write(&root.join(INDEX_PATH), &bytes)
}

fn sync_active_to_imported_locked(root: &Path, index: &ProfileIndex) -> Result<()> {
    let imported = root.join(IMPORTED_PROFILE);
    let store = Store::at(root.to_owned())?;
    if let Some(active_id) = &index.active_id {
        let yaml = config::read_profile(&item_path(root, active_id)?)?;
        config::atomic_write(&imported, yaml.as_bytes())?;
        let active_record = index.profiles.iter().find(|p| p.id == *active_id);
        if active_record.is_some_and(|p| p.plugin_id.is_some()) {
            if let Ok(Some(binding)) = store.load_profile_plugin_binding(active_id) {
                let _ = store.save_profile_plugin_binding(HARMONY_ACTIVE_PLUGIN_SLOT, &binding);
            }
        } else {
            let _ = store.remove_profile_plugin_binding(HARMONY_ACTIVE_PLUGIN_SLOT);
        }
    } else {
        match fs::remove_file(&imported) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let _ = store.remove_profile_plugin_binding(HARMONY_ACTIVE_PLUGIN_SLOT);
    }
    Ok(())
}

/// Load `profiles/index.json` under an already-held profile lock, auto-migrating any legacy
/// `profiles/imported.yaml` on first read so existing user configs are never lost.
fn load_or_migrate_locked(root: &Path) -> Result<ProfileIndex> {
    if let Some(mut index) = read_index_raw(root)? {
        // Drop dangling records whose YAML files were manually deleted.
        let before = index.profiles.len();
        index
            .profiles
            .retain(|record| item_path(root, &record.id).is_ok_and(|p| p.is_file()));
        let mut dirty = index.profiles.len() != before;
        if let Some(active) = &index.active_id
            && !index.profiles.iter().any(|p| p.id == *active)
        {
            index.active_id = index.profiles.first().map(|p| p.id.clone());
            dirty = true;
        }
        if index.active_id.is_none() && !index.profiles.is_empty() {
            index.active_id = Some(index.profiles[0].id.clone());
            dirty = true;
        }
        if dirty {
            write_index_raw(root, &index)?;
            sync_active_to_imported_locked(root, &index)?;
        } else if index.active_id.is_some() && !root.join(IMPORTED_PROFILE).is_file() {
            sync_active_to_imported_locked(root, &index)?;
        }
        return Ok(index);
    }

    let imported_path = root.join(IMPORTED_PROFILE);
    if !imported_path.is_file() {
        return Ok(ProfileIndex {
            version: 1,
            active_id: None,
            profiles: Vec::new(),
        });
    }

    let raw = config::read_profile(&imported_path)?;
    let (stats, extracted_name) = inspect_yaml_stats(&raw);
    let store = Store::at(root.to_owned())?;
    let binding = store
        .load_profile_plugin_binding(HARMONY_ACTIVE_PLUGIN_SLOT)
        .ok()
        .flatten();
    let id = new_profile_id();
    let (source_type, plugin_id, default_name) = match &binding {
        Some(b) => {
            let plugin_name = store
                .load_import_plugin(&b.plugin_id)
                .ok()
                .map(|p| p.manifest.name)
                .unwrap_or_else(|| b.plugin_id.clone());
            ("plugin".to_owned(), Some(b.plugin_id.clone()), plugin_name)
        }
        None => ("local".to_owned(), None, "已导入配置".to_owned()),
    };
    let name = sanitize_name(extracted_name.as_deref(), &default_name);
    let updated_at = fs::metadata(&imported_path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or_else(now_unix_secs, |d| d.as_secs());

    config::atomic_write(&item_path(root, &id)?, raw.as_bytes())?;
    if let Some(binding) = &binding {
        let _ = store.save_profile_plugin_binding(&id, binding);
    }

    let index = ProfileIndex {
        version: 1,
        active_id: Some(id.clone()),
        profiles: vec![ProfileRecord {
            id,
            name,
            source_type,
            url: String::new(),
            updated_at,
            byte_size: stats.byte_size,
            node_count: stats.node_count,
            group_count: stats.group_count,
            rule_count: stats.rule_count,
            usage: None,
            plugin_id,
            age_key: None,
        }],
    };
    write_index_raw(root, &index)?;
    Ok(index)
}

pub fn list_profiles(root: &Path) -> Result<ProfileListOutcome> {
    let _lock = lock_profile(root)?;
    let index = load_or_migrate_locked(root)?;
    Ok(ProfileListOutcome {
        active_id: index.active_id,
        profiles: index.profiles.iter().map(ProfileRecord::to_summary).collect(),
    })
}

pub fn active_profile_summary(root: &Path) -> Result<Option<ProfileSummary>> {
    let list = list_profiles(root)?;
    let Some(active_id) = list.active_id else {
        return Ok(None);
    };
    Ok(list.profiles.into_iter().find(|p| p.id == active_id))
}

pub async fn import_url(
    root: &Path,
    url: &str,
    name: Option<&str>,
    age_key: Option<&str>,
    activate: Option<bool>,
) -> Result<ProfileMutationOutcome> {
    ensure!(
        root.is_absolute(),
        "Expected an absolute application files directory"
    );
    let trimmed_url = url.trim();
    let parsed_url = Url::parse(trimmed_url).context("订阅链接格式无效")?;
    ensure!(
        matches!(parsed_url.scheme(), "http" | "https") && parsed_url.host().is_some(),
        "订阅链接仅支持 HTTP 或 HTTPS"
    );
    let cleaned_age_key = age_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let parsed_age_key = match &cleaned_age_key {
        Some(raw_key) => Some(AgeSecretKey::parse(raw_key)?),
        None => None,
    };

    let routes = build_routes(None, None);
    let downloaded = download_routes(&parsed_url, &routes, parsed_age_key.as_ref()).await?;

    let store = Store::at(root.to_owned())?;
    let prefs = profile_settings(&store)?;
    prepare_profile_yaml(&downloaded.raw, &prefs)?;

    let (stats, yaml_name) = inspect_yaml_stats(&downloaded.raw);
    let host_fallback = parsed_url
        .host_str()
        .filter(|host| !host.is_empty())
        .unwrap_or(UNNAMED_NAME);
    let resolved_name = sanitize_name(
        name.filter(|n| !n.trim().is_empty())
            .or(downloaded.name.as_deref())
            .or(yaml_name.as_deref()),
        host_fallback,
    );
    let usage = parse_usage(downloaded.usage.as_deref());

    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let id = new_profile_id();
    let should_activate = activate.unwrap_or(false) || index.active_id.is_none();

    config::atomic_write(&item_path(root, &id)?, downloaded.raw.as_bytes())?;
    let record = ProfileRecord {
        id: id.clone(),
        name: resolved_name,
        source_type: "url".to_owned(),
        url: trimmed_url.to_owned(),
        updated_at: now_unix_secs(),
        byte_size: stats.byte_size,
        node_count: stats.node_count,
        group_count: stats.group_count,
        rule_count: stats.rule_count,
        usage,
        plugin_id: None,
        age_key: cleaned_age_key,
    };
    let summary = record.to_summary();
    index.profiles.push(record);
    if should_activate {
        index.active_id = Some(id.clone());
    }
    write_index_raw(root, &index)?;
    if should_activate {
        sync_active_to_imported_locked(root, &index)?;
    }

    Ok(ProfileMutationOutcome {
        id,
        active_id: index.active_id,
        profile: summary,
        active_changed: should_activate,
    })
}

pub fn import_yaml(root: &Path, name: Option<&str>, yaml: &str) -> Result<ProfileMutationOutcome> {
    ensure!(
        yaml.len() <= PROFILE_LIMIT,
        "Profile exceeds the import size limit"
    );
    let store = Store::at(root.to_owned())?;
    let prefs = profile_settings(&store)?;
    prepare_profile_yaml(yaml, &prefs)?;

    let _lock = lock_profile(root)?;
    let outcome = record_local_import_locked(root, yaml, name)?;
    Ok(outcome)
}

/// Called from `profile::import_file` (while `lock_profile` is already held) and `import_yaml`.
pub(crate) fn record_local_import_locked(
    root: &Path,
    yaml: &str,
    name: Option<&str>,
) -> Result<ProfileMutationOutcome> {
    let (stats, yaml_name) = inspect_yaml_stats(yaml);
    let resolved_name = sanitize_name(
        name.filter(|n| !n.trim().is_empty())
            .or(yaml_name.as_deref()),
        "本地配置",
    );
    let mut index = load_or_migrate_locked(root)?;
    let id = new_profile_id();
    config::atomic_write(&item_path(root, &id)?, yaml.as_bytes())?;
    let record = ProfileRecord {
        id: id.clone(),
        name: resolved_name,
        source_type: "local".to_owned(),
        url: String::new(),
        updated_at: now_unix_secs(),
        byte_size: stats.byte_size,
        node_count: stats.node_count,
        group_count: stats.group_count,
        rule_count: stats.rule_count,
        usage: None,
        plugin_id: None,
        age_key: None,
    };
    let summary = record.to_summary();
    index.profiles.push(record);
    index.active_id = Some(id.clone());
    write_index_raw(root, &index)?;
    sync_active_to_imported_locked(root, &index)?;
    Ok(ProfileMutationOutcome {
        id,
        active_id: index.active_id,
        profile: summary,
        active_changed: true,
    })
}

/// Record a newly imported plugin profile into `profiles/index.json` and activate it.
pub(crate) fn record_plugin_import(
    root: &Path,
    plugin_id: &str,
    name: &str,
    yaml: &str,
    usage_header: Option<&str>,
    binding: &ProfilePluginBinding,
) -> Result<ProfileSummary> {
    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let (stats, yaml_name) = inspect_yaml_stats(yaml);
    let resolved_name = sanitize_name(Some(name).filter(|s| !s.trim().is_empty()).or(yaml_name.as_deref()), plugin_id);
    let id = new_profile_id();
    config::atomic_write(&item_path(root, &id)?, yaml.as_bytes())?;
    let store = Store::at(root.to_owned())?;
    store.save_profile_plugin_binding(&id, binding)?;
    store.save_profile_plugin_binding(HARMONY_ACTIVE_PLUGIN_SLOT, binding)?;
    let record = ProfileRecord {
        id: id.clone(),
        name: resolved_name,
        source_type: "plugin".to_owned(),
        url: String::new(),
        updated_at: now_unix_secs(),
        byte_size: stats.byte_size,
        node_count: stats.node_count,
        group_count: stats.group_count,
        rule_count: stats.rule_count,
        usage: parse_usage(usage_header),
        plugin_id: Some(plugin_id.to_owned()),
        age_key: None,
    };
    let summary = record.to_summary();
    index.profiles.push(record);
    index.active_id = Some(id);
    write_index_raw(root, &index)?;
    sync_active_to_imported_locked(root, &index)?;
    Ok(summary)
}

/// Update the active plugin profile's YAML/metadata/binding after `edit_reauth` or `before_activate`.
pub(crate) fn sync_active_plugin_update(
    root: &Path,
    plugin_id: &str,
    yaml: Option<&str>,
    usage_header: Option<&str>,
    binding: &ProfilePluginBinding,
) -> Result<()> {
    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let store = Store::at(root.to_owned())?;
    let active_id = index.active_id.clone();
    if let Some(active_id) = active_id
        && let Some(record) = index.profiles.iter_mut().find(|p| p.id == active_id)
    {
        if let Some(yaml) = yaml {
            let (stats, _) = inspect_yaml_stats(yaml);
            config::atomic_write(&item_path(root, &active_id)?, yaml.as_bytes())?;
            record.updated_at = now_unix_secs();
            record.byte_size = stats.byte_size;
            record.node_count = stats.node_count;
            record.group_count = stats.group_count;
            record.rule_count = stats.rule_count;
            if let Some(parsed) = parse_usage(usage_header) {
                record.usage = Some(parsed);
            }
            record.plugin_id = Some(plugin_id.to_owned());
            record.source_type = "plugin".to_owned();
        }
        store.save_profile_plugin_binding(&active_id, binding)?;
        write_index_raw(root, &index)?;
        if yaml.is_some() {
            sync_active_to_imported_locked(root, &index)?;
        }
    }
    Ok(())
}

pub fn select_profile(root: &Path, id: &str) -> Result<ProfileSelectOutcome> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    ensure!(
        index.profiles.iter().any(|p| p.id == id),
        "Profile not found"
    );
    let raw = config::read_profile(&item_path(root, id)?)?;
    let store = Store::at(root.to_owned())?;
    prepare_profile_yaml(&raw, &profile_settings(&store)?)?;
    let changed = index.active_id.as_deref() != Some(id);
    index.active_id = Some(id.to_owned());
    write_index_raw(root, &index)?;
    sync_active_to_imported_locked(root, &index)?;
    Ok(ProfileSelectOutcome {
        active_id: id.to_owned(),
        changed,
    })
}

pub async fn refresh_profile(root: &Path, id: &str) -> Result<ProfileMutationOutcome> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    let (url_raw, stored_age_key) = {
        let _lock = lock_profile(root)?;
        let index = load_or_migrate_locked(root)?;
        let record = index
            .profiles
            .iter()
            .find(|p| p.id == id)
            .context("Profile not found")?;
        if record.source_type != "url" {
            bail!("仅 URL 订阅支持直接刷新");
        }
        ensure!(!record.url.trim().is_empty(), "订阅地址为空");
        (record.url.clone(), record.age_key.clone())
    };

    let parsed_url = Url::parse(url_raw.trim()).context("订阅链接格式无效")?;
    ensure!(
        matches!(parsed_url.scheme(), "http" | "https") && parsed_url.host().is_some(),
        "订阅链接仅支持 HTTP 或 HTTPS"
    );
    let parsed_age_key = match &stored_age_key {
        Some(raw) if !raw.trim().is_empty() => Some(AgeSecretKey::parse(raw)?),
        _ => None,
    };

    // Transactional: download & validate BEFORE mutating disk state!
    let routes = build_routes(None, None);
    let downloaded = download_routes(&parsed_url, &routes, parsed_age_key.as_ref()).await?;
    let store = Store::at(root.to_owned())?;
    prepare_profile_yaml(&downloaded.raw, &profile_settings(&store)?)?;

    let (stats, _) = inspect_yaml_stats(&downloaded.raw);
    let parsed_usage = parse_usage(downloaded.usage.as_deref());

    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let is_active = index.active_id.as_deref() == Some(id);
    let record = index
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .context("Profile was deleted during refresh")?;

    config::atomic_write(&item_path(root, id)?, downloaded.raw.as_bytes())?;
    record.updated_at = now_unix_secs();
    record.byte_size = stats.byte_size;
    record.node_count = stats.node_count;
    record.group_count = stats.group_count;
    record.rule_count = stats.rule_count;
    if parsed_usage.is_some() {
        record.usage = parsed_usage;
    }
    let summary = record.to_summary();
    write_index_raw(root, &index)?;
    if is_active {
        sync_active_to_imported_locked(root, &index)?;
    }

    Ok(ProfileMutationOutcome {
        id: id.to_owned(),
        active_id: index.active_id,
        profile: summary,
        active_changed: is_active,
    })
}

pub fn rename_profile(root: &Path, id: &str, name: &str) -> Result<ProfileSummary> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    let trimmed = name.trim();
    ensure!(!trimmed.is_empty(), "订阅名称不能为空");
    ensure!(trimmed.chars().count() <= MAX_NAME_CHARS, "订阅名称过长");
    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let record = index
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .context("Profile not found")?;
    record.name = trimmed.to_owned();
    let summary = record.to_summary();
    write_index_raw(root, &index)?;
    Ok(summary)
}

pub fn delete_profile(root: &Path, id: &str) -> Result<ProfileDeleteOutcome> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let pos = index
        .profiles
        .iter()
        .position(|p| p.id == id)
        .context("Profile not found")?;
    index.profiles.remove(pos);

    let was_active = index.active_id.as_deref() == Some(id);
    if was_active {
        index.active_id = index.profiles.first().map(|p| p.id.clone());
    }
    let path = item_path(root, id)?;
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if let Ok(store) = Store::at(root.to_owned()) {
        let _ = store.remove_profile_plugin_binding(id);
    }
    write_index_raw(root, &index)?;
    if was_active {
        sync_active_to_imported_locked(root, &index)?;
    }
    Ok(ProfileDeleteOutcome {
        id: id.to_owned(),
        active_id: index.active_id,
        active_changed: was_active,
    })
}

pub fn read_profile_yaml(root: &Path, id: &str) -> Result<ProfileYamlOutcome> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    let _lock = lock_profile(root)?;
    let index = load_or_migrate_locked(root)?;
    let record = index
        .profiles
        .iter()
        .find(|p| p.id == id)
        .context("Profile not found")?;
    let yaml = config::read_profile(&item_path(root, id)?)?;
    Ok(ProfileYamlOutcome {
        id: record.id.clone(),
        name: record.name.clone(),
        yaml,
    })
}

pub fn save_profile_yaml(root: &Path, id: &str, yaml: &str) -> Result<ProfileMutationOutcome> {
    ensure!(valid_profile_id(id), "Invalid profile identifier");
    ensure!(
        yaml.len() <= PROFILE_LIMIT,
        "Profile exceeds the import size limit"
    );
    let store = Store::at(root.to_owned())?;
    prepare_profile_yaml(yaml, &profile_settings(&store)?)?;

    let (stats, _) = inspect_yaml_stats(yaml);
    let _lock = lock_profile(root)?;
    let mut index = load_or_migrate_locked(root)?;
    let is_active = index.active_id.as_deref() == Some(id);
    let record = index
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .context("Profile not found")?;

    config::atomic_write(&item_path(root, id)?, yaml.as_bytes())?;
    record.updated_at = now_unix_secs();
    record.byte_size = stats.byte_size;
    record.node_count = stats.node_count;
    record.group_count = stats.group_count;
    record.rule_count = stats.rule_count;
    let summary = record.to_summary();
    write_index_raw(root, &index)?;
    if is_active {
        sync_active_to_imported_locked(root, &index)?;
    }
    Ok(ProfileMutationOutcome {
        id: id.to_owned(),
        active_id: index.active_id,
        profile: summary,
        active_changed: is_active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SAMPLE_A: &str = "\
# profile-title: Plan A
proxies:
  - { name: HK-01, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: JP-01, type: trojan, server: 198.51.100.2, port: 443, password: pass }
proxy-groups:
  - { name: PROXY, type: select, proxies: [HK-01, JP-01, DIRECT] }
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
";

    const SAMPLE_B: &str = "\
proxies:
  - { name: US-01, type: socks5, server: 198.51.100.3, port: 1080 }
proxy-groups:
  - { name: PROXY, type: select, proxies: [US-01] }
rules:
  - MATCH,PROXY
";

    #[test]
    fn auto_migrates_legacy_imported_yaml_and_supports_crud() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("profiles")).unwrap();
        fs::write(root.join(IMPORTED_PROFILE), SAMPLE_A).unwrap();

        let listed = list_profiles(root).unwrap();
        assert_eq!(listed.profiles.len(), 1);
        let first_id = listed.active_id.clone().unwrap();
        assert_eq!(listed.profiles[0].id, first_id);
        assert_eq!(listed.profiles[0].source_type, "local");
        assert_eq!(listed.profiles[0].node_count, 2);
        assert_eq!(listed.profiles[0].group_count, 1);
        assert_eq!(listed.profiles[0].rule_count, 2);

        // Import second YAML -> activates and syncs imported.yaml.
        let added = import_yaml(root, Some("Plan B"), SAMPLE_B).unwrap();
        assert_eq!(added.active_id.as_deref(), Some(added.id.as_str()));
        assert_eq!(
            fs::read_to_string(root.join(IMPORTED_PROFILE)).unwrap(),
            SAMPLE_B
        );

        // Switch back to first profile -> syncs imported.yaml.
        let selected = select_profile(root, &first_id).unwrap();
        assert!(selected.changed);
        assert_eq!(
            fs::read_to_string(root.join(IMPORTED_PROFILE)).unwrap(),
            SAMPLE_A
        );

        // Rename & read/save YAML with validation guard.
        let renamed = rename_profile(root, &first_id, "Primary").unwrap();
        assert_eq!(renamed.name, "Primary");
        let yaml = read_profile_yaml(root, &first_id).unwrap();
        assert_eq!(yaml.name, "Primary");
        assert_eq!(yaml.yaml, SAMPLE_A);

        assert!(save_profile_yaml(root, &first_id, "proxies: [").is_err());
        assert_eq!(
            fs::read_to_string(root.join(IMPORTED_PROFILE)).unwrap(),
            SAMPLE_A
        );

        let updated = save_profile_yaml(root, &first_id, SAMPLE_B).unwrap();
        assert_eq!(updated.profile.node_count, 1);
        assert_eq!(
            fs::read_to_string(root.join(IMPORTED_PROFILE)).unwrap(),
            SAMPLE_B
        );

        // Delete active profile falls back to remaining profile; deleting last clears imported.yaml.
        let del1 = delete_profile(root, &first_id).unwrap();
        assert!(del1.active_changed);
        assert_eq!(del1.active_id.as_deref(), Some(added.id.as_str()));
        assert!(root.join(IMPORTED_PROFILE).is_file());

        let del2 = delete_profile(root, &added.id).unwrap();
        assert_eq!(del2.active_id, None);
        assert!(!root.join(IMPORTED_PROFILE).exists());
    }

    #[tokio::test]
    async fn url_import_and_transactional_refresh_preserve_previous_on_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 2048];
                let _ = socket.read(&mut req).await.unwrap();
                let response = match attempt {
                    0 => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1813147200\r\n\r\n{}",
                        SAMPLE_A.len(),
                        SAMPLE_A
                    ),
                    1 => "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".to_owned(),
                    _ => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=300; download=400; total=1000; expire=1813147200\r\n\r\n{}",
                        SAMPLE_B.len(),
                        SAMPLE_B
                    ),
                };
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let url = format!("http://{addr}/sub.yaml");
        let imported = import_url(dir.path(), &url, Some("MySub"), None, Some(true))
            .await
            .unwrap();
        assert_eq!(imported.profile.name, "MySub");
        assert_eq!(imported.profile.source_type, "url");
        assert_eq!(imported.profile.node_count, 2);
        assert_eq!(
            imported.profile.usage,
            Some(ProfileUsage {
                upload: 100,
                download: 200,
                total: 1000,
                expire: 1813147200
            })
        );

        // Failed refresh keeps old YAML and metadata completely intact.
        assert!(refresh_profile(dir.path(), &imported.id).await.is_err());
        assert_eq!(
            fs::read_to_string(dir.path().join(IMPORTED_PROFILE)).unwrap(),
            SAMPLE_A
        );
        let after_fail = list_profiles(dir.path()).unwrap();
        assert_eq!(after_fail.profiles[0].node_count, 2);
        assert_eq!(after_fail.profiles[0].usage.as_ref().unwrap().upload, 100);

        // Successful refresh updates YAML, usage, and imported.yaml.
        let refreshed = refresh_profile(dir.path(), &imported.id).await.unwrap();
        assert_eq!(refreshed.profile.node_count, 1);
        assert_eq!(refreshed.profile.usage.as_ref().unwrap().upload, 300);
        assert_eq!(
            fs::read_to_string(dir.path().join(IMPORTED_PROFILE)).unwrap(),
            SAMPLE_B
        );
        server.await.unwrap();
    }
}
