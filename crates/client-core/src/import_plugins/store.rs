//! Local storage, SHA-256 approval and isolated per-profile bindings/sessions for import plugins.

use super::manifest::{MAX_PLUGIN_BYTES, PluginManifest, validate_plugin_id};
use crate::config::Store;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDigest {
    pub manifest_sha256: String,
    pub entry_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginApproval {
    pub plugin_id: String,
    pub manifest_sha256: String,
    pub entry_sha256: String,
    pub approved_at: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Clone, Debug)]
pub struct InstalledPlugin {
    pub manifest: PluginManifest,
    pub entry_source: String,
    pub digest: PluginDigest,
    pub approved: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub before_activate: bool,
    pub schemes: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub manifest_sha256: String,
    pub entry_sha256: String,
    pub approved: bool,
    pub enabled: bool,
}

impl InstalledPlugin {
    pub fn is_active(&self) -> bool {
        self.approved && self.enabled
    }

    pub fn summary(&self) -> PluginSummary {
        PluginSummary {
            id: self.manifest.id.clone(),
            name: self.manifest.name.clone(),
            version: self.manifest.version.clone(),
            description: self.manifest.description.clone(),
            before_activate: self.manifest.lifecycle.before_activate,
            schemes: self.manifest.matcher.schemes.clone(),
            allowed_hosts: self.manifest.permissions.network.allowed_hosts.clone(),
            manifest_sha256: self.digest.manifest_sha256.clone(),
            entry_sha256: self.digest.entry_sha256.clone(),
            approved: self.approved,
            enabled: self.enabled,
        }
    }
}

/// Isolated per-profile binding persisted outside `profiles.json`.
/// Secrets and session tokens stay local and never appear in profile metadata or YAML views.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfilePluginBinding {
    pub plugin_id: String,
    #[serde(default)]
    pub raw_input: Option<String>,
    #[serde(default)]
    pub public_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub session: Option<Value>,
}

impl std::fmt::Debug for ProfilePluginBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProfilePluginBinding")
            .field("plugin_id", &self.plugin_id)
            .field(
                "public_field_keys",
                &self.public_fields.keys().collect::<Vec<_>>(),
            )
            .field("secret_field_count", &self.secret_fields.len())
            .field("has_session", &self.session.is_some())
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePluginBindingView {
    pub plugin_id: String,
    #[serde(default)]
    pub raw_input: Option<String>,
    #[serde(default)]
    pub public_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub saved_secret_keys: Vec<String>,
    #[serde(default)]
    pub has_session: bool,
}

impl ProfilePluginBinding {
    pub fn merged_fields(&self) -> BTreeMap<String, String> {
        let mut merged = self.public_fields.clone();
        for (key, value) in &self.secret_fields {
            merged.insert(key.clone(), value.clone());
        }
        merged
    }

    pub fn redacted_view(&self) -> ProfilePluginBindingView {
        ProfilePluginBindingView {
            plugin_id: self.plugin_id.clone(),
            raw_input: self.raw_input.clone(),
            public_fields: self.public_fields.clone(),
            saved_secret_keys: self.secret_fields.keys().cloned().collect(),
            has_session: self.session.is_some(),
        }
    }

    pub fn apply_edit(
        &self,
        manifest: &PluginManifest,
        raw_input: Option<String>,
        fields: &BTreeMap<String, String>,
        cleared_secrets: &[String],
        clear_session: bool,
    ) -> Self {
        let (public_fields, incoming_secrets) = super::split_fields(manifest, fields);
        let mut secret_fields = self.secret_fields.clone();
        for key in cleared_secrets {
            secret_fields.remove(key);
        }
        for (key, value) in incoming_secrets {
            if !value.is_empty() {
                secret_fields.insert(key, value);
            }
        }
        Self {
            plugin_id: self.plugin_id.clone(),
            raw_input,
            public_fields,
            secret_fields,
            session: if clear_session {
                None
            } else {
                self.session.clone()
            },
        }
    }
}

pub fn load_plugin_from_dir(dir: &Path) -> Result<(PluginManifest, String, Vec<u8>, PluginDigest)> {
    let dir = dir
        .canonicalize()
        .with_context(|| format!("找不到插件目录：{}", dir.display()))?;
    ensure!(dir.is_dir(), "插件路径不是目录：{}", dir.display());

    let manifest_path = dir.join("manifest.json");
    let manifest_bytes = fs::read(&manifest_path)
        .with_context(|| format!("无法读取 {}", manifest_path.display()))?;
    let manifest = PluginManifest::parse_json(&manifest_bytes)?;

    let entry_path = dir.join(&manifest.entry);
    let entry_meta = fs::symlink_metadata(&entry_path)
        .with_context(|| format!("找不到插件入口文件：{}", entry_path.display()))?;
    ensure!(
        !entry_meta.file_type().is_symlink() && entry_meta.is_file(),
        "插件入口文件不能是符号链接"
    );
    let entry_bytes = fs::read(&entry_path)
        .with_context(|| format!("无法读取插件入口文件：{}", entry_path.display()))?;
    ensure!(
        manifest_bytes.len().saturating_add(entry_bytes.len()) <= MAX_PLUGIN_BYTES,
        "插件 manifest.json 与入口脚本总大小超过 1 MiB 限制"
    );
    let entry_source = String::from_utf8(entry_bytes).context("插件入口脚本必须是合法的 UTF-8")?;
    let digest = PluginDigest {
        manifest_sha256: crate::file_hash::hex(Sha256::digest(&manifest_bytes)),
        entry_sha256: crate::file_hash::hex(Sha256::digest(entry_source.as_bytes())),
    };
    Ok((manifest, entry_source, manifest_bytes, digest))
}

fn ensure_safe_dir(root: &Path, sub: &Path) -> Result<PathBuf> {
    let base = root.canonicalize().context("无法解析数据目录")?;
    let target = base.join(sub);
    match fs::symlink_metadata(&target) {
        Ok(meta) => ensure!(
            !meta.file_type().is_symlink() && meta.is_dir() && target.canonicalize()? == target,
            "插件存储目录安全校验失败"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&target)?;
            restrict_dir_permissions(&target)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(target)
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("目标路径缺少父目录")?;
    let temp = parent.join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    fs::write(&temp, bytes)?;
    restrict_file_permissions(&temp)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&temp, path)?;
    Ok(())
}

fn validate_profile_id(profile_id: &str) -> Result<()> {
    ensure!(
        !profile_id.is_empty()
            && !profile_id.contains('/')
            && !profile_id.contains('\\')
            && !profile_id.contains(".."),
        "订阅 ID 无效"
    );
    Ok(())
}

impl Store {
    pub(crate) fn import_plugins_installed_dir(&self) -> Result<PathBuf> {
        ensure_safe_dir(&self.root, Path::new("import-plugins/installed"))
    }

    fn import_plugins_bindings_dir(&self) -> Result<PathBuf> {
        ensure_safe_dir(&self.root, Path::new("import-plugins/bindings"))
    }

    pub fn install_import_plugin(&self, source_dir: &Path) -> Result<InstalledPlugin> {
        let (manifest, entry_source, manifest_bytes, digest) = load_plugin_from_dir(source_dir)?;
        self.write_installed_plugin(manifest, entry_source, &manifest_bytes, digest)
    }

    pub fn install_import_plugin_bytes(
        &self,
        manifest_bytes: &[u8],
        entry_bytes: &[u8],
    ) -> Result<InstalledPlugin> {
        let manifest = PluginManifest::parse_json(manifest_bytes)?;
        ensure!(
            manifest_bytes.len().saturating_add(entry_bytes.len()) <= MAX_PLUGIN_BYTES,
            "插件 manifest.json 与入口脚本总大小超过 1 MiB 限制"
        );
        let entry_source =
            String::from_utf8(entry_bytes.to_vec()).context("插件入口脚本必须是合法的 UTF-8")?;
        let digest = PluginDigest {
            manifest_sha256: crate::file_hash::hex(Sha256::digest(manifest_bytes)),
            entry_sha256: crate::file_hash::hex(Sha256::digest(entry_source.as_bytes())),
        };
        self.write_installed_plugin(manifest, entry_source, manifest_bytes, digest)
    }

    fn write_installed_plugin(
        &self,
        manifest: PluginManifest,
        entry_source: String,
        manifest_bytes: &[u8],
        digest: PluginDigest,
    ) -> Result<InstalledPlugin> {
        let installed_root = self.import_plugins_installed_dir()?;
        let plugin_dir = installed_root.join(&manifest.id);
        if plugin_dir.exists() {
            fs::remove_dir_all(&plugin_dir)?;
        }
        fs::create_dir_all(&plugin_dir)?;
        restrict_dir_permissions(&plugin_dir)?;
        write_atomic(&plugin_dir.join("manifest.json"), manifest_bytes)?;
        write_atomic(&plugin_dir.join(&manifest.entry), entry_source.as_bytes())?;
        Ok(InstalledPlugin {
            manifest,
            entry_source,
            digest,
            approved: false,
            enabled: false,
        })
    }

    pub fn load_import_plugin(&self, plugin_id: &str) -> Result<InstalledPlugin> {
        validate_plugin_id(plugin_id)?;
        let plugin_dir = self.import_plugins_installed_dir()?.join(plugin_id);
        if !plugin_dir.is_dir() {
            bail!("未安装导入插件：{plugin_id}");
        }
        let (manifest, entry_source, _, digest) = load_plugin_from_dir(&plugin_dir)?;
        ensure!(
            manifest.id == plugin_id,
            "插件目录 ID 与 manifest.json 不一致"
        );
        let approval_path = plugin_dir.join("approval.json");
        let (approved, enabled) = if approval_path.is_file() {
            match fs::read(&approval_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<PluginApproval>(&bytes).ok())
            {
                Some(approval)
                    if approval.plugin_id == plugin_id
                        && approval.manifest_sha256 == digest.manifest_sha256
                        && approval.entry_sha256 == digest.entry_sha256 =>
                {
                    (true, approval.enabled)
                }
                _ => (false, false),
            }
        } else {
            (false, false)
        };
        Ok(InstalledPlugin {
            manifest,
            entry_source,
            digest,
            approved,
            enabled,
        })
    }

    pub fn approve_import_plugin(&self, plugin_id: &str) -> Result<InstalledPlugin> {
        self.set_import_plugin_enabled(plugin_id, true)
    }

    pub fn set_import_plugin_enabled(
        &self,
        plugin_id: &str,
        enabled: bool,
    ) -> Result<InstalledPlugin> {
        let mut plugin = self.load_import_plugin(plugin_id)?;
        let plugin_dir = self.import_plugins_installed_dir()?.join(plugin_id);
        let approval = PluginApproval {
            plugin_id: plugin.manifest.id.clone(),
            manifest_sha256: plugin.digest.manifest_sha256.clone(),
            entry_sha256: plugin.digest.entry_sha256.clone(),
            approved_at: super::now_unix(),
            enabled,
        };
        write_atomic(
            &plugin_dir.join("approval.json"),
            &serde_json::to_vec_pretty(&approval)?,
        )?;
        plugin.approved = true;
        plugin.enabled = enabled;
        Ok(plugin)
    }

    pub fn remove_import_plugin(&self, plugin_id: &str) -> Result<()> {
        validate_plugin_id(plugin_id)?;
        let plugin_dir = self.import_plugins_installed_dir()?.join(plugin_id);
        if !plugin_dir.exists() {
            bail!("未安装导入插件：{plugin_id}");
        }
        fs::remove_dir_all(&plugin_dir)?;
        let _ = crate::plugins::store::remove_registry_entry_if_present(self, plugin_id);
        Ok(())
    }

    pub fn list_import_plugins(&self) -> Result<Vec<InstalledPlugin>> {
        let root = self.import_plugins_installed_dir()?;
        let mut items = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Ok(plugin) = self.load_import_plugin(name) {
                items.push(plugin);
            }
        }
        items.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
        Ok(items)
    }

    pub fn match_approved_import_plugins(&self, input: &str) -> Result<Vec<InstalledPlugin>> {
        Ok(self
            .list_import_plugins()?
            .into_iter()
            .filter(|plugin| plugin.is_active() && plugin.manifest.matches_input(input))
            .collect())
    }

    pub fn save_profile_plugin_binding(
        &self,
        profile_id: &str,
        binding: &ProfilePluginBinding,
    ) -> Result<()> {
        validate_profile_id(profile_id)?;
        validate_plugin_id(&binding.plugin_id)?;
        let path = self
            .import_plugins_bindings_dir()?
            .join(format!("{profile_id}.json"));
        write_atomic(&path, &serde_json::to_vec_pretty(binding)?)
    }

    pub fn load_profile_plugin_binding(
        &self,
        profile_id: &str,
    ) -> Result<Option<ProfilePluginBinding>> {
        validate_profile_id(profile_id)?;
        let path = self
            .import_plugins_bindings_dir()?
            .join(format!("{profile_id}.json"));
        match fs::read(&path) {
            Ok(bytes) => {
                let binding: ProfilePluginBinding =
                    serde_json::from_slice(&bytes).context("无法解析订阅插件绑定文件")?;
                validate_plugin_id(&binding.plugin_id)?;
                Ok(Some(binding))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn remove_profile_plugin_binding(&self, profile_id: &str) -> Result<()> {
        validate_profile_id(profile_id)?;
        let path = self
            .import_plugins_bindings_dir()?
            .join(format!("{profile_id}.json"));
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn install_approve_tamper_invalidation_and_isolated_binding() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("data"),
        };
        fs::create_dir_all(&store.root).unwrap();

        let src = dir.path().join("plugin-src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "example.nextin",
                "name": "Nextin",
                "version": "1.0.0",
                "match": { "schemes": ["nextin"] },
                "lifecycle": { "before_activate": true }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            src.join("entry.js"),
            "function resolve() { return { action: 'error', message: 'ok' }; }",
        )
        .unwrap();

        let installed = store.install_import_plugin(&src).unwrap();
        assert!(!installed.approved);
        assert!(
            store
                .match_approved_import_plugins("nextin://install?url=https://a.invalid")
                .unwrap()
                .is_empty()
        );

        let approved = store.approve_import_plugin("example.nextin").unwrap();
        assert!(approved.is_active());
        assert_eq!(
            store
                .match_approved_import_plugins("nextin://install?url=https://a.invalid")
                .unwrap()
                .len(),
            1
        );

        let disabled = store
            .set_import_plugin_enabled("example.nextin", false)
            .unwrap();
        assert!(disabled.approved);
        assert!(!disabled.enabled);
        assert!(!disabled.is_active());
        assert!(
            store
                .match_approved_import_plugins("nextin://install?url=https://a.invalid")
                .unwrap()
                .is_empty()
        );

        let reenabled = store
            .set_import_plugin_enabled("example.nextin", true)
            .unwrap();
        assert!(reenabled.is_active());

        // Tampering with entry.js must immediately invalidate approval.
        fs::write(
            store
                .root
                .join("import-plugins/installed/example.nextin/entry.js"),
            "function resolve() { return { action: 'error', message: 'tampered' }; }",
        )
        .unwrap();
        let reloaded = store.load_import_plugin("example.nextin").unwrap();
        assert!(!reloaded.approved);

        // Binding isolates secret_fields & session and redacts Debug output.
        let binding = ProfilePluginBinding {
            plugin_id: "example.nextin".into(),
            raw_input: Some("nextin://install".into()),
            public_fields: BTreeMap::from([("uri".into(), "nextin://install".into())]),
            secret_fields: BTreeMap::from([("token".into(), "super-secret-token".into())]),
            session: Some(json!({ "access_token": "tok-123" })),
        };
        assert!(!format!("{binding:?}").contains("super-secret-token"));
        assert!(!format!("{binding:?}").contains("tok-123"));

        store
            .save_profile_plugin_binding("prof-1", &binding)
            .unwrap();
        let loaded = store
            .load_profile_plugin_binding("prof-1")
            .unwrap()
            .unwrap();
        assert_eq!(loaded, binding);

        store.remove_profile_plugin_binding("prof-1").unwrap();
        assert!(
            store
                .load_profile_plugin_binding("prof-1")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn redacted_view_and_apply_edit_preserve_and_clear_secrets_safely() {
        let manifest = PluginManifest::parse_json(
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "example.nextin",
                "name": "Nextin",
                "version": "2.0.0",
                "fields": [
                    { "key": "panel_url", "label": "Panel", "type": "text" },
                    { "key": "email", "label": "Email", "type": "secret" },
                    { "key": "password", "label": "Password", "type": "secret" }
                ]
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
        let initial = ProfilePluginBinding {
            plugin_id: "example.nextin".into(),
            raw_input: Some("nextin://old".into()),
            public_fields: BTreeMap::from([("panel_url".into(), "https://old.invalid".into())]),
            secret_fields: BTreeMap::from([
                ("email".into(), "alice@example.invalid".into()),
                ("password".into(), "old-secret".into()),
            ]),
            session: Some(json!({ "auth_data": "tok-1" })),
        };

        let view = initial.redacted_view();
        let view_json = serde_json::to_string(&view).unwrap();
        assert!(!view_json.contains("alice@example.invalid"));
        assert!(!view_json.contains("old-secret"));
        assert!(!view_json.contains("tok-1"));
        assert_eq!(view.saved_secret_keys, vec!["email", "password"]);
        assert!(view.has_session);

        // Blank secret leaves existing secret intact; cleared_secrets removes key; non-empty replaces.
        let edited = initial.apply_edit(
            &manifest,
            None,
            &BTreeMap::from([
                ("panel_url".into(), "https://new.invalid".into()),
                ("email".into(), String::new()),
                ("password".into(), "new-secret".into()),
            ]),
            &["email".into()],
            true,
        );
        assert_eq!(edited.raw_input, None);
        assert_eq!(
            edited.public_fields.get("panel_url").map(String::as_str),
            Some("https://new.invalid")
        );
        assert!(!edited.secret_fields.contains_key("email"));
        assert_eq!(
            edited.secret_fields.get("password").map(String::as_str),
            Some("new-secret")
        );
        assert!(edited.session.is_none());
    }
}
