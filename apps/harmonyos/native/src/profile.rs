use anyhow::{Context, Result, ensure};
use peko_client_core::config::{self, PROFILE_LIMIT, Settings, Store};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt::Write,
    fs::{self, File, OpenOptions},
    io::Read,
    path::Path,
};
use url::Url;
use yaml_serde::{Mapping, Value};

pub(crate) const IMPORTED_PROFILE: &str = "profiles/imported.yaml";

/// Compile a local profile without starting the core or accessing the network.
pub fn prepare_profile_yaml(source: &str, prefs: &Settings) -> Result<String> {
    prepare_profile(source, prefs, false)
}

fn prepare_profile(source: &str, prefs: &Settings, private_control: bool) -> Result<String> {
    let mut candidate = crate::profile_yaml::parse(source)?;
    let map = candidate
        .as_mapping_mut()
        .context("Expected a profile mapping")?;
    validate_file_references(map)?;
    validate_and_protect_sections(map)?;

    let mut prefs = prefs.clone();
    prefs.direct_download_port = 0;
    prefs.claude_protection = None;
    let runtime = config::runtime_config(&yaml_serde::to_string(&candidate)?, &prefs)?;
    let mut prepared: Value = yaml_serde::from_str(&config::mobile_safe_config(&runtime)?)?;
    if private_control {
        let map = prepared
            .as_mapping_mut()
            .context("Expected a runtime profile mapping")?;
        map.remove("external-controller");
        map.remove("secret");
        map.insert("mixed-port".into(), 0.into());
        if candidate["dns"].get("ipv6-timeout").is_none() {
            // The shared Mihomo fallback is unsupported by our Meow validator.
            // Keep an explicit subscription value so Meow can validate it.
            map.get_mut("dns")
                .and_then(Value::as_mapping_mut)
                .context("Expected runtime DNS configuration")?
                .remove("ipv6-timeout");
        }
    }
    crate::profile_yaml::render(&prepared)
}

fn validate_file_references(map: &mut Mapping) -> Result<()> {
    for key in ["proxies", "proxy-groups"] {
        if let Some(nodes) = map.get(key).filter(|value| !value.is_null()) {
            let nodes = nodes
                .as_sequence()
                .context("Expected a list of proxies or groups")?;
            for node in nodes {
                ensure!(node.is_mapping(), "Expected a proxy or group mapping");
                if key == "proxies" && node["type"].as_str() == Some("ssh") {
                    ensure!(
                        node["private-key"].as_str().is_none_or(|key| {
                            key.is_empty()
                                || key.trim_start().starts_with("-----BEGIN ")
                                    && key.contains("PRIVATE KEY-----")
                        }),
                        "SSH requires an inline private key"
                    );
                }
            }
        }
    }

    validate_provider_paths(map)?;

    if let Some(actions) = map.get("http-actions").filter(|value| !value.is_null()) {
        let actions = actions
            .as_sequence()
            .context("Expected a list of HTTP actions")?;
        for action in actions {
            let action = action
                .as_mapping()
                .context("Expected an HTTP action mapping")?;
            ensure!(
                action.get("file").is_none_or(Value::is_null),
                "HTTP actions cannot refer to a file"
            );
        }
    }

    if let Some(geodata) = map.get_mut("geodata").filter(|value| !value.is_null()) {
        let geodata = geodata
            .as_mapping_mut()
            .context("Expected a geodata mapping")?;
        ensure!(
            ["mmdb-path", "asn-path", "geosite-path"]
                .iter()
                .all(|key| !geodata.contains_key(*key)),
            "Geodata files are managed by the app"
        );
        geodata.remove("auto-update");
        geodata.remove("url");
    }
    map.remove("tls");
    Ok(())
}

fn validate_provider_paths(map: &mut Mapping) -> Result<()> {
    let mut cache_paths = BTreeSet::new();
    for (key, kind) in [("proxy-providers", "proxy"), ("rule-providers", "rule")] {
        let Some(providers) = map.get_mut(key).filter(|value| !value.is_null()) else {
            continue;
        };
        let providers = providers
            .as_mapping_mut()
            .context("Expected a provider mapping")?;
        for (name, provider) in providers {
            let name = name.as_str().context("Expected a provider name")?;
            let provider = provider
                .as_mapping_mut()
                .context("Expected a provider definition")?;
            let vehicle = provider.get("type").and_then(Value::as_str);
            match (key, vehicle) {
                (_, Some("http")) => {
                    let raw = provider
                        .get("url")
                        .and_then(Value::as_str)
                        .context("HTTP provider URL is missing")?;
                    let url = Url::parse(raw).context("Invalid provider URL")?;
                    ensure!(
                        matches!(url.scheme(), "http" | "https") && url.host().is_some(),
                        "Provider URL must use HTTP or HTTPS"
                    );
                    let path = match provider.get("path").filter(|path| !path.is_null()) {
                        Some(path) => provider_cache_path(
                            path.as_str().context("Expected a provider cache path")?,
                        )?,
                        None => implicit_provider_cache_path(kind, name),
                    };
                    ensure!(
                        cache_paths.insert(path.clone()),
                        "Provider cache paths collide"
                    );
                    if key == "proxy-providers" {
                        // Meow stores subscription usage next to each HTTP proxy cache.
                        ensure!(
                            cache_paths.insert(format!("{path}.subscription-userinfo")),
                            "Provider cache paths collide with a subscription usage file"
                        );
                        provider.remove("allow-external-plugin");
                    }
                    provider.insert("path".into(), path.into());
                }
                ("rule-providers", Some("inline")) => {
                    ensure!(
                        !provider.contains_key("path"),
                        "Inline providers cannot refer to a file"
                    );
                }
                _ => anyhow::bail!("Only HTTP providers and inline rule providers are supported"),
            }
        }
    }

    for path in &cache_paths {
        ensure!(
            !path
                .match_indices('/')
                .any(|(end, _)| cache_paths.contains(&path[..end])),
            "A provider cache file is used as a directory"
        );
    }
    Ok(())
}

fn validate_and_protect_sections(map: &mut Mapping) -> Result<()> {
    ensure!(
        map.get("profile")
            .is_none_or(|profile| profile.is_null() || profile.is_mapping()),
        "Expected a profile settings mapping"
    );
    validate_rules(map.get("rules"))?;
    if let Some(dns) = map.get_mut("dns").and_then(Value::as_mapping_mut) {
        dns.remove("nftset");
    }
    // The core composes module DNS after reading top-level DNS. Keep the
    // mobile resolver and user preferences authoritative at that boundary.
    if let Some(modules) = map
        .get_mut("profile-modules")
        .filter(|value| !value.is_null())
    {
        validate_profile_modules(modules)?;
    }
    Ok(())
}

fn validate_profile_modules(modules: &mut Value) -> Result<()> {
    let modules = modules
        .as_sequence_mut()
        .context("Expected a list of profile modules")?;
    let mut names = BTreeSet::new();
    for module in modules {
        let module = module
            .as_mapping_mut()
            .context("Expected a profile module mapping")?;
        module.remove("dns");
        ensure!(
            module
                .keys()
                .all(|key| matches!(key.as_str(), Some("name" | "enabled" | "rules" | "hosts"))),
            "Unexpected profile module field"
        );
        let name = module
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty() && name.trim() == *name)
            .context("Expected a nonempty, unpadded profile module name")?;
        ensure!(names.insert(name), "Duplicate profile module name");
        ensure!(
            module.get("enabled").is_none_or(Value::is_bool),
            "Expected a profile module enabled flag"
        );
        validate_rules(module.get("rules"))?;
        if let Some(hosts) = module.get("hosts").filter(|value| !value.is_null()) {
            ensure!(
                hosts
                    .as_mapping()
                    .is_some_and(|hosts| hosts.iter().all(|(name, value)| {
                        name.is_string() && (value.is_string() || string_list(value))
                    })),
                "Expected a mapping of profile module hosts to strings or string lists"
            );
        }
    }
    Ok(())
}

fn validate_rules(rules: Option<&Value>) -> Result<()> {
    ensure!(
        rules.is_none_or(|rules| rules.is_null() || string_list(rules)),
        "Expected a list of rule strings"
    );
    Ok(())
}

fn string_list(value: &Value) -> bool {
    value
        .as_sequence()
        .is_some_and(|entries| entries.iter().all(Value::is_string))
}

fn implicit_provider_cache_path(kind: &str, name: &str) -> String {
    // Keep the filename stable without treating a YAML key as a filesystem path.
    let mut path = format!("providers/{kind}-");
    for byte in Sha256::digest(name.as_bytes()) {
        write!(path, "{byte:02x}").expect("formatting a String is infallible");
    }
    path.push_str(".yaml");
    path
}

fn provider_cache_path(path: &str) -> Result<String> {
    ensure!(
        !path.starts_with('/') && !path.contains(['\\', ':', '\0']),
        "Provider cache path must be relative"
    );
    let parts: Vec<_> = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    ensure!(
        !parts.is_empty() && !parts.contains(&".."),
        "Provider cache path must stay inside the app"
    );
    if parts[0] == "providers" {
        ensure!(parts.len() > 1, "Provider cache path must name a file");
        Ok(parts.join("/"))
    } else {
        Ok(format!("providers/{}", parts.join("/")))
    }
}

pub(crate) fn lock_profile(root: &Path) -> Result<File> {
    ensure!(
        root.is_absolute(),
        "Expected an absolute application files directory"
    );
    let dir = root.join("vpn");
    fs::create_dir_all(&dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("application-rules.lock"))?;
    lock.lock()?;
    Ok(lock)
}

pub fn import_file(root: &Path, source: File) -> Result<()> {
    let metadata = source.metadata()?;
    ensure!(metadata.is_file(), "Expected a regular YAML file");
    ensure!(
        metadata.len() <= PROFILE_LIMIT as u64,
        "Profile exceeds the import size limit"
    );
    let mut raw = String::new();
    source
        .take(PROFILE_LIMIT as u64 + 1)
        .read_to_string(&mut raw)?;
    ensure!(
        raw.len() <= PROFILE_LIMIT,
        "Profile exceeds the import size limit"
    );
    let store = Store::at(root.to_owned())?;
    let _lock = lock_profile(root)?;
    prepare_profile_yaml(&raw, &profile_settings(&store)?)?;
    config::atomic_write(&store.root.join(IMPORTED_PROFILE), raw.as_bytes())?;
    let _ = store.remove_profile_plugin_binding("imported");
    crate::subscriptions::record_local_import_locked(root, &raw, None)?;
    Ok(())
}

/// Re-open the private copy and re-validate it using the current preferences.
pub fn saved_profile(root: &Path) -> Result<bool> {
    let path = root.join(IMPORTED_PROFILE);
    let raw = match config::read_profile(&path) {
        Ok(raw) => raw,
        Err(error) if file_missing(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let store = Store::at(root.to_owned())?;
    prepare_profile_yaml(&raw, &profile_settings(&store)?)?;
    Ok(true)
}

#[cfg(any(target_env = "ohos", test))]
pub(crate) fn prepare_saved_for_core(root: &Path) -> Result<(String, bool)> {
    let store = Store::at(root.to_owned())?;
    let prefs = profile_settings(&store)?;
    let raw = config::read_profile(&store.root.join(IMPORTED_PROFILE))?;
    Ok((prepare_profile(&raw, &prefs, true)?, prefs.ipv6))
}

#[cfg(any(target_env = "ohos", test))]
pub(crate) fn prepare_saved_with_owners(
    root: &Path,
    scope: &peko_client_core::application_scope::Scope,
) -> Result<(
    String,
    String,
    bool,
    crate::application_rules::PreparedRules,
)> {
    let _lock = lock_profile(root)?;
    let store = Store::at(root.to_owned())?;
    let prefs = profile_settings(&store)?;
    let raw = config::read_profile(&store.root.join(IMPORTED_PROFILE))?;
    let fallback = prepare_profile(&raw, &prefs, true)?;
    // An unreadable or incompatible application policy cannot disable ordinary H1.
    let (profile, rules) = crate::application_rules::prepare(root, &raw, &fallback, &prefs, scope)
        .unwrap_or_else(|_| (fallback.clone(), Default::default()));
    Ok((profile, fallback, prefs.ipv6, rules))
}

pub(crate) fn profile_settings(store: &Store) -> Result<Settings> {
    match store.read_settings() {
        Err(error) if file_missing(&error) => Ok(Settings::default()),
        result => result,
    }
}

fn file_missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
