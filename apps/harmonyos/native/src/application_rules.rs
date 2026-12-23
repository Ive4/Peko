#![cfg_attr(not(any(target_env = "ohos", test)), allow(dead_code))]
use anyhow::{Context, Result, ensure};
use peko_client_core::{
    application_rules::{self, Rule, Target, TargetKind},
    application_scope::{Scope, ScopeMode},
    config::{Settings, Store, atomic_write, read_profile},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::Path,
    sync::Arc,
};

const PROFILE_ID: &str = "imported";
const RULES_FILE: &str = "vpn/application-rules.json";
const MAX_RULES_BYTES: u64 = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RulesVersion {
    profile_id: String,
    source_digest: String,
    rules_revision: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RulesEditor {
    #[serde(flatten)]
    pub(crate) version: RulesVersion,
    pub(crate) rules: Vec<Rule>,
    pub(crate) targets: Vec<Target>,
    read_only: bool,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SaveRules {
    profile_id: String,
    expected_source_digest: String,
    expected_rules_revision: String,
    rules: Vec<Rule>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct SavedRules {
    revision: u64,
    rules: Vec<Rule>,
}

fn read_saved(root: &Path) -> Result<SavedRules> {
    let file = match File::open(root.join(RULES_FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(SavedRules::default()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RULES_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_RULES_BYTES,
        "Application rules are too large"
    );
    let saved: SavedRules = serde_json::from_slice(&bytes)?;
    validate_rules(&saved.rules)?;
    Ok(saved)
}

fn version(raw: &str, revision: u64) -> RulesVersion {
    RulesVersion {
        profile_id: PROFILE_ID.into(),
        source_digest: peko_client_core::file_hash::hex(Sha256::digest(raw)),
        rules_revision: revision.to_string(),
    }
}

pub(crate) fn current(root: &Path, expected: &RulesVersion) -> Result<bool> {
    let raw = read_profile(&root.join(crate::profile::IMPORTED_PROFILE))?;
    let prefs = crate::profile::profile_settings(&Store::at(root.into())?)?;
    let saved = read_saved(root)?;
    Ok(prefs.require_mutable().is_ok()
        && prefs.run_mode == "rule"
        && version(&raw, saved.revision) == *expected)
}

fn named(target: &Target) -> bool {
    matches!(target.kind, TargetKind::Node | TargetKind::Group)
}

fn available_targets(source: &str) -> Result<Vec<Target>> {
    let targets = application_rules::targets(source)?;
    let mut names = BTreeMap::new();
    for target in targets.iter().filter(|target| named(target)) {
        *names.entry(target.name.as_str()).or_insert(0) += 1;
    }
    // Meow uses one namespace for named exit adapters and may keep the last
    // duplicate proxy. A matching fingerprint alone cannot identify that exit.
    const RESERVED: [&str; 7] = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "COMPATIBLE",
        "PASS",
        "PASS-RULE",
        "GLOBAL",
    ];
    Ok(targets
        .iter()
        .filter(|target| {
            !named(target)
                || (names[target.name.as_str()] == 1 && !RESERVED.contains(&target.name.as_str()))
        })
        .cloned()
        .collect())
}

pub(crate) fn editor(root: &Path) -> Result<RulesEditor> {
    let _lock = crate::profile::lock_profile(root)?;
    let source = read_profile(&root.join(crate::profile::IMPORTED_PROFILE))?;
    let prefs = crate::profile::profile_settings(&Store::at(root.into())?)?;
    let saved = read_saved(root)?;
    Ok(RulesEditor {
        version: version(&source, saved.revision),
        rules: saved.rules,
        targets: available_targets(&source)?,
        read_only: prefs.require_mutable().is_err(),
    })
}

pub(crate) fn save(root: &Path, edit: SaveRules) -> Result<Option<RulesVersion>> {
    let _lock = crate::profile::lock_profile(root)?;
    let source = read_profile(&root.join(crate::profile::IMPORTED_PROFILE))?;
    let prefs = crate::profile::profile_settings(&Store::at(root.into())?)?;
    prefs.require_mutable()?;
    let saved = read_saved(root)?;
    let current = version(&source, saved.revision);
    if edit.profile_id != current.profile_id
        || edit.expected_source_digest != current.source_digest
        || edit.expected_rules_revision != current.rules_revision
    {
        return Ok(None);
    }
    let mut rules = edit.rules;
    validate_rules(&rules)?;
    let targets = available_targets(&source)?;
    for rule in &mut rules {
        let mut matches = targets.iter().filter(|target| rule.target.matches(target));
        if let Some(target) = matches.next().filter(|_| matches.next().is_none()) {
            rule.target = target.clone();
        } else {
            ensure!(
                saved
                    .rules
                    .iter()
                    .any(|old| old.package == rule.package && old.target == rule.target),
                "Application rule target is unavailable"
            );
        }
    }
    let revision = saved
        .revision
        .checked_add(1)
        .context("Rules revision exhausted")?;
    let bytes = serde_json::to_vec(&SavedRules { revision, rules })?;
    ensure!(
        bytes.len() as u64 <= MAX_RULES_BYTES,
        "Application rules are too large"
    );
    atomic_write(&root.join(RULES_FILE), &bytes)?;
    Ok(Some(version(&source, revision)))
}

fn validate_rules(rules: &[Rule]) -> Result<()> {
    application_rules::validate(rules)?;
    ensure!(
        rules.iter().all(|rule| rule.target.provider.is_empty()),
        "Direct application bindings to provider nodes are unavailable"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnerCapability {
    api: u32,
    network_permission: bool,
    bundle_permission: bool,
    complete_mapping: bool,
}

impl OwnerCapability {
    pub(crate) fn authorized(&self, core: bool) -> bool {
        self.api >= 23
            && self.network_permission
            && self.bundle_permission
            && self.complete_mapping
            && core
    }
}

#[derive(Default)]
pub(crate) struct PreparedRules {
    pub(crate) version: Option<RulesVersion>,
    pub(crate) owner_policies: BTreeMap<String, String>,
}

pub(crate) fn prepare(
    root: &Path,
    source: &str,
    yaml: &str,
    prefs: &Settings,
    scope: &Scope,
) -> Result<(String, PreparedRules)> {
    let saved = read_saved(root)?;
    let rules: Vec<_> = saved
        .rules
        .into_iter()
        .filter(|rule| match scope.mode {
            ScopeMode::All => true,
            ScopeMode::Only => scope.app_ids.contains(&rule.package),
            ScopeMode::Exclude => !scope.app_ids.contains(&rule.package),
        })
        .collect();
    let (yaml, owner_policies) = project(source, yaml, prefs, &rules, true)?;
    let version = (!owner_policies.is_empty()).then(|| version(source, saved.revision));
    Ok((
        yaml,
        PreparedRules {
            version,
            owner_policies,
        },
    ))
}

fn project(
    source: &str,
    raw: &str,
    prefs: &Settings,
    rules: &[Rule],
    authorized: bool,
) -> Result<(String, BTreeMap<String, String>)> {
    let unchanged = || (raw.into(), BTreeMap::new());
    if !authorized
        || rules.is_empty()
        || prefs.require_mutable().is_err()
        || prefs.run_mode != "rule"
    {
        return Ok(unchanged());
    }
    validate_rules(rules)?;
    let targets = available_targets(source)?;
    let effective: Vec<_> = rules
        .iter()
        .cloned()
        .map(|mut rule| {
            if named(&rule.target) && !targets.iter().any(|target| rule.target.matches(target)) {
                rule.target = Target {
                    kind: if rule.reject_missing {
                        TargetKind::Reject
                    } else {
                        TargetKind::Follow
                    },
                    ..Default::default()
                };
            }
            rule
        })
        .collect();
    let mut prefs = prefs.clone();
    prefs
        .application_rules
        .insert(PROFILE_ID.into(), Arc::new(effective));
    let generated = application_rules::runtime(source, raw, &prefs, PROFILE_ID, true)?;
    let mut app_yaml: yaml_serde::Value = yaml_serde::from_str(&generated)?;
    let map = app_yaml
        .as_mapping_mut()
        .context("Missing application policy YAML")?;
    let routes = map
        .remove("peko-application-rules")
        .context("Missing application routes")?;
    let mut owner_policies = BTreeMap::new();
    let mut predicates = Vec::new();
    for route in routes["routes"]
        .as_sequence()
        .context("Invalid application routes")?
    {
        let package = route["package"]
            .as_str()
            .context("Invalid application package")?;
        let target = route["target"]
            .as_str()
            .context("Invalid application route")?;
        if target.is_empty() {
            continue;
        }
        owner_policies.insert(package.into(), target.into());
        // Match only verified H2 TCP metadata. Other transports use the original rule path.
        let pattern = package.replace('.', "\\.");
        predicates.push(yaml_serde::Value::from(format!(
            "AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^{pattern}$))),{target}"
        )));
        if target != "REJECT" {
            predicates.push(yaml_serde::Value::from(format!(
                "AND,((IN-TYPE,TUN),(NETWORK,tcp),(PROCESS-NAME-REGEX,(?-i:^{pattern}$))),REJECT"
            )));
        }
    }
    if owner_policies.is_empty() {
        return Ok(unchanged());
    }
    let original: yaml_serde::Value = yaml_serde::from_str(raw)?;
    if let Some(module) = map
        .get_mut("profile-modules")
        .and_then(yaml_serde::Value::as_sequence_mut)
        .and_then(|modules| {
            modules
                .iter_mut()
                .find(|module| module["enabled"].as_bool().unwrap_or(true))
        })
    {
        // Meow evaluates enabled module rules before the subscription's base list.
        if let Some(rules) = module["rules"].as_sequence() {
            predicates.extend(rules.iter().cloned());
        }
        module["rules"] = yaml_serde::Value::Sequence(predicates);
        map.remove("rules");
        if let Some(rules) = original.get("rules") {
            map.insert("rules".into(), rules.clone());
        }
    } else {
        if let Some(rules) = original["rules"].as_sequence() {
            predicates.extend(rules.iter().cloned());
        }
        map.insert("rules".into(), yaml_serde::Value::Sequence(predicates));
    }
    // The broker supplies the metadata. Preserve the ordinary system lookup setting.
    map.remove("find-process-mode");
    if let Some(mode) = original.get("find-process-mode") {
        map.insert("find-process-mode".into(), mode.clone());
    }
    Ok((crate::profile_yaml::render(&app_yaml)?, owner_policies))
}

#[cfg(test)]
#[path = "application_rules_tests.rs"]
mod tests;
