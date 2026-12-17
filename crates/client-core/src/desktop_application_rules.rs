use crate::application_rules::{LIMIT, TargetKind, fingerprint, validate_target};
use crate::config::load_balance_groups::CrossSubLoadBalanceGroup;
use crate::config::multi_subscription::{self, SecondaryProfile};
use crate::config::{Settings, parse_profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use yaml_serde::{Mapping, Value};

pub use crate::application_rules::{DefaultOutbound, Target};

pub const GLOBAL_PROFILE_ID: &str = "__global__";

const CONFIG_KEY: &str = "local-application-rules";

fn is_merge_key(key: &Value) -> bool {
    // yaml_serde represents implicit and !!merge keys as strings and retains
    // local tags. Meow treats a locally tagged !str << as a literal key.
    matches!(key, Value::String(name) if name == "<<")
}

pub(crate) fn strip_untrusted_table(config: &mut Mapping) -> bool {
    let len = config.len();
    config.retain(|key, _| key.as_str() != Some(CONFIG_KEY));
    let mut stripped = config.len() != len;
    // Meow expands root YAML merge keys. Sanitize each contributing mapping
    // without removing the idiom or changing any unrelated subscription value.
    for (key, merge) in config.iter_mut() {
        if !is_merge_key(key) {
            continue;
        }
        // The Value accessors see through YAML tags, as Meow does.
        if let Some(map) = merge.as_mapping_mut() {
            stripped |= strip_untrusted_table(map);
        } else if let Some(maps) = merge.as_sequence_mut() {
            for map in maps.iter_mut().filter_map(Value::as_mapping_mut) {
                stripped |= strip_untrusted_table(map);
            }
        }
    }
    stripped
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Matches the exact canonical executable path.
    #[default]
    ExactPath,
    /// Matches any executable with the same file name inside `match_directory`,
    /// including nested version subdirectories (such as `app-1.2.3\codex.exe`).
    DirectoryImage,
    /// Matches any executable with the same file name across all paths.
    ProcessName,
}

impl MatchMode {
    pub const ALL: [Self; 3] = [Self::ExactPath, Self::DirectoryImage, Self::ProcessName];

    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }

    pub const fn index(self) -> usize {
        match self {
            Self::ExactPath => 0,
            Self::DirectoryImage => 1,
            Self::ProcessName => 2,
        }
    }

    fn is_exact(&self) -> bool {
        *self == Self::ExactPath
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub image_path: String,
    #[serde(default, skip_serializing_if = "MatchMode::is_exact")]
    pub match_mode: MatchMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_directory: Option<String>,
    pub target: Target,
    #[serde(default = "reject_when_missing")]
    pub reject_missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<crate::application_rules::groups::Label>,
}

impl Rule {
    pub fn exact(image_path: impl Into<String>, target: Target, reject_missing: bool) -> Self {
        Self {
            image_path: image_path.into(),
            match_mode: MatchMode::ExactPath,
            match_directory: None,
            target,
            reject_missing,
            group: None,
        }
    }
}

fn reject_when_missing() -> bool {
    true
}

pub fn validate_default_outbound(default_outbound: &DefaultOutbound) -> Result<()> {
    validate_target(&default_outbound.target)?;
    ensure!(
        default_outbound.target.provider.is_empty(),
        "桌面应用规则只支持静态节点和已有策略组"
    );
    ensure!(
        default_outbound.target.kind != TargetKind::Node
            || !default_outbound.target.fingerprint.is_empty(),
        "请选择带有身份的静态节点"
    );
    Ok(())
}

pub fn effective_rules_and_default(
    settings: &Settings,
    profile: &str,
) -> (Vec<Rule>, Option<DefaultOutbound>) {
    let global_rules = settings
        .desktop_application_rules
        .get(GLOBAL_PROFILE_ID)
        .map_or(&[][..], |r| r.as_slice());
    let profile_rules = if profile == GLOBAL_PROFILE_ID {
        &[][..]
    } else {
        settings
            .desktop_application_rules
            .get(profile)
            .map_or(&[][..], |r| r.as_slice())
    };
    let mut merged = Vec::with_capacity(global_rules.len() + profile_rules.len());
    let mut seen_paths = BTreeSet::new();
    let mut seen_matchers = BTreeSet::new();
    for rule in global_rules {
        seen_paths.insert(rule.image_path.clone());
        seen_matchers.insert(matcher_key(rule));
        merged.push(rule.clone());
    }
    for rule in profile_rules {
        let mkey = matcher_key(rule);
        if seen_paths.contains(&rule.image_path) || seen_matchers.contains(&mkey) {
            continue;
        }
        seen_paths.insert(rule.image_path.clone());
        seen_matchers.insert(mkey);
        merged.push(rule.clone());
    }
    let global_default = settings
        .desktop_application_default_outbound
        .get(GLOBAL_PROFILE_ID)
        .filter(|d| !d.is_follow());
    let profile_default = if profile == GLOBAL_PROFILE_ID {
        None
    } else {
        settings
            .desktop_application_default_outbound
            .get(profile)
            .filter(|d| !d.is_follow())
    };
    let default_outbound = global_default.or(profile_default).cloned();
    (merged, default_outbound)
}

pub fn referenced_secondary_profiles_for_settings(
    settings: &Settings,
    current_profile: &str,
) -> BTreeSet<String> {
    let (rules, default_outbound) = effective_rules_and_default(settings, current_profile);
    referenced_secondary_profiles(&rules, default_outbound.as_ref(), current_profile)
}

pub fn referenced_secondary_profiles(
    rules: &[Rule],
    default_outbound: Option<&DefaultOutbound>,
    current_profile: &str,
) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let mut record = |target: &Target| {
        if !target.profile_id.is_empty() && target.profile_id != current_profile {
            ids.insert(target.profile_id.clone());
        }
    };
    for rule in rules {
        record(&rule.target);
    }
    if let Some(default) = default_outbound
        && !default.is_follow()
    {
        record(&default.target);
    }
    ids
}

pub fn image_name(path: &str) -> &str {
    if path.starts_with('/') {
        path.rsplit('/').next().unwrap_or(path)
    } else {
        path.rsplit(['/', '\\']).next().unwrap_or(path)
    }
}

fn strip_app_suffix(segment: &str) -> Option<&str> {
    if segment.len() > 4 && segment.as_bytes()[segment.len() - 4..].eq_ignore_ascii_case(b".app") {
        // Safe: `.app` is 4 ASCII bytes at the end of a valid UTF-8 slice.
        Some(&segment[..segment.len() - 4])
    } else {
        None
    }
}

/// Extracts the outermost macOS `.app` bundle stem from an executable or app path.
pub fn macos_app_bundle_name(path: &str) -> Option<&str> {
    let mut parts = path
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .peekable();
    while let Some(segment) = parts.next() {
        if let Some(stem) = strip_app_suffix(segment)
            && parts
                .peek()
                .is_none_or(|next| next.eq_ignore_ascii_case("Contents"))
        {
            return Some(stem);
        }
    }
    None
}

fn process_name_bundle(path: &str) -> Option<&str> {
    macos_app_bundle_name(path).or_else(|| {
        (!path.contains(['/', '\\']) && valid_image_name(path))
            .then(|| strip_app_suffix(path).unwrap_or(path))
    })
}

fn valid_image_name(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(char::is_control)
        && !name.contains(['/', '\\'])
        && !matches!(name, "." | "..")
}

pub fn absolute_directory_path(path: &str) -> bool {
    if path.chars().any(char::is_control) || path.ends_with(['/', '\\']) {
        return false;
    }
    if let Some(unc) = path.strip_prefix(r"\\") {
        let mut parts = unc.split('\\');
        let (Some(server), Some(share)) = (parts.next(), parts.next()) else {
            return false;
        };
        if server.is_empty()
            || share.is_empty()
            || matches!(server, "." | "..")
            || matches!(share, "." | "..")
        {
            return false;
        }
        let mut has_dir = false;
        for segment in parts {
            if segment.is_empty() || matches!(segment, "." | "..") {
                return false;
            }
            has_dir = true;
        }
        return has_dir;
    }
    if let Some(rest) = path.strip_prefix('/') {
        return !rest.is_empty()
            && rest
                .split('/')
                .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."));
    }
    if matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', rest @ ..]
        if drive.is_ascii_alphabetic() && !rest.is_empty())
    {
        return path[3..]
            .split(['\\', '/'])
            .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."));
    }
    false
}

pub fn parent_directory(path: &str) -> Option<String> {
    let parent = if path.starts_with('/') {
        path.trim_end_matches('/').rsplit_once('/')?.0
    } else {
        path.trim_end_matches(['\\', '/'])
            .rsplit_once(['\\', '/'])?
            .0
    };
    absolute_directory_path(parent).then(|| parent.to_owned())
}

fn is_windows_path(path: &str) -> bool {
    path.starts_with(r"\\")
        || matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

fn normalized_windows_path(path: &str) -> String {
    path.replace('/', r"\").to_lowercase()
}

fn matcher_key(rule: &Rule) -> (MatchMode, String) {
    match rule.match_mode {
        MatchMode::ExactPath => (MatchMode::ExactPath, rule.image_path.clone()),
        MatchMode::DirectoryImage => {
            let dir = rule.match_directory.as_deref().unwrap_or_default();
            let name = image_name(&rule.image_path);
            let key = if is_windows_path(dir) {
                format!("{}\0{}", normalized_windows_path(dir), name.to_lowercase())
            } else {
                format!("{dir}\0{name}")
            };
            (MatchMode::DirectoryImage, key)
        }
        MatchMode::ProcessName => (
            MatchMode::ProcessName,
            image_name(&rule.image_path).to_lowercase(),
        ),
    }
}

pub fn validate(rules: &[Rule]) -> Result<()> {
    ensure!(rules.len() <= LIMIT, "应用规则最多 {LIMIT} 条");
    let mut paths = BTreeSet::new();
    let mut matchers = BTreeSet::new();
    let mut groups = BTreeMap::new();
    let mut group_names = BTreeMap::new();
    for rule in rules {
        ensure!(
            !rule.image_path.chars().any(char::is_control),
            "应用路径包含无效字符"
        );
        match rule.match_mode {
            MatchMode::ExactPath => {
                ensure!(
                    absolute_image_path(&rule.image_path),
                    "应用映像必须使用完整路径"
                );
                ensure!(
                    rule.match_directory.is_none(),
                    "精确路径规则不能设置匹配目录"
                );
            }
            MatchMode::DirectoryImage => {
                ensure!(
                    (absolute_image_path(&rule.image_path) || valid_image_name(&rule.image_path))
                        && valid_image_name(image_name(&rule.image_path)),
                    "目录内同名规则必须指定有效的应用文件名"
                );
                let dir = rule
                    .match_directory
                    .as_deref()
                    .context("目录内同名规则必须指定匹配目录")?;
                ensure!(
                    absolute_directory_path(dir),
                    "匹配目录必须使用有效的完整目录路径"
                );
            }
            MatchMode::ProcessName => {
                ensure!(
                    (absolute_image_path(&rule.image_path) || valid_image_name(&rule.image_path))
                        && valid_image_name(image_name(&rule.image_path)),
                    "应用进程名无效"
                );
                ensure!(rule.match_directory.is_none(), "进程名规则不能设置匹配目录");
            }
        }
        ensure!(paths.insert(&rule.image_path), "同一应用只能有一条应用规则");
        ensure!(matchers.insert(matcher_key(rule)), "存在重复的应用匹配规则");
        if let Some(group) = &rule.group {
            crate::application_rules::groups::validate_label(group)?;
            if let Some(previous) = group_names.insert(group.name.to_lowercase(), &group.id) {
                ensure!(previous == &group.id, "规则名称已存在，请换一个名称");
            }
            let identity = (&group.name, &rule.target, rule.reject_missing);
            if let Some(previous) = groups.insert(&group.id, identity) {
                ensure!(
                    previous == identity,
                    "同一规则组的名称、出口和失效策略必须一致"
                );
            }
        }
        validate_target(&rule.target)?;
        ensure!(
            rule.target.provider.is_empty(),
            "桌面应用规则只支持静态节点和已有策略组"
        );
        ensure!(
            rule.target.kind != TargetKind::Node || !rule.target.fingerprint.is_empty(),
            "请选择带有身份的静态节点"
        );
    }
    Ok(())
}

pub fn absolute_image_path(path: &str) -> bool {
    // Persist either platform's spelling without rewriting the path returned by the OS.
    if let Some(unc) = path.strip_prefix(r"\\") {
        let mut parts = unc.split('\\');
        return matches!(
            (parts.next(), parts.next(), parts.next_back()),
            (Some(server), Some(share), Some(image))
                if !server.is_empty() && !share.is_empty() && !image.is_empty()
        );
    }
    (path.starts_with('/') && !path.ends_with('/'))
        || matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', rest @ ..]
            if drive.is_ascii_alphabetic() && !rest.is_empty() && !path.ends_with(['\\', '/']))
}

type Outbounds<'a> = BTreeMap<&'a str, Option<(TargetKind, &'a Value)>>;

fn effective_value<'a>(config: &'a Mapping, key: &str) -> Option<&'a Value> {
    let lookup = |name| {
        config
            .iter()
            .find_map(|(field, value)| (field.as_str() == Some(name)).then_some(value))
    };
    lookup(key).or_else(|| {
        let merge = config
            .iter()
            .find_map(|(field, value)| is_merge_key(field).then_some(value))?;
        if let Some(map) = merge.as_mapping() {
            effective_value(map, key)
        } else {
            merge
                .as_sequence()?
                .iter()
                .filter_map(Value::as_mapping)
                .find_map(|map| effective_value(map, key))
        }
    })
}

fn outbounds(config: &Mapping) -> Outbounds<'_> {
    let mut names = BTreeMap::new();
    for (key, kind) in [
        ("proxies", TargetKind::Node),
        ("proxy-groups", TargetKind::Group),
    ] {
        for outbound in effective_value(config, key)
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            if let Some(name) = outbound
                .as_mapping()
                .and_then(|values| effective_value(values, "name"))
                .and_then(Value::as_str)
            {
                names
                    .entry(name)
                    .and_modify(|entry| *entry = None)
                    .or_insert_with(|| Some((kind.clone(), outbound)));
            }
        }
    }
    names
}

fn selectable_name(name: &str) -> bool {
    // Meow retains these built-ins even when a subscription tries to shadow them.
    !name.trim().is_empty()
        && !matches!(
            name,
            "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
        )
}

/// The editor and runtime resolve names in the same subscription namespace.
pub fn targets(raw: &str) -> Result<Vec<Target>> {
    targets_with_context(raw, &[], &[])
}

/// Returns selectable targets including custom load-balance groups and secondary subscriptions.
pub fn targets_with_context(
    raw: &str,
    lb_groups: &[CrossSubLoadBalanceGroup],
    secondary_profiles: &[SecondaryProfile<'_>],
) -> Result<Vec<Target>> {
    let config = parse_profile(raw)?;
    let mut choices: Vec<_> = [TargetKind::Follow, TargetKind::Direct, TargetKind::Reject]
        .into_iter()
        .map(|kind| Target {
            kind,
            ..Default::default()
        })
        .collect();
    for group in lb_groups {
        let name = group.name.trim();
        if selectable_name(name) {
            let target = Target {
                kind: TargetKind::LoadBalanceGroup,
                name: name.into(),
                ..Default::default()
            };
            if validate_target(&target).is_ok() {
                choices.push(target);
            }
        }
    }
    push_profile_outbounds(&config, "", &mut choices)?;
    for sec in secondary_profiles {
        if sec.id.trim().is_empty() {
            continue;
        }
        let profile_target = Target {
            kind: TargetKind::Profile,
            name: sec.name.into(),
            profile_id: sec.id.into(),
            ..Default::default()
        };
        if validate_target(&profile_target).is_ok() {
            choices.push(profile_target);
        }
        if let Ok(sec_config) = parse_profile(sec.raw) {
            let _ = push_profile_outbounds(&sec_config, sec.id, &mut choices);
        }
    }
    Ok(choices)
}

fn push_profile_outbounds(
    config: &Mapping,
    profile_id: &str,
    choices: &mut Vec<Target>,
) -> Result<()> {
    for (name, entry) in outbounds(config) {
        if let Some((kind, value)) = entry
            && selectable_name(name)
        {
            let fingerprint = if kind == TargetKind::Node {
                fingerprint(value)?
            } else {
                String::new()
            };
            let target = Target {
                kind,
                name: name.into(),
                fingerprint,
                profile_id: profile_id.into(),
                ..Default::default()
            };
            if validate_target(&target).is_ok() {
                choices.push(target);
            }
        }
    }
    Ok(())
}

fn named_target_matches(
    target: &Target,
    source: &Outbounds<'_>,
    payload: &Outbounds<'_>,
    udp: bool,
) -> Result<bool> {
    let name = target.name.as_str();
    if !selectable_name(name) {
        return Ok(false);
    }
    let (Some(Some((source_kind, source))), Some(Some((payload_kind, payload)))) =
        (source.get(name), payload.get(name))
    else {
        return Ok(false);
    };
    if *source_kind != target.kind || *payload_kind != target.kind {
        return Ok(false);
    }
    if target.kind == TargetKind::Group {
        return Ok(true);
    }
    if fingerprint(source)? != target.fingerprint {
        return Ok(false);
    }
    if source == payload {
        return Ok(true);
    }
    // Base runtime configuration applies the client's UDP setting after loading
    // the subscription. Only that known transformation can change a bound leaf.
    let mut expected = (*source).clone();
    expected["udp"] = Value::from(udp);
    Ok(&expected == *payload)
}

/// Adds local application rules for a qualified TUN candidate.
pub fn runtime(
    source: &str,
    payload: &str,
    settings: &Settings,
    profile: &str,
    tun_available: bool,
) -> Result<String> {
    let ingress = if tun_available {
        Ingress::Tun
    } else {
        Ingress::Unavailable
    };
    runtime_for_ingress(source, payload, settings, profile, ingress)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ingress {
    Unavailable,
    Tun,
    /// The owning native capture candidate has authorized its private Meow ingress.
    ManagedApplication,
}

/// Compile for the trusted ingress of the owning candidate.
pub fn runtime_for_ingress(
    source: &str,
    payload: &str,
    settings: &Settings,
    profile: &str,
    ingress: Ingress,
) -> Result<String> {
    runtime_for_ingress_with_context(source, payload, settings, profile, ingress, &[])
}

/// Compile for the trusted ingress with optional secondary subscriptions for multi-subscription routing.
pub fn runtime_for_ingress_with_context(
    source: &str,
    payload: &str,
    settings: &Settings,
    profile: &str,
    ingress: Ingress,
    secondary_profiles: &[SecondaryProfile<'_>],
) -> Result<String> {
    let managed = payload.starts_with(crate::config::rule_sets::MANAGED_HEADER);
    let mut config = crate::config::parse_profile_yaml(payload, managed).context("运行配置无效")?;
    let stripped = strip_untrusted_table(&mut config);
    let emit = |config: &Mapping| -> Result<String> {
        if managed {
            crate::config::rule_sets::emit_managed_payload(config)
        } else {
            Ok(yaml_serde::to_string(config)?)
        }
    };
    let unchanged = |config: &Mapping| {
        if stripped {
            emit(config)
        } else {
            Ok(payload.to_owned())
        }
    };
    let kind = match ingress {
        Ingress::Unavailable => return unchanged(&config),
        Ingress::Tun => "TUN",
        Ingress::ManagedApplication => "MANAGED-APPLICATION",
    };
    if settings.run_mode != "rule" || settings.claude_protection.is_some() {
        return unchanged(&config);
    }
    if let Some(global_rules) = settings.desktop_application_rules.get(GLOBAL_PROFILE_ID)
        && !global_rules.is_empty()
    {
        validate(global_rules)?;
    }
    if profile != GLOBAL_PROFILE_ID
        && let Some(profile_rules) = settings.desktop_application_rules.get(profile)
        && !profile_rules.is_empty()
    {
        validate(profile_rules)?;
    }
    let (rules, default_outbound) = effective_rules_and_default(settings, profile);
    let default_outbound = default_outbound
        .filter(|d| !(d.target.kind == TargetKind::Profile && d.target.profile_id == profile));
    if rules.is_empty() && default_outbound.is_none() {
        return unchanged(&config);
    }
    if let Some(default_outbound) = default_outbound.as_ref() {
        validate_default_outbound(default_outbound)?;
    }

    let source_config = parse_profile(source)?;
    let source_outbounds = outbounds(&source_config);
    let mut occupied: BTreeSet<String> = outbounds(&config)
        .keys()
        .map(|name| (*name).into())
        .collect();
    let referenced = referenced_secondary_profiles(&rules, default_outbound.as_ref(), profile);
    let synthesized = multi_subscription::synthesize(
        &mut config,
        &referenced,
        secondary_profiles,
        &mut occupied,
    )?;
    let payload_targets = outbounds(&config);
    let lb_group_names: BTreeSet<&str> = settings
        .load_balance_groups
        .get(profile)
        .into_iter()
        .flatten()
        .map(|group| group.name.trim())
        .filter(|name| selectable_name(name))
        .collect();

    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut groups = Vec::new();
    let mut routes = Vec::new();
    let mut ordered: Vec<&Rule> = rules.iter().collect();
    // Evaluate more specific rules first so exact paths beat directory rules and
    // deeper directories beat shallower directories and catch-all process names.
    ordered.sort_by_key(|rule| match rule.match_mode {
        MatchMode::ExactPath => (0u8, 0usize),
        MatchMode::DirectoryImage => (
            1u8,
            usize::MAX - rule.match_directory.as_deref().map_or(0, str::len),
        ),
        MatchMode::ProcessName => (2u8, 0usize),
    });

    let mut resolve_destination =
        |target: &Target, reject_missing: bool| -> Result<Option<String>> {
            let resolved_name = match target.kind {
                TargetKind::Follow => return Ok(None),
                TargetKind::Reject => return Ok(Some("REJECT".into())),
                TargetKind::Direct => return Ok(Some("DIRECT".into())),
                TargetKind::Profile => synthesized
                    .get(&target.profile_id)
                    .map(|sub| sub.entry_proxy.clone()),
                TargetKind::LoadBalanceGroup => {
                    let name = target.name.as_str();
                    if lb_group_names.contains(name)
                        && matches!(
                            payload_targets.get(name),
                            Some(Some((TargetKind::Group, _)))
                        )
                    {
                        Some(name.to_owned())
                    } else {
                        None
                    }
                }
                TargetKind::Group | TargetKind::Node => {
                    if target.profile_id.is_empty() || target.profile_id == profile {
                        if named_target_matches(
                            target,
                            &source_outbounds,
                            &payload_targets,
                            settings.udp,
                        )? {
                            Some(target.name.clone())
                        } else {
                            None
                        }
                    } else {
                        synthesized
                            .get(&target.profile_id)
                            .and_then(|sub| sub.namespaced_target(target))
                    }
                }
            };
            let Some(name) = resolved_name else {
                return Ok(reject_missing.then(|| "REJECT".into()));
            };
            if !name.contains(',') && name.trim() == name {
                return Ok(Some(name));
            }
            let alias = match aliases.entry(name.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.get().clone(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let hash = crate::file_hash::hex(Sha256::digest(name.as_bytes()));
                    let base = format!("peko-application-{}", &hash[..16]);
                    let mut alias = base.clone();
                    for index in 1.. {
                        if occupied.insert(alias.clone()) {
                            break;
                        }
                        alias = format!("{base}-{index}");
                    }
                    groups.push(yaml_serde::to_value(serde_json::json!({
                        "name": alias,
                        "type": "select",
                        "hidden": true,
                        "proxies": [name],
                    }))?);
                    entry.insert(alias.clone());
                    alias
                }
            };
            Ok(Some(alias))
        };

    for (position, rule) in ordered.iter().enumerate() {
        let target = &rule.target;
        let is_follow_active = target.kind == TargetKind::Follow
            || (target.kind == TargetKind::Profile && target.profile_id == profile);
        let destination = if is_follow_active {
            let needs_pass = default_outbound.is_some()
                || ordered[position + 1..].iter().any(|broader| {
                    let broader_follow = broader.target.kind == TargetKind::Follow
                        || (broader.target.kind == TargetKind::Profile
                            && broader.target.profile_id == profile);
                    !broader_follow && rule_overlaps_broader(rule, broader)
                });
            if needs_pass {
                "PASS".to_owned()
            } else {
                continue;
            }
        } else {
            match resolve_destination(target, rule.reject_missing)? {
                Some(dest) => dest,
                None => continue,
            }
        };
        let condition = compile_condition(rule, kind);
        // The ordinary selector's UDP capability follows its member in Meow.
        // Enforce the client preference directly in the managed rule table.
        if !matches!(destination.as_str(), "REJECT" | "PASS") && !settings.udp {
            routes.push(format!("AND,({condition},(NETWORK,UDP)),REJECT"));
        }
        routes.push(format!("AND,({condition}),{destination}"));
        if rule.reject_missing
            && !matches!(destination.as_str(), "REJECT" | "PASS")
            && matches!(
                target.kind,
                TargetKind::Node
                    | TargetKind::Group
                    | TargetKind::Profile
                    | TargetKind::LoadBalanceGroup
            )
        {
            // A lenient Meow build can drop a declared group or its single-member
            // alias. The managed matcher continues to this rule on a registry miss.
            routes.push(format!("AND,({condition}),REJECT"));
        }
    }

    if let Some(default_outbound) = default_outbound.as_ref()
        && let Some(destination) =
            resolve_destination(&default_outbound.target, default_outbound.reject_missing)?
    {
        if !matches!(destination.as_str(), "REJECT" | "PASS") && !settings.udp {
            routes.push(format!("AND,((IN-TYPE,{kind}),(NETWORK,UDP)),REJECT"));
        }
        routes.push(format!("IN-TYPE,{kind},{destination}"));
        if default_outbound.reject_missing
            && !matches!(destination.as_str(), "REJECT" | "PASS")
            && matches!(
                default_outbound.target.kind,
                TargetKind::Node
                    | TargetKind::Group
                    | TargetKind::Profile
                    | TargetKind::LoadBalanceGroup
            )
        {
            routes.push(format!("IN-TYPE,{kind},REJECT"));
        }
    }

    if routes.is_empty() {
        return unchanged(&config);
    }
    if !groups.is_empty() {
        // An explicit sequence takes precedence over a root merge in Meow.
        // Carry over inherited groups before making the sequence explicit.
        let explicit = config
            .keys()
            .find(|key| key.as_str() == Some("proxy-groups"))
            .cloned();
        let group_key = explicit.unwrap_or_else(|| {
            let key = Value::from("proxy-groups");
            let inherited = effective_value(&config, "proxy-groups")
                .cloned()
                .unwrap_or_else(|| Value::Sequence(Vec::new()));
            config.insert(key.clone(), inherited);
            key
        });
        config
            .get_mut(group_key)
            .and_then(Value::as_sequence_mut)
            .context("策略组配置无效")?
            .extend(groups);
    }
    config.insert(CONFIG_KEY.into(), yaml_serde::to_value(routes)?);
    emit(&config)
}

fn escape_regex_literal(text: &str) -> String {
    regex::escape(text).replace(',', r"\x{2c}")
}

fn compile_condition(rule: &Rule, kind: &str) -> String {
    match rule.match_mode {
        MatchMode::ExactPath => {
            let literal = escape_regex_literal(&rule.image_path);
            format!(r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?-i:\A{literal}\z))")
        }
        MatchMode::DirectoryImage => {
            let dir = rule
                .match_directory
                .as_deref()
                .expect("validated directory match requires match_directory");
            let name = escape_regex_literal(image_name(&rule.image_path));
            if dir.starts_with('/') {
                let dir_escaped = escape_regex_literal(dir);
                format!(
                    r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?-i)\A{dir_escaped}/(?:[^/]+/)*{name}\z)"
                )
            } else {
                let normalized = dir.replace('/', r"\");
                let dir_escaped = escape_regex_literal(&normalized);
                format!(
                    r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?i)\A{dir_escaped}\\(?:[^\\]+\\)*{name}\z)"
                )
            }
        }
        MatchMode::ProcessName => {
            let name = escape_regex_literal(image_name(&rule.image_path));
            if let Some(bundle) = process_name_bundle(&rule.image_path) {
                let bundle = escape_regex_literal(bundle);
                format!(
                    r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?i)\A(?:(?:.*[/\\])?{name}|(?:.*/)?{bundle}\.app/Contents/.+)\z)"
                )
            } else {
                format!(r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?i)\A(?:.*[/\\])?{name}\z)")
            }
        }
    }
}

fn directory_contains_path(dir: &str, candidate: &str) -> bool {
    if dir.starts_with('/') {
        candidate
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
    } else if is_windows_path(dir) && is_windows_path(candidate) {
        let dir = normalized_windows_path(dir);
        let candidate = normalized_windows_path(candidate);
        candidate
            .strip_prefix(&dir)
            .is_some_and(|rest| rest.starts_with('\\'))
    } else {
        false
    }
}

fn rule_overlaps_broader(narrow: &Rule, broad: &Rule) -> bool {
    match broad.match_mode {
        MatchMode::ExactPath => false,
        MatchMode::ProcessName => {
            let narrow_name = image_name(&narrow.image_path);
            let broad_name = image_name(&broad.image_path);
            if narrow_name.eq_ignore_ascii_case(broad_name) {
                return true;
            }
            let Some(broad_bundle) = process_name_bundle(&broad.image_path) else {
                return false;
            };
            macos_app_bundle_name(&narrow.image_path)
                .is_some_and(|narrow_bundle| narrow_bundle.eq_ignore_ascii_case(broad_bundle))
                || (narrow.match_mode == MatchMode::ProcessName
                    && !narrow.image_path.contains(['/', '\\'])
                    && strip_app_suffix(narrow_name)
                        .unwrap_or(narrow_name)
                        .eq_ignore_ascii_case(broad_bundle))
        }
        MatchMode::DirectoryImage => {
            let Some(broad_dir) = broad.match_directory.as_deref() else {
                return false;
            };
            let narrow_name = image_name(&narrow.image_path);
            let broad_name = image_name(&broad.image_path);
            let same_name = if is_windows_path(broad_dir) {
                narrow_name.eq_ignore_ascii_case(broad_name)
            } else {
                narrow_name == broad_name
            };
            if !same_name {
                return false;
            }
            match narrow.match_mode {
                MatchMode::ExactPath => directory_contains_path(broad_dir, &narrow.image_path),
                MatchMode::DirectoryImage => narrow
                    .match_directory
                    .as_deref()
                    .is_some_and(|narrow_dir| directory_contains_path(broad_dir, narrow_dir)),
                MatchMode::ProcessName => false,
            }
        }
    }
}

#[cfg(all(test, not(target_os = "android"), not(target_env = "ohos")))]
mod tests;
