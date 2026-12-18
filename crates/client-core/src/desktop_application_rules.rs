use crate::application_rules::{LIMIT, TargetKind, fingerprint, validate_target};
use crate::config::load_balance_groups::CrossSubLoadBalanceGroup;
use crate::config::multi_subscription::{self, SecondaryProfile};
use crate::config::{Settings, parse_profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use yaml_serde::{Mapping, Value};

pub use crate::application_rules::{DefaultOutbound, RouteMode, Target};

pub const APP_CUSTOM_RULE_LIMIT: usize = 64;
pub const APP_CUSTOM_RULE_KINDS: [&str; 9] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOSITE",
    "GEOIP",
    "DST-PORT",
];

pub fn supports_route_mode(kind: &TargetKind) -> bool {
    matches!(
        kind,
        TargetKind::Node | TargetKind::Group | TargetKind::LoadBalanceGroup
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCustomRule {
    pub kind: String,
    pub value: String,
    pub target: Target,
    #[serde(default = "reject_when_missing")]
    pub reject_missing: bool,
}

impl AppCustomRule {
    pub fn normalized_kind(&self) -> String {
        self.kind.trim().to_ascii_uppercase()
    }

    pub fn normalized_value(&self) -> &str {
        self.value.trim()
    }
}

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
    #[serde(default, skip_serializing_if = "RouteMode::is_default")]
    pub route_mode: RouteMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<AppCustomRule>,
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
            route_mode: RouteMode::default(),
            custom_rules: Vec::new(),
        }
    }
}

fn reject_when_missing() -> bool {
    true
}

fn validate_desktop_target(target: &Target) -> Result<()> {
    validate_target(target)?;
    ensure!(
        target.provider.is_empty(),
        "桌面应用规则只支持静态节点和已有策略组"
    );
    ensure!(
        target.kind != TargetKind::Node || !target.fingerprint.is_empty(),
        "请选择带有身份的静态节点"
    );
    Ok(())
}

pub fn validate_default_outbound(default_outbound: &DefaultOutbound) -> Result<()> {
    validate_desktop_target(&default_outbound.target)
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
        for custom in &rule.custom_rules {
            record(&custom.target);
        }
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
            let identity = (
                &group.name,
                &rule.target,
                rule.reject_missing,
                rule.route_mode,
            );
            if let Some(previous) = groups.insert(&group.id, identity) {
                ensure!(
                    previous == identity,
                    "同一规则组的名称、出口和失效策略必须一致"
                );
            }
        }
        validate_desktop_target(&rule.target)?;
        ensure!(
            rule.custom_rules.len() <= APP_CUSTOM_RULE_LIMIT,
            "每个应用最多设置 {APP_CUSTOM_RULE_LIMIT} 条例外规则"
        );
        for cr in &rule.custom_rules {
            let kind = cr.normalized_kind();
            ensure!(
                APP_CUSTOM_RULE_KINDS.contains(&kind.as_str()),
                "不支持的例外规则类型"
            );
            let val = cr.normalized_value();
            ensure!(
                !val.is_empty()
                    && val.len() <= 512
                    && !val.chars().any(char::is_control)
                    && !val.contains(','),
                "例外规则匹配内容无效"
            );
            crate::rule_manager::parts(&compile_custom_rule_line(cr, "DIRECT"))?;
            validate_desktop_target(&cr.target)?;
        }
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

    let base_rules: Vec<String> = effective_value(&config, "rules")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.as_str().map(ToOwned::to_owned))
        .collect();
    let base_sub_rules: BTreeMap<String, Vec<String>> = effective_value(&config, "sub-rules")
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            let name = k.as_str()?.to_owned();
            let items = v
                .as_sequence()?
                .iter()
                .filter_map(|entry| entry.as_str().map(ToOwned::to_owned))
                .collect();
            Some((name, items))
        })
        .collect();

    let source_config = parse_profile(source)?;
    let source_outbounds = outbounds(&source_config);
    let mut occupied: BTreeSet<String> = outbounds(&config)
        .keys()
        .map(|name| (*name).into())
        .collect();
    for key in ["proxy-providers", "rule-providers", "sub-rules"] {
        if let Some(map) = effective_value(&config, key).and_then(Value::as_mapping) {
            for field in map.keys().filter_map(Value::as_str) {
                occupied.insert(field.to_owned());
            }
        }
    }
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
    let mut app_proxies: Vec<Value> = Vec::new();
    let mut app_sub_rules: Vec<(String, Vec<String>)> = Vec::new();
    let mut rematch_entries_by_rules: BTreeMap<Vec<String>, String> = BTreeMap::new();
    let mut outbound_sub_map_cache: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut main_entry: Option<String> = None;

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

    let mut resolve_destination = |target: &Target,
                                   reject_missing: bool,
                                   occupied: &mut BTreeSet<String>|
     -> Result<(Option<String>, bool)> {
        let (resolved_name, missing) = match target.kind {
            TargetKind::Follow => return Ok((None, false)),
            TargetKind::Reject => return Ok((Some("REJECT".into()), false)),
            TargetKind::Direct => return Ok((Some("DIRECT".into()), false)),
            TargetKind::Profile => match synthesized.get(&target.profile_id) {
                Some(sub) => (Some(sub.entry_proxy.clone()), false),
                None => (None, true),
            },
            TargetKind::LoadBalanceGroup => {
                let name = target.name.as_str();
                if lb_group_names.contains(name)
                    && matches!(
                        payload_targets.get(name),
                        Some(Some((TargetKind::Group, _)))
                    )
                {
                    (Some(name.to_owned()), false)
                } else {
                    (None, true)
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
                        (Some(target.name.clone()), false)
                    } else {
                        (None, true)
                    }
                } else {
                    match synthesized
                        .get(&target.profile_id)
                        .and_then(|sub| sub.namespaced_target(target))
                    {
                        Some(namespaced) => (Some(namespaced), false),
                        None => (None, true),
                    }
                }
            }
        };
        let Some(name) = resolved_name else {
            return Ok((reject_missing.then(|| "REJECT".into()), missing));
        };
        if !name.contains(',') && name.trim() == name {
            return Ok((Some(name), false));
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
        Ok((Some(alias), false))
    };

    for (position, rule) in ordered.iter().enumerate() {
        let target = &rule.target;
        let is_follow_active = target.kind == TargetKind::Follow
            || (target.kind == TargetKind::Profile && target.profile_id == profile);
        let condition = compile_condition(rule, kind);

        if rule.custom_rules.is_empty() {
            let destination = if is_follow_active {
                let needs_pass = default_outbound.is_some()
                    || ordered[position + 1..].iter().any(|broader| {
                        let broader_follow = (broader.target.kind == TargetKind::Follow
                            || (broader.target.kind == TargetKind::Profile
                                && broader.target.profile_id == profile))
                            && broader.custom_rules.is_empty();
                        !broader_follow && rule_overlaps_broader(rule, broader)
                    });
                if needs_pass {
                    "PASS".to_owned()
                } else {
                    continue;
                }
            } else {
                match resolve_destination(target, rule.reject_missing, &mut occupied)?.0 {
                    Some(dest) => dest,
                    None => continue,
                }
            };
            if supports_route_mode(&target.kind)
                && rule.route_mode == RouteMode::FollowRules
                && !matches!(destination.as_str(), "REJECT" | "PASS" | "DIRECT")
            {
                let block_lines = build_follow_rules_block(
                    &destination,
                    &base_rules,
                    &base_sub_rules,
                    settings.udp,
                    &mut outbound_sub_map_cache,
                    &mut occupied,
                    &mut app_sub_rules,
                )?;
                let entry = ensure_app_rematch(
                    block_lines,
                    &mut rematch_entries_by_rules,
                    &mut occupied,
                    &mut app_sub_rules,
                    &mut app_proxies,
                )?;
                routes.push(format!("AND,({condition}),{entry}"));
                if rule.reject_missing {
                    routes.push(format!("AND,({condition}),REJECT"));
                }
            } else {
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
            continue;
        }

        // Case B: per-app exception rules precede the app's fallback policy inside a synthesized rematch block.
        let mut block_lines = Vec::with_capacity(rule.custom_rules.len() + base_rules.len() + 2);
        for cr in &rule.custom_rules {
            let cr_follow = cr.target.kind == TargetKind::Follow
                || (cr.target.kind == TargetKind::Profile && cr.target.profile_id == profile);
            if cr_follow {
                let entry = ensure_main_entry(
                    &mut main_entry,
                    &base_rules,
                    &mut occupied,
                    &mut app_sub_rules,
                    &mut app_proxies,
                )?;
                block_lines.push(compile_custom_rule_line(cr, &entry));
            } else if let Some(dest) =
                resolve_destination(&cr.target, cr.reject_missing, &mut occupied)?.0
            {
                if !settings.udp
                    && supports_route_mode(&cr.target.kind)
                    && !matches!(dest.as_str(), "REJECT" | "DIRECT" | "PASS")
                {
                    block_lines.push(custom_rule_udp_guard_line(cr));
                }
                block_lines.push(compile_custom_rule_line(cr, &dest));
            }
        }

        if is_follow_active {
            block_lines.extend(base_rules.iter().cloned());
        } else {
            let (resolved, missing) =
                resolve_destination(target, rule.reject_missing, &mut occupied)?;
            if missing {
                if rule.reject_missing {
                    block_lines.push("MATCH,REJECT".to_owned());
                } else {
                    block_lines.extend(base_rules.iter().cloned());
                }
            } else if let Some(dest) = resolved {
                match target.kind {
                    TargetKind::Direct => block_lines.push("MATCH,DIRECT".to_owned()),
                    TargetKind::Reject => block_lines.push("MATCH,REJECT".to_owned()),
                    TargetKind::Profile => block_lines.push(format!("MATCH,{dest}")),
                    TargetKind::Node | TargetKind::Group | TargetKind::LoadBalanceGroup => {
                        if rule.route_mode == RouteMode::FollowRules
                            && !matches!(dest.as_str(), "REJECT" | "PASS" | "DIRECT")
                        {
                            let tail = build_follow_rules_block(
                                &dest,
                                &base_rules,
                                &base_sub_rules,
                                settings.udp,
                                &mut outbound_sub_map_cache,
                                &mut occupied,
                                &mut app_sub_rules,
                            )?;
                            block_lines.extend(tail);
                        } else {
                            if !settings.udp
                                && !matches!(dest.as_str(), "REJECT" | "PASS" | "DIRECT")
                            {
                                block_lines.push("NETWORK,UDP,REJECT".to_owned());
                            }
                            block_lines.push(format!("MATCH,{dest}"));
                        }
                    }
                    TargetKind::Follow => unreachable!("is_follow_active already handled"),
                }
            }
        }
        if block_lines.is_empty() {
            block_lines.push("MATCH,DIRECT".to_owned());
        }

        let entry = ensure_app_rematch(
            block_lines,
            &mut rematch_entries_by_rules,
            &mut occupied,
            &mut app_sub_rules,
            &mut app_proxies,
        )?;
        routes.push(format!("AND,({condition}),{entry}"));
        if rule.reject_missing {
            routes.push(format!("AND,({condition}),REJECT"));
        }
    }

    if let Some(default_outbound) = default_outbound.as_ref()
        && let Some(destination) = resolve_destination(
            &default_outbound.target,
            default_outbound.reject_missing,
            &mut occupied,
        )?
        .0
    {
        if supports_route_mode(&default_outbound.target.kind)
            && default_outbound.route_mode == RouteMode::FollowRules
            && !matches!(destination.as_str(), "REJECT" | "PASS" | "DIRECT")
        {
            let block_lines = build_follow_rules_block(
                &destination,
                &base_rules,
                &base_sub_rules,
                settings.udp,
                &mut outbound_sub_map_cache,
                &mut occupied,
                &mut app_sub_rules,
            )?;
            let entry = ensure_app_rematch(
                block_lines,
                &mut rematch_entries_by_rules,
                &mut occupied,
                &mut app_sub_rules,
                &mut app_proxies,
            )?;
            routes.push(format!("IN-TYPE,{kind},{entry}"));
            if default_outbound.reject_missing {
                routes.push(format!("IN-TYPE,{kind},REJECT"));
            }
        } else {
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
    }

    if routes.is_empty() {
        return unchanged(&config);
    }
    if !app_proxies.is_empty() {
        if effective_value(&config, "proxy-groups").is_some() {
            for item in ensure_explicit_sequence(&mut config, "proxy-groups")? {
                let Some(group_map) = item.as_mapping_mut() else {
                    continue;
                };
                let is_relay = effective_value(group_map, "type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("relay"));
                let include_all = effective_value(group_map, "include-all")
                    .and_then(Value::as_bool)
                    == Some(true);
                let include_all_proxies = effective_value(group_map, "include-all-proxies")
                    .and_then(Value::as_bool)
                    == Some(true);
                if include_all_proxies || (!is_relay && include_all) {
                    let existing = effective_value(group_map, "exclude-filter")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let next_filter = match existing {
                        None => "^peko-app-".to_owned(),
                        Some(ref cur)
                            if cur == "^peko-app-"
                                || cur.starts_with("^peko-app-|")
                                || cur.contains("|^peko-app-") =>
                        {
                            continue;
                        }
                        Some(cur) => format!("(?:{cur})|^peko-app-"),
                    };
                    group_map.insert(Value::from("exclude-filter"), Value::from(next_filter));
                }
            }
        }
        ensure_explicit_sequence(&mut config, "proxies")?.extend(app_proxies);
    }
    if !groups.is_empty() {
        // An explicit sequence takes precedence over a root merge in Meow.
        // Carry over inherited groups before making the sequence explicit.
        ensure_explicit_sequence(&mut config, "proxy-groups")?.extend(groups);
    }
    if !app_sub_rules.is_empty() {
        let sub_rules = ensure_explicit_mapping(&mut config, "sub-rules")?;
        for (name, block_lines) in app_sub_rules {
            let seq = block_lines.into_iter().map(Value::from).collect();
            sub_rules.insert(Value::from(name), Value::Sequence(seq));
        }
    }
    config.insert(CONFIG_KEY.into(), yaml_serde::to_value(routes)?);
    emit(&config)
}

fn ensure_explicit_sequence<'a>(config: &'a mut Mapping, key: &str) -> Result<&'a mut Vec<Value>> {
    let explicit = config
        .keys()
        .find(|existing| existing.as_str() == Some(key))
        .cloned();
    let target_key = match explicit {
        Some(existing) => {
            if config.get(&existing).is_some_and(Value::is_null) {
                config.insert(existing.clone(), Value::Sequence(Vec::new()));
            }
            existing
        }
        None => {
            let new_key = Value::from(key);
            let inherited = effective_value(config, key)
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or_else(|| Value::Sequence(Vec::new()));
            config.insert(new_key.clone(), inherited);
            new_key
        }
    };
    config
        .get_mut(&target_key)
        .and_then(Value::as_sequence_mut)
        .with_context(|| format!("配置字段 `{key}` 格式无效"))
}

fn ensure_explicit_mapping<'a>(config: &'a mut Mapping, key: &str) -> Result<&'a mut Mapping> {
    let explicit = config
        .keys()
        .find(|existing| existing.as_str() == Some(key))
        .cloned();
    let target_key = match explicit {
        Some(existing) => {
            if config.get(&existing).is_some_and(Value::is_null) {
                config.insert(existing.clone(), Value::Mapping(Mapping::new()));
            }
            existing
        }
        None => {
            let new_key = Value::from(key);
            let inherited = effective_value(config, key)
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or_else(|| Value::Mapping(Mapping::new()));
            config.insert(new_key.clone(), inherited);
            new_key
        }
    };
    config
        .get_mut(&target_key)
        .and_then(Value::as_mapping_mut)
        .with_context(|| format!("配置字段 `{key}` 格式无效"))
}

fn build_rematch_proxy(name: &str, target_sub_rule: &str) -> Result<Value> {
    let mut entry = Mapping::new();
    entry.insert(Value::from("name"), Value::from(name));
    entry.insert(Value::from("type"), Value::from("rematch"));
    entry.insert(Value::from("target-sub-rule"), Value::from(target_sub_rule));
    entry.insert(Value::from("reject-missing"), Value::from(true));
    Ok(Value::Mapping(entry))
}

fn ensure_main_entry(
    main_entry: &mut Option<String>,
    base_rules: &[String],
    occupied: &mut BTreeSet<String>,
    app_sub_rules: &mut Vec<(String, Vec<String>)>,
    app_proxies: &mut Vec<Value>,
) -> Result<String> {
    if let Some(existing) = main_entry {
        return Ok(existing.clone());
    }
    let mut entry_name = "peko-app-main-entry".to_owned();
    let mut rules_name = "peko-app-main-rules".to_owned();
    if occupied.contains(&entry_name) || occupied.contains(&rules_name) {
        for index in 1usize.. {
            let candidate_entry = format!("peko-app-main-{index}-entry");
            let candidate_rules = format!("peko-app-main-{index}-rules");
            if !occupied.contains(&candidate_entry) && !occupied.contains(&candidate_rules) {
                entry_name = candidate_entry;
                rules_name = candidate_rules;
                break;
            }
        }
    }
    occupied.insert(entry_name.clone());
    occupied.insert(rules_name.clone());
    app_sub_rules.push((rules_name.clone(), base_rules.to_vec()));
    app_proxies.push(build_rematch_proxy(&entry_name, &rules_name)?);
    *main_entry = Some(entry_name.clone());
    Ok(entry_name)
}

fn ensure_app_rematch(
    block_lines: Vec<String>,
    rematch_entries_by_rules: &mut BTreeMap<Vec<String>, String>,
    occupied: &mut BTreeSet<String>,
    app_sub_rules: &mut Vec<(String, Vec<String>)>,
    app_proxies: &mut Vec<Value>,
) -> Result<String> {
    if let Some(existing) = rematch_entries_by_rules.get(&block_lines) {
        return Ok(existing.clone());
    }
    let hash = crate::file_hash::hex(Sha256::digest(serde_json::to_vec(&block_lines)?));
    let base = format!("peko-app-{}", &hash[..16]);
    let mut stem = base.clone();
    let mut index = 1usize;
    while occupied.contains(&format!("{stem}-entry")) || occupied.contains(&format!("{stem}-rules"))
    {
        stem = format!("{base}-{index}");
        index += 1;
    }
    let entry_name = format!("{stem}-entry");
    let rules_name = format!("{stem}-rules");
    occupied.insert(entry_name.clone());
    occupied.insert(rules_name.clone());
    app_sub_rules.push((rules_name.clone(), block_lines.clone()));
    app_proxies.push(build_rematch_proxy(&entry_name, &rules_name)?);
    rematch_entries_by_rules.insert(block_lines, entry_name.clone());
    Ok(entry_name)
}

fn compile_custom_rule_line(cr: &AppCustomRule, resolved_target: &str) -> String {
    let kind = cr.normalized_kind();
    let val = cr.normalized_value();
    if matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP") {
        format!("{kind},{val},{resolved_target},no-resolve")
    } else {
        format!("{kind},{val},{resolved_target}")
    }
}

fn custom_rule_udp_guard_line(cr: &AppCustomRule) -> String {
    let kind = cr.normalized_kind();
    let val = cr.normalized_value();
    if matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP") {
        format!("AND,((NETWORK,UDP),({kind},{val},no-resolve)),REJECT")
    } else {
        format!("AND,((NETWORK,UDP),({kind},{val})),REJECT")
    }
}

fn split_top_level_commas(rule: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, ch) in rule.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&rule[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&rule[start..]);
    parts
}

fn canonical_rule_kind(head: &str) -> String {
    match head.trim() {
        "Domain" => "DOMAIN".into(),
        "DomainSuffix" => "DOMAIN-SUFFIX".into(),
        "DomainKeyword" => "DOMAIN-KEYWORD".into(),
        "DomainRegex" => "DOMAIN-REGEX".into(),
        "DomainWildcard" => "DOMAIN-WILDCARD".into(),
        "GeoIP" => "GEOIP".into(),
        "GeoSite" => "GEOSITE".into(),
        "IPCIDR" => "IP-CIDR".into(),
        "IPCIDR6" => "IP-CIDR6".into(),
        "SrcIPCIDR" => "SRC-IP-CIDR".into(),
        "SrcPort" => "SRC-PORT".into(),
        "DstPort" => "DST-PORT".into(),
        "ProcessName" => "PROCESS-NAME".into(),
        "ProcessPath" => "PROCESS-PATH".into(),
        "ProcessNameRegex" => "PROCESS-NAME-REGEX".into(),
        "ProcessPathRegex" => "PROCESS-PATH-REGEX".into(),
        "RuleSet" => "RULE-SET".into(),
        "Match" => "MATCH".into(),
        "SubRule" => "SUB-RULE".into(),
        other => other.to_ascii_uppercase(),
    }
}

fn has_match_rule(rules: &[String]) -> bool {
    rules.iter().any(|rule| {
        rule.split_once(',')
            .is_some_and(|(kind, _)| matches!(kind.trim(), "MATCH" | "Match"))
    })
}

fn sub_rule_block_name(rule: &str) -> Option<&str> {
    let trimmed = rule.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (head, _) = trimmed.split_once(',')?;
    if canonical_rule_kind(head) != "SUB-RULE" {
        return None;
    }
    let parts = split_top_level_commas(trimmed);
    if parts.len() == 2 {
        Some(parts[1].trim()).filter(|s| !s.is_empty())
    } else if parts.len() >= 3 {
        Some(parts[2].trim()).filter(|s| !s.is_empty())
    } else {
        None
    }
}

fn collect_referenced_sub_rules(
    base_rules: &[String],
    base_sub_rules: &BTreeMap<String, Vec<String>>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    if base_sub_rules.is_empty() {
        return visited;
    }
    let mut queue: Vec<String> = base_rules
        .iter()
        .filter_map(|r| sub_rule_block_name(r).map(ToOwned::to_owned))
        .filter(|name| base_sub_rules.contains_key(name))
        .collect();
    while let Some(name) = queue.pop() {
        if !visited.insert(name.clone()) {
            continue;
        }
        if let Some(lines) = base_sub_rules.get(&name) {
            for line in lines {
                if let Some(nested) = sub_rule_block_name(line)
                    && base_sub_rules.contains_key(nested)
                    && !visited.contains(nested)
                {
                    queue.push(nested.to_owned());
                }
            }
        }
    }
    visited
}

fn rewrite_rule_for_app_outbound(
    rule: &str,
    outbound: &str,
    sub_rule_map: &BTreeMap<String, String>,
    udp: bool,
) -> Vec<String> {
    let trimmed = rule.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return vec![rule.to_owned()];
    }
    let Some((head, rest)) = trimmed.split_once(',') else {
        return vec![rule.to_owned()];
    };
    let kind = canonical_rule_kind(head);
    match kind.as_str() {
        "MATCH" => {
            let parts = split_top_level_commas(trimmed);
            if parts.len() < 2 {
                return vec![rule.to_owned()];
            }
            if multi_subscription::is_builtin_target(parts[1].trim()) {
                return vec![rule.to_owned()];
            }
            let mut out = Vec::with_capacity(2);
            if !udp {
                out.push("NETWORK,UDP,REJECT".to_owned());
            }
            let mut rewritten: Vec<String> = parts.into_iter().map(ToOwned::to_owned).collect();
            rewritten[1] = outbound.to_owned();
            out.push(rewritten.join(","));
            out
        }
        "SUB-RULE" => {
            let parts = split_top_level_commas(trimmed);
            let mut rewritten: Vec<String> = parts.into_iter().map(ToOwned::to_owned).collect();
            if rewritten.len() == 2 {
                let block = rewritten[1].trim();
                if let Some(mapped) = sub_rule_map.get(block) {
                    rewritten[1] = mapped.clone();
                }
            } else if rewritten.len() >= 3 {
                let block = rewritten[2].trim();
                if let Some(mapped) = sub_rule_map.get(block) {
                    rewritten[2] = mapped.clone();
                }
                if rewritten.len() >= 4 {
                    let fallback = rewritten[3].trim();
                    if !fallback.is_empty() && !multi_subscription::is_builtin_target(fallback) {
                        rewritten[3] = outbound.to_owned();
                    }
                }
            }
            vec![rewritten.join(",")]
        }
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            let Some((pattern, adapter)) = rest.rsplit_once(',') else {
                return vec![rule.to_owned()];
            };
            if multi_subscription::is_builtin_target(adapter.trim()) {
                return vec![rule.to_owned()];
            }
            let head_trimmed = head.trim();
            let pattern_trimmed = pattern.trim();
            let mut out = Vec::with_capacity(2);
            if !udp {
                out.push(format!(
                    "AND,((NETWORK,UDP),({head_trimmed},{pattern_trimmed})),REJECT"
                ));
            }
            out.push(format!("{head_trimmed},{pattern_trimmed},{outbound}"));
            out
        }
        "AND" | "OR" | "NOT" => {
            let parts = split_top_level_commas(trimmed);
            if parts.len() < 3 {
                return vec![rule.to_owned()];
            }
            let adapter_idx = parts.len() - 1;
            if multi_subscription::is_builtin_target(parts[adapter_idx].trim()) {
                return vec![rule.to_owned()];
            }
            let mut out = Vec::with_capacity(2);
            if !udp {
                out.push(format!(
                    "AND,((NETWORK,UDP),({},{})),REJECT",
                    parts[0].trim(),
                    parts[1].trim()
                ));
            }
            let mut rewritten: Vec<String> = parts.into_iter().map(ToOwned::to_owned).collect();
            rewritten[adapter_idx] = outbound.to_owned();
            out.push(rewritten.join(","));
            out
        }
        _ => {
            let parts = split_top_level_commas(trimmed);
            if parts.len() < 3 {
                return vec![rule.to_owned()];
            }
            if multi_subscription::is_builtin_target(parts[2].trim()) {
                return vec![rule.to_owned()];
            }
            let mut out = Vec::with_capacity(2);
            if !udp {
                let mut cond_parts = Vec::with_capacity(parts.len() - 1);
                cond_parts.push(parts[0].trim());
                cond_parts.push(parts[1].trim());
                for extra in &parts[3..] {
                    let extra = extra.trim();
                    if !extra.is_empty() {
                        cond_parts.push(extra);
                    }
                }
                out.push(format!(
                    "AND,((NETWORK,UDP),({})),REJECT",
                    cond_parts.join(",")
                ));
            }
            let mut rewritten: Vec<String> = parts.into_iter().map(ToOwned::to_owned).collect();
            rewritten[2] = outbound.to_owned();
            out.push(rewritten.join(","));
            out
        }
    }
}

fn build_follow_rules_block(
    outbound: &str,
    base_rules: &[String],
    base_sub_rules: &BTreeMap<String, Vec<String>>,
    udp: bool,
    outbound_sub_map_cache: &mut BTreeMap<String, BTreeMap<String, String>>,
    occupied: &mut BTreeSet<String>,
    app_sub_rules: &mut Vec<(String, Vec<String>)>,
) -> Result<Vec<String>> {
    let referenced_blocks = collect_referenced_sub_rules(base_rules, base_sub_rules);
    let sub_map = if referenced_blocks.is_empty() {
        BTreeMap::new()
    } else if let Some(cached) = outbound_sub_map_cache.get(outbound) {
        cached.clone()
    } else {
        let hash = crate::file_hash::hex(Sha256::digest(outbound.as_bytes()));
        let prefix = format!("peko-app-sub-{}", &hash[..12]);
        let mut map = BTreeMap::new();
        for orig in &referenced_blocks {
            let base_name = format!("{prefix}-{orig}");
            let mut mapped = base_name.clone();
            let mut index = 1usize;
            while !occupied.insert(mapped.clone()) {
                mapped = format!("{base_name}-{index}");
                index += 1;
            }
            map.insert(orig.clone(), mapped);
        }
        for orig in &referenced_blocks {
            if let Some(lines) = base_sub_rules.get(orig) {
                let mut rewritten_block = Vec::with_capacity(lines.len());
                for line in lines {
                    rewritten_block
                        .extend(rewrite_rule_for_app_outbound(line, outbound, &map, udp));
                }
                let mapped_name = map[orig].clone();
                app_sub_rules.push((mapped_name, rewritten_block));
            }
        }
        outbound_sub_map_cache.insert(outbound.to_owned(), map.clone());
        map
    };

    let mut rewritten = Vec::with_capacity(base_rules.len() + 2);
    for rule in base_rules {
        rewritten.extend(rewrite_rule_for_app_outbound(rule, outbound, &sub_map, udp));
    }
    if !has_match_rule(&rewritten) {
        if !udp {
            rewritten.push("NETWORK,UDP,REJECT".to_owned());
        }
        rewritten.push(format!("MATCH,{outbound}"));
    }
    Ok(rewritten)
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
