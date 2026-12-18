use crate::config::load_balance_groups::CrossSubLoadBalanceGroup;
use crate::config::multi_subscription::{self, SecondaryProfile};
use crate::config::{Settings, parse_profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use yaml_serde::{Mapping, Value};

pub const LIMIT: usize = 256;
pub mod groups;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    #[default]
    Follow,
    Direct,
    Reject,
    Group,
    Node,
    Profile,
    LoadBalanceGroup,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    pub kind: TargetKind,
    pub name: String,
    pub provider: String,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_id: String,
}

impl Target {
    pub fn matches(&self, candidate: &Self) -> bool {
        if self.kind != candidate.kind {
            return false;
        }
        match self.kind {
            TargetKind::Profile => self.profile_id == candidate.profile_id,
            _ => {
                self.name == candidate.name
                    && self.provider == candidate.provider
                    && self.profile_id == candidate.profile_id
                    && (self.fingerprint.is_empty() || self.fingerprint == candidate.fingerprint)
            }
        }
    }

    pub fn label(&self) -> String {
        self.label_with_profile(None)
    }

    pub fn label_with_profile(&self, profile_name: Option<&str>) -> String {
        let sub_prefix = profile_name
            .filter(|name| !name.is_empty())
            .or_else(|| (!self.profile_id.is_empty()).then_some(self.profile_id.as_str()));
        match self.kind {
            TargetKind::Follow => "跟随配置".into(),
            TargetKind::Direct => "直连".into(),
            TargetKind::Reject => "拦截".into(),
            TargetKind::Profile => {
                let display = profile_name
                    .filter(|name| !name.is_empty())
                    .or_else(|| (!self.name.is_empty()).then_some(self.name.as_str()))
                    .unwrap_or(self.profile_id.as_str());
                format!("订阅 · {display}")
            }
            TargetKind::LoadBalanceGroup => format!("负载均衡 · {}", self.name),
            TargetKind::Group => match sub_prefix {
                Some(sub) => format!("{sub} · 策略组 · {}", self.name),
                None => format!("策略组 · {}", self.name),
            },
            TargetKind::Node if self.provider.is_empty() => match sub_prefix {
                Some(sub) => format!("{sub} · 节点 · {}", self.name),
                None => format!("节点 · {}", self.name),
            },
            TargetKind::Node => match sub_prefix {
                Some(sub) => format!("{sub} · 节点 · {} · {}", self.name, self.provider),
                None => format!("节点 · {} · {}", self.name, self.provider),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub package: String,
    pub target: Target,
    #[serde(default)]
    pub reject_missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<groups::Label>,
}

fn reject_when_missing() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    /// Keep subscription/override DIRECT & REJECT rules; rewrite proxy targets to this outbound.
    #[default]
    FollowRules,
    /// Short-circuit rules and send all traffic directly to this outbound.
    ForceOutbound,
}

impl RouteMode {
    pub const ALL: [Self; 2] = [Self::FollowRules, Self::ForceOutbound];

    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }

    pub const fn index(self) -> usize {
        match self {
            Self::FollowRules => 0,
            Self::ForceOutbound => 1,
        }
    }

    pub fn is_default(&self) -> bool {
        *self == Self::FollowRules
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultOutbound {
    pub target: Target,
    #[serde(default = "reject_when_missing")]
    pub reject_missing: bool,
    #[serde(default, skip_serializing_if = "RouteMode::is_default")]
    pub route_mode: RouteMode,
}

impl Default for DefaultOutbound {
    fn default() -> Self {
        Self {
            target: Target::default(),
            reject_missing: true,
            route_mode: RouteMode::FollowRules,
        }
    }
}

impl DefaultOutbound {
    pub fn is_default(&self) -> bool {
        self.target.kind == TargetKind::Follow
            && self.reject_missing
            && self.route_mode.is_default()
    }

    pub fn is_follow(&self) -> bool {
        self.target.kind == TargetKind::Follow
    }
}

pub fn validate_default_outbound(default_outbound: &DefaultOutbound) -> Result<()> {
    validate_target(&default_outbound.target)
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

pub fn validate(rules: &[Rule]) -> Result<()> {
    ensure!(rules.len() <= LIMIT, "应用规则最多 {LIMIT} 条");
    let mut packages = BTreeSet::new();
    let mut groups = std::collections::BTreeMap::new();
    let mut group_names = std::collections::BTreeMap::new();
    for rule in rules {
        ensure!(
            !rule.package.is_empty()
                && rule.package.len() <= 255
                && rule.package.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                }),
            "应用包名无效"
        );
        ensure!(packages.insert(&rule.package), "同一应用只能有一条应用规则");
        if let Some(group) = &rule.group {
            groups::validate_label(group)?;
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
    }
    Ok(())
}

pub(crate) fn validate_target(target: &Target) -> Result<()> {
    ensure!(
        target.name.len() <= 512
            && target.provider.len() <= 512
            && target.profile_id.len() <= 128
            && !target.name.chars().any(char::is_control)
            && !target.provider.chars().any(char::is_control)
            && !target.profile_id.chars().any(char::is_control),
        "应用规则目标无效"
    );
    match target.kind {
        TargetKind::Follow | TargetKind::Direct | TargetKind::Reject => {}
        TargetKind::Profile => {
            ensure!(!target.profile_id.is_empty(), "请选择目标订阅");
        }
        TargetKind::LoadBalanceGroup => {
            ensure!(!target.name.is_empty(), "请选择负载均衡组");
            ensure!(target.profile_id.is_empty(), "负载均衡组属于当前订阅");
        }
        TargetKind::Group | TargetKind::Node => {
            ensure!(!target.name.is_empty(), "请选择策略组或节点");
        }
    }
    ensure!(
        target.fingerprint.is_empty()
            || (target.fingerprint.len() == 64
                && target
                    .fingerprint
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())),
        "节点身份无效"
    );
    Ok(())
}

pub(crate) fn fingerprint(value: &Value) -> Result<String> {
    let mut value = serde_json::to_value(value)?;
    if let Some(map) = value.as_object_mut() {
        map.remove("name");
    }
    Ok(crate::file_hash::hex(Sha256::digest(serde_json::to_vec(
        &value,
    )?)))
}

fn selectable_name(name: &str) -> bool {
    !name.trim().is_empty() && !multi_subscription::is_builtin_target(name)
}

pub fn targets(raw: &str) -> Result<Vec<Target>> {
    targets_with_context(raw, &[], &[])
}

pub fn targets_with_context(
    raw: &str,
    lb_groups: &[CrossSubLoadBalanceGroup],
    secondary_profiles: &[SecondaryProfile<'_>],
) -> Result<Vec<Target>> {
    let map = parse_profile(raw)?;
    let mut result = targets_from_profile(&map)?;
    for group in lb_groups {
        let name = group.name.trim();
        if selectable_name(name) {
            let target = Target {
                kind: TargetKind::LoadBalanceGroup,
                name: name.into(),
                ..Default::default()
            };
            if validate_target(&target).is_ok() {
                result.push(target);
            }
        }
    }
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
            result.push(profile_target);
        }
        if let Ok(sec_map) = parse_profile(sec.raw) {
            let _ = push_profile_outbounds(&sec_map, sec.id, &mut result);
        }
    }
    Ok(result)
}

fn push_profile_outbounds(map: &Mapping, profile_id: &str, result: &mut Vec<Target>) -> Result<()> {
    for (key, kind) in [
        ("proxy-groups", TargetKind::Group),
        ("proxies", TargetKind::Node),
    ] {
        for item in map
            .get(Value::from(key))
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                let target = Target {
                    kind: kind.clone(),
                    name: name.into(),
                    fingerprint: if kind == TargetKind::Node {
                        fingerprint(item)?
                    } else {
                        String::new()
                    },
                    profile_id: profile_id.into(),
                    ..Default::default()
                };
                if profile_id.is_empty()
                    || (selectable_name(name) && validate_target(&target).is_ok())
                {
                    result.push(target);
                }
            }
        }
    }
    Ok(())
}

fn targets_from_profile(map: &Mapping) -> Result<Vec<Target>> {
    let mut result = vec![
        Target::default(),
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
    ];
    push_profile_outbounds(map, "", &mut result)?;
    Ok(result)
}

pub fn target_present(raw: &str, target: &Target) -> Result<bool> {
    let map = parse_profile(raw)?;
    let candidates = targets_from_profile(&map)?;
    Ok(target_in_profile(&map, &candidates, target))
}

fn target_in_profile(map: &Mapping, candidates: &[Target], target: &Target) -> bool {
    if !target.provider.is_empty() {
        return map
            .get(Value::from("proxy-providers"))
            .and_then(|providers| providers.get(&target.provider))
            .is_some();
    }
    candidates.iter().any(|candidate| target.matches(candidate))
}

fn proxy_group_exists(map: &Mapping, name: &str) -> bool {
    map.get(Value::from("proxy-groups"))
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .any(|group| group.get("name").and_then(Value::as_str) == Some(name))
}

fn ensure_hidden_selector(
    config: &mut Mapping,
    generated: &mut BTreeSet<String>,
    target: &Target,
    reject_missing: bool,
    udp: bool,
    member_name: &str,
    provider: &str,
) -> Result<String> {
    let name = format!(
        "peko-application-{}",
        &crate::file_hash::hex(Sha256::digest(serde_json::to_vec(&(
            target,
            reject_missing,
        ))?))[..16]
    );
    let groups = config
        .entry(Value::from("proxy-groups"))
        .or_insert_with(|| Value::Sequence(Vec::new()))
        .as_sequence_mut()
        .context("策略组配置无效")?;
    if generated.contains(&name) {
        return Ok(name);
    }
    ensure!(
        !groups
            .iter()
            .any(|group| group.get("name").and_then(Value::as_str) == Some(name.as_str())),
        "应用内部策略组名称冲突"
    );
    let mut selector = serde_json::json!({
        "name": name, "type": "select", "hidden": true,
        "disable-udp": !udp,
        "empty-fallback": if reject_missing { "REJECT" } else { "PASS" }
    });
    if provider.is_empty() {
        selector["proxies"] = serde_json::json!([member_name]);
    } else {
        selector["use"] = serde_json::json!([provider]);
        selector["filter"] = serde_json::json!(format!("^{}$", regex::escape(member_name)));
    }
    groups.push(yaml_serde::to_value(selector)?);
    generated.insert(name.clone());
    Ok(name)
}

pub fn runtime(
    source: &str,
    raw: &str,
    settings: &Settings,
    profile: &str,
    supported: bool,
) -> Result<String> {
    let lb_groups = settings
        .load_balance_groups
        .get(profile)
        .map_or(&[][..], Vec::as_slice);
    runtime_with_context(source, raw, settings, profile, supported, lb_groups, &[])
}

pub fn runtime_with_context(
    source: &str,
    raw: &str,
    settings: &Settings,
    profile: &str,
    supported: bool,
    lb_groups: &[CrossSubLoadBalanceGroup],
    secondary_profiles: &[SecondaryProfile<'_>],
) -> Result<String> {
    let rules = settings
        .application_rules
        .get(profile)
        .map_or(&[][..], |rules| rules.as_slice());
    let default_outbound = settings
        .application_default_outbound
        .get(profile)
        .filter(|d| {
            !d.is_follow()
                && !(d.target.kind == TargetKind::Profile && d.target.profile_id == profile)
        });
    if (rules.is_empty() && default_outbound.is_none())
        || !supported
        || settings.claude_protection.is_some()
        || settings.run_mode != "rule"
    {
        return Ok(raw.into());
    }
    validate(rules)?;
    if let Some(default_outbound) = default_outbound {
        validate_default_outbound(default_outbound)?;
    }
    let managed = raw.starts_with(crate::config::rule_sets::MANAGED_HEADER);
    let source_map = crate::config::parse_profile_yaml(source, managed)?;
    let source_candidates = targets_from_profile(&source_map)?;
    let mut config_map = crate::config::parse_profile_yaml(raw, managed)?;

    let referenced = referenced_secondary_profiles(rules, default_outbound, profile);
    let mut occupied = BTreeSet::new();
    let synthesized = multi_subscription::synthesize(
        &mut config_map,
        &referenced,
        secondary_profiles,
        &mut occupied,
    )?;
    let lb_group_names: BTreeSet<&str> = lb_groups
        .iter()
        .map(|group| group.name.trim())
        .filter(|name| selectable_name(name))
        .collect();

    let mut routes = Vec::new();
    let mut predicates = Vec::new();
    let mut generated = BTreeSet::new();

    let mut resolve_target =
        |config: &mut Mapping, target: &Target, reject_missing: bool| -> Result<(String, bool)> {
            match target.kind {
                TargetKind::Follow => Ok((String::new(), false)),
                TargetKind::Direct => Ok(("DIRECT".into(), false)),
                TargetKind::Reject => Ok(("REJECT".into(), false)),
                TargetKind::Profile => match synthesized.get(&target.profile_id) {
                    Some(sub) => Ok((sub.entry_proxy.clone(), false)),
                    None => Ok((
                        if reject_missing {
                            "REJECT".into()
                        } else {
                            String::new()
                        },
                        true,
                    )),
                },
                TargetKind::LoadBalanceGroup => {
                    let name = target.name.as_str();
                    if lb_group_names.contains(name) && proxy_group_exists(config, name) {
                        let selector = ensure_hidden_selector(
                            config,
                            &mut generated,
                            target,
                            reject_missing,
                            settings.udp,
                            name,
                            "",
                        )?;
                        Ok((selector, false))
                    } else {
                        Ok((
                            if reject_missing {
                                "REJECT".into()
                            } else {
                                String::new()
                            },
                            true,
                        ))
                    }
                }
                TargetKind::Node | TargetKind::Group => {
                    if target.profile_id.is_empty() || target.profile_id == profile {
                        let local_target = if target.profile_id.is_empty() {
                            std::borrow::Cow::Borrowed(target)
                        } else {
                            let mut cloned = target.clone();
                            cloned.profile_id.clear();
                            std::borrow::Cow::Owned(cloned)
                        };
                        if target_in_profile(&source_map, &source_candidates, &local_target) {
                            let selector = ensure_hidden_selector(
                                config,
                                &mut generated,
                                target,
                                reject_missing,
                                settings.udp,
                                &target.name,
                                &target.provider,
                            )?;
                            Ok((selector, false))
                        } else {
                            Ok((
                                if reject_missing {
                                    "REJECT".into()
                                } else {
                                    String::new()
                                },
                                true,
                            ))
                        }
                    } else if let Some(namespaced) = synthesized
                        .get(&target.profile_id)
                        .and_then(|sub| sub.namespaced_target(target))
                    {
                        let selector = ensure_hidden_selector(
                            config,
                            &mut generated,
                            target,
                            reject_missing,
                            settings.udp,
                            &namespaced,
                            "",
                        )?;
                        Ok((selector, false))
                    } else {
                        Ok((
                            if reject_missing {
                                "REJECT".into()
                            } else {
                                String::new()
                            },
                            true,
                        ))
                    }
                }
            }
        };

    for rule in rules {
        if rule.target.kind == TargetKind::Follow
            || (rule.target.kind == TargetKind::Profile && rule.target.profile_id == profile)
        {
            if default_outbound.is_some() {
                predicates.push(Value::from(format!("PROCESS-NAME,{},PASS", rule.package)));
                routes.push(serde_json::json!({
                    "package": rule.package,
                    "target": "PASS",
                    "reject_missing": rule.reject_missing,
                    "missing_target": false,
                }));
            }
            continue;
        }
        let (target, missing_target) =
            resolve_target(&mut config_map, &rule.target, rule.reject_missing)?;
        if !target.is_empty() {
            predicates.push(Value::from(format!(
                "PROCESS-NAME,{},{target}",
                rule.package
            )));
            predicates.push(Value::from(format!("PROCESS-NAME,{},REJECT", rule.package)));
        }
        predicates.push(Value::from(format!(
            "PROCESS-NAME,peko-reject:{},REJECT",
            rule.package
        )));
        routes.push(serde_json::json!({
            "package": rule.package,
            "target": target,
            "reject_missing": rule.reject_missing,
            "missing_target": missing_target,
        }));
    }

    if let Some(default_outbound) = default_outbound {
        let (target, _missing) = resolve_target(
            &mut config_map,
            &default_outbound.target,
            default_outbound.reject_missing,
        )?;
        if !target.is_empty() {
            predicates.push(Value::from(format!("MATCH,{target}")));
            if default_outbound.reject_missing && !matches!(target.as_str(), "DIRECT" | "REJECT") {
                predicates.push(Value::from("MATCH,REJECT"));
            }
        }
    }

    if let Some(Value::Sequence(original)) = config_map.remove(Value::from("rules")) {
        predicates.extend(original);
    }
    config_map.insert(Value::from("rules"), Value::Sequence(predicates));
    config_map.insert(Value::from("find-process-mode"), Value::from("strict"));
    config_map.insert(
        Value::from("peko-application-rules"),
        yaml_serde::to_value(serde_json::json!({"schema": 1, "routes": routes}))?,
    );
    if managed {
        crate::config::rule_sets::emit_managed_payload(&config_map)
    } else {
        Ok(yaml_serde::to_string(&config_map)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "12345678-1234-4234-8234-123456789abc";

    fn settings(target: Target, reject_missing: bool) -> Settings {
        let mut settings = Settings::default();
        settings.application_rules.insert(
            PROFILE.into(),
            std::sync::Arc::new(vec![Rule {
                package: "org.example.browser".into(),
                target,
                reject_missing,
                group: None,
            }]),
        );
        settings
    }

    #[test]
    fn missing_and_changed_nodes_obey_explicit_fallback_without_invalid_references() {
        let raw = "proxies: [{name: node, type: socks5, server: example.test, port: 1080}]\n";
        let target = targets(raw).unwrap().pop().unwrap();
        for reject in [false, true] {
            let settings = settings(target.clone(), reject);
            let changed = raw.replace("1080", "1081");
            let runtime: Value = yaml_serde::from_str(
                &runtime(&changed, &changed, &settings, PROFILE, true).unwrap(),
            )
            .unwrap();
            assert_eq!(
                runtime["peko-application-rules"]["routes"][0]["target"].as_str(),
                Some(if reject { "REJECT" } else { "" })
            );
        }
    }

    #[test]
    fn source_identity_survives_runtime_udp_overrides_and_exact_unicode_names() {
        for name in ["node", "🇺🇸 美国节点", "🚀 日本 [01].+", "👩🏽‍💻 台湾✈️"]
        {
            for udp in [None, Some(false), Some(true)] {
                let mut node = serde_json::json!({
                    "name":name, "type":"socks5", "server":"example.test", "port":1080
                });
                if let Some(udp) = udp {
                    node["udp"] = udp.into();
                }
                let source = format!("proxies: [{node}]\nrules: ['MATCH,DIRECT']\n");
                let target = targets(&source).unwrap().pop().unwrap();
                for enabled in [false, true] {
                    let mut settings = settings(target.clone(), true);
                    settings.udp = enabled;
                    for changed in [false, true] {
                        let source = if changed {
                            source.replace("1080", "1081")
                        } else {
                            source.clone()
                        };
                        let normalized = crate::config::runtime_config(&source, &settings).unwrap();
                        let output: Value = yaml_serde::from_str(
                            &runtime(&source, &normalized, &settings, PROFILE, true).unwrap(),
                        )
                        .unwrap();
                        let route = &output["peko-application-rules"]["routes"][0];
                        assert_eq!(route["missing_target"].as_bool(), Some(changed), "{name}");
                        if changed {
                            assert_eq!(route["target"].as_str(), Some("REJECT"));
                        } else {
                            let selector = route["target"].as_str().unwrap();
                            let selected = output["proxy-groups"]
                                .as_sequence()
                                .unwrap()
                                .iter()
                                .find(|group| group["name"].as_str() == Some(selector))
                                .unwrap();
                            assert_eq!(selected["proxies"][0].as_str(), Some(name));
                            assert_eq!(selected["disable-udp"].as_bool(), Some(!enabled));
                            assert_eq!(output["proxies"][0]["udp"].as_bool(), Some(enabled));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn legacy_name_only_targets_and_fingerprinted_targets_use_the_same_catalog_semantics() {
        let raw = "proxies: [{name: '🇰🇷 한국', type: socks5, server: example.test, port: 1080}]\n";
        let current = targets(raw).unwrap().pop().unwrap();
        let mut legacy = current.clone();
        legacy.fingerprint.clear();
        assert!(legacy.matches(&current));
        assert!(target_present(raw, &legacy).unwrap());
        assert!(!current.matches(&legacy));
        let changed = raw.replace("1080", "1081");
        assert!(!target_present(&changed, &current).unwrap());
        assert!(target_present(&changed, &legacy).unwrap());
        let mut other = current.clone();
        other.provider = "another-feed".into();
        assert!(!legacy.matches(&other));
        other.provider.clear();
        other.name = "🇰🇵 한국".into();
        assert!(!legacy.matches(&other));
    }

    #[test]
    fn unsupported_devices_modes_and_other_profiles_do_not_enable_rules() {
        let raw = "proxies: []\n";
        let mut settings = settings(
            Target {
                kind: TargetKind::Direct,
                ..Default::default()
            },
            false,
        );
        assert_eq!(runtime(raw, raw, &settings, PROFILE, false).unwrap(), raw);
        assert_eq!(runtime(raw, raw, &settings, "other", true).unwrap(), raw);
        settings.run_mode = "global".into();
        assert_eq!(runtime(raw, raw, &settings, PROFILE, true).unwrap(), raw);
    }

    #[test]
    fn provider_nodes_are_exact_hidden_selectors_with_explicit_missing_policy() {
        let raw = "proxies: []\nproxy-providers: {feed: {type: file, path: feed.yaml}}\n";
        for name in ["node.[1]", "🇭🇰 香港 [01].+", "👩🏽‍💻 台湾✈️"] {
            for enabled in [false, true] {
                let mut settings = settings(
                    Target {
                        kind: TargetKind::Node,
                        name: name.into(),
                        provider: "feed".into(),
                        ..Default::default()
                    },
                    false,
                );
                settings.udp = enabled;
                let result: Value =
                    yaml_serde::from_str(&runtime(raw, raw, &settings, PROFILE, true).unwrap())
                        .unwrap();
                let selector = &result["proxy-groups"][0];
                let pattern = format!("^{}$", regex::escape(name));
                assert_eq!(selector["filter"].as_str(), Some(pattern.as_str()));
                let filter = regex::Regex::new(&pattern).unwrap();
                assert!(filter.is_match(name));
                assert!(!filter.is_match(&format!("{name} another")));
                assert_eq!(selector["empty-fallback"].as_str(), Some("PASS"));
                assert_eq!(selector["hidden"].as_bool(), Some(true));
                assert_eq!(selector["disable-udp"].as_bool(), Some(!enabled));
            }
        }
    }

    #[test]
    fn duplicate_packages_and_control_characters_are_rejected() {
        let mut rule = Rule {
            package: "org.example.app".into(),
            target: Target::default(),
            reject_missing: false,
            group: None,
        };
        assert!(validate(&[rule.clone(), rule.clone()]).is_err());
        rule.target.name = "bad\nname".into();
        assert!(validate(&[rule]).is_err());
    }

    #[test]
    fn applications_with_the_same_target_share_a_selector_without_uid_conflicts() {
        let raw = "proxies: [{name: node, type: socks5, server: example.test, port: 1080}]\n";
        let target = targets(raw).unwrap().pop().unwrap();
        let mut saved = settings(target, false);
        let mut second = saved.application_rules[PROFILE][0].clone();
        second.package = "org.example.second".into();
        std::sync::Arc::make_mut(saved.application_rules.get_mut(PROFILE).unwrap()).push(second);
        let output: Value =
            yaml_serde::from_str(&runtime(raw, raw, &saved, PROFILE, true).unwrap()).unwrap();
        assert_eq!(output["proxy-groups"].as_sequence().unwrap().len(), 1);
        assert_eq!(
            output["peko-application-rules"]["routes"][0]["target"],
            output["peko-application-rules"]["routes"][1]["target"]
        );
    }

    #[test]
    fn protection_suspends_application_routes_and_rejects_changes_bundled_with_appearance() {
        use crate::protection::{Previous, Protection};
        let raw = "proxies: []\nrules: ['MATCH,DIRECT']\n";
        let mut before = settings(
            Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            true,
        );
        before.claude_protection = Some(std::sync::Arc::new(Protection::new(
            PROFILE.into(),
            "node".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: crate::model::ProxyMode::Tun,
                selectors: Default::default(),
            },
        )));
        assert_eq!(runtime(raw, raw, &before, PROFILE, true).unwrap(), raw);
        let mut appearance = before.clone();
        appearance.theme_mode = Some(crate::config::ThemeMode::Light);
        appearance.accent_color = crate::config::AccentColor::Blue;
        appearance.text_scale = 125;
        appearance.tray_speed = !before.tray_speed;
        assert!(before.require_settings_change(&appearance).is_ok());
        for key in ["ipv6", "fake_ip", "udp", "update_prereleases"] {
            let mut value = serde_json::to_value(&appearance).unwrap();
            value[key] = (!value[key].as_bool().unwrap()).into();
            let next = serde_json::from_value(value).unwrap();
            assert!(before.require_settings_change(&next).is_err(), "{key}");
        }
        appearance.application_rules.clear();
        assert!(before.require_settings_change(&appearance).is_err());
    }

    #[test]
    fn runtime_with_context_supports_multi_sub_lb_group_default_outbound_and_follow_pass() {
        let sec_id = "22222222-2222-4222-8222-222222222222";
        let primary_raw = r#"
proxies:
  - {name: MainNode, type: socks5, server: main.example, port: 1080}
proxy-groups:
  - {name: MainGroup, type: select, proxies: [MainNode]}
  - {name: CrossLB, type: load-balance, proxies: [MainNode]}
rules:
  - DOMAIN,main.example,MainGroup
  - MATCH,DIRECT
"#;
        let secondary_raw = r#"
proxies:
  - {name: SecNode, type: socks5, server: sec.example, port: 1080}
proxy-groups:
  - {name: SecGroup, type: select, proxies: [SecNode]}
rules:
  - DOMAIN,sec.example,SecGroup
  - MATCH,DIRECT
"#;
        let lb_group = CrossSubLoadBalanceGroup {
            name: "CrossLB".into(),
            sources: vec![PROFILE.into()],
            ..Default::default()
        };
        let sec = [SecondaryProfile {
            id: sec_id,
            name: "WorkSub",
            raw: secondary_raw,
        }];

        let catalog =
            targets_with_context(primary_raw, std::slice::from_ref(&lb_group), &sec).unwrap();
        assert!(
            catalog
                .iter()
                .any(|t| t.kind == TargetKind::LoadBalanceGroup && t.name == "CrossLB")
        );
        assert!(
            catalog
                .iter()
                .any(|t| t.kind == TargetKind::Profile && t.profile_id == sec_id)
        );
        assert!(catalog.iter().any(|t| t.kind == TargetKind::Group
            && t.profile_id == sec_id
            && t.name == "SecGroup"));

        let mut settings = Settings::default();
        settings.application_rules.insert(
            PROFILE.into(),
            std::sync::Arc::new(vec![
                Rule {
                    package: "org.example.sub".into(),
                    target: Target {
                        kind: TargetKind::Profile,
                        name: "WorkSub".into(),
                        profile_id: sec_id.into(),
                        ..Default::default()
                    },
                    reject_missing: true,
                    group: None,
                },
                Rule {
                    package: "org.example.lb".into(),
                    target: Target {
                        kind: TargetKind::LoadBalanceGroup,
                        name: "CrossLB".into(),
                        ..Default::default()
                    },
                    reject_missing: true,
                    group: None,
                },
                Rule {
                    package: "org.example.crossgroup".into(),
                    target: Target {
                        kind: TargetKind::Group,
                        name: "SecGroup".into(),
                        profile_id: sec_id.into(),
                        ..Default::default()
                    },
                    reject_missing: true,
                    group: None,
                },
                Rule {
                    package: "org.example.follow".into(),
                    target: Target {
                        kind: TargetKind::Follow,
                        ..Default::default()
                    },
                    reject_missing: true,
                    group: None,
                },
            ]),
        );
        settings.application_default_outbound.insert(
            PROFILE.into(),
            DefaultOutbound {
                target: Target {
                    kind: TargetKind::Profile,
                    name: "WorkSub".into(),
                    profile_id: sec_id.into(),
                    ..Default::default()
                },
                reject_missing: true,
                ..Default::default()
            },
        );
        settings.validate().unwrap();

        let rendered = runtime_with_context(
            primary_raw,
            primary_raw,
            &settings,
            PROFILE,
            true,
            std::slice::from_ref(&lb_group),
            &sec,
        )
        .unwrap();
        let doc: Value = yaml_serde::from_str(&rendered).unwrap();

        // Synthesized rematch entry proxy exists with reject-missing: true.
        let rematch = doc["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|p| p["type"].as_str() == Some("rematch"))
            .expect("rematch entry proxy must be synthesized");
        let entry_name = rematch["name"].as_str().unwrap().to_owned();
        assert!(entry_name.starts_with("peko-sub-") && entry_name.ends_with("-entry"));
        assert_eq!(rematch["reject-missing"].as_bool(), Some(true));
        let prefix = entry_name.strip_suffix("-entry").unwrap();

        let rules_list: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        // 1. TargetKind::Profile routes directly to rematch entry proxy.
        let sub_pos = rules_list
            .iter()
            .position(|r| *r == format!("PROCESS-NAME,org.example.sub,{entry_name}"))
            .expect("Profile app rule must target rematch entry");
        // 2. TargetKind::LoadBalanceGroup routes via hidden selector wrapping CrossLB.
        let lb_selector = doc["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|g| {
                g["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("peko-application-"))
                    && g["proxies"][0].as_str() == Some("CrossLB")
            })
            .expect("LB group hidden selector must exist")["name"]
            .as_str()
            .unwrap()
            .to_owned();
        let lb_pos = rules_list
            .iter()
            .position(|r| *r == format!("PROCESS-NAME,org.example.lb,{lb_selector}"))
            .expect("LB app rule must target hidden selector");
        // 3. Cross-sub Group routes via hidden selector wrapping `{prefix}-SecGroup`.
        let cross_group_name = format!("{prefix}-SecGroup");
        let cross_selector = doc["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|g| {
                g["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("peko-application-"))
                    && g["proxies"][0].as_str() == Some(cross_group_name.as_str())
            })
            .expect("Cross-sub group hidden selector must exist")["name"]
            .as_str()
            .unwrap()
            .to_owned();
        let cross_pos = rules_list
            .iter()
            .position(|r| *r == format!("PROCESS-NAME,org.example.crossgroup,{cross_selector}"))
            .expect("Cross-sub group app rule must target hidden selector");
        // 4. Explicit Follow emits PROCESS-NAME,<pkg>,PASS when non-Follow default outbound is active.
        let follow_pos = rules_list
            .iter()
            .position(|r| *r == "PROCESS-NAME,org.example.follow,PASS")
            .expect("Explicit Follow must emit PASS when default outbound is active");
        assert!(
            !rules_list.contains(&"PROCESS-NAME,org.example.follow,REJECT"),
            "PASS rule must not be immediately followed by REJECT"
        );
        // 5. Default outbound MATCH is placed AFTER all per-app rules and BEFORE ordinary subscription rules.
        let default_pos = rules_list
            .iter()
            .position(|r| *r == format!("MATCH,{entry_name}"))
            .expect("Default outbound MATCH must be emitted");
        let orig_rule_pos = rules_list
            .iter()
            .position(|r| *r == "DOMAIN,main.example,MainGroup")
            .expect("Original subscription rule must remain");
        assert!(sub_pos < default_pos);
        assert!(lb_pos < default_pos);
        assert!(cross_pos < default_pos);
        assert!(follow_pos < default_pos);
        assert!(default_pos < orig_rule_pos);
    }
}
