//! Browser companion inspect & dynamic per-site rule handlers.
use super::Owner;
use crate::engine::Engine;
use anyhow::{Context, Result, ensure};
use peko_client_core::{
    active_route,
    api::{ConfigStatus, Connections, HistoryQuery, Proxies},
    application_rules::{Target, TargetKind},
    config::{
        AccentColor, Profile, Settings, ThemeMode, multi_subscription, overrides::GlobalOverride,
        parse_profile,
    },
    connection::hostname as connection_hostname,
    desktop_application_rules::{self, RouteMode, Rule},
    pac_rules::Decision,
    rule_manager::{
        self, BrowserSiteRule, PolicyBlock, ProfileRules, RoutingPipelineOrder, Row, SiteRuleScope,
        Source,
    },
    site_routing::{self, RouteVerdict, RuleCertainty, RuleMatchKind, SiteMatchType},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;
use yaml_serde::Value;

const CONTROLLER_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SUB_HOSTS: usize = 60;
const MAX_LIVE_CONNECTIONS: usize = 40;
const MAX_HISTORY_ITEMS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserProxySelection {
    pub system_proxy: bool,
    pub tun: bool,
    pub pac: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserTheme {
    pub dark: bool,
    pub theme_mode: String,
    pub accent_index: u8,
    pub language: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserProfileSummary {
    pub id: String,
    pub name: String,
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserPekoStatus {
    pub version: String,
    pub running: bool,
    pub owner: Owner,
    pub mode: String,
    pub proxy_selection: BrowserProxySelection,
    pub mixed_port: u16,
    pub protected: bool,
    pub request_diagnostics_enabled: bool,
    pub theme: BrowserTheme,
    pub active_profile: Option<BrowserProfileSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserCustomRule {
    pub id: String,
    pub rule: String,
    pub kind: String,
    pub payload: String,
    pub policy: String,
    pub enabled: bool,
    pub duplicate: bool,
    pub position: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_label: String,
    #[serde(default)]
    pub scope: SiteRuleScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_layer: Option<PolicyBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserSiteTarget {
    pub kind: TargetKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_leaf: String,
    pub is_current_profile: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserConnection {
    pub id: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub process: String,
    pub chains: Vec<String>,
    pub outbound: String,
    pub policy: String,
    pub rule: String,
    pub rule_payload: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserHistoryItem {
    pub seq: u64,
    pub host: String,
    pub outcome: String,
    pub outbound: String,
    pub policy: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub start: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserSiteReport {
    pub host: String,
    pub root_domain: String,
    pub is_ip: bool,
    pub verdict: RouteVerdict,
    pub evidence_source: String,
    pub effective_policy: String,
    pub effective_chains: Vec<String>,
    pub effective_outbound: String,
    pub effective_rule: String,
    pub effective_rule_payload: String,
    pub certainty_note: Option<String>,
    pub intervening_opaque: Vec<String>,
    pub pac_bypassed: bool,
    pub live_connections: Vec<BrowserConnection>,
    pub live_count: usize,
    pub live_upload: u64,
    pub live_download: u64,
    pub recent_history: Vec<BrowserHistoryItem>,
    pub matching_custom_rules: Vec<BrowserCustomRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_scope: Option<SiteRuleScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_layer: Option<PolicyBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserSubHostReport {
    pub host: String,
    pub root_domain: String,
    pub verdict: RouteVerdict,
    pub evidence_source: String,
    pub policy: String,
    pub outbound: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub live_count: usize,
    pub bytes_total: u64,
    pub has_custom_rule: bool,
    pub custom_rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserProxyMember {
    pub name: String,
    pub kind: String,
    pub delay: Option<u32>,
    pub is_group: bool,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserProxyGroup {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub resolved_leaf: Option<String>,
    pub delay: Option<u32>,
    pub selectable: bool,
    pub members: Vec<BrowserProxyMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserInspectReply {
    pub peko: BrowserPekoStatus,
    pub site: Option<BrowserSiteReport>,
    pub sub_hosts: Vec<BrowserSubHostReport>,
    pub groups: Vec<BrowserProxyGroup>,
    pub policies: Vec<String>,
    pub custom_rules: Vec<BrowserCustomRule>,
    #[serde(default)]
    pub profiles: Vec<BrowserProfileSummary>,
    #[serde(default)]
    pub site_targets: Vec<BrowserSiteTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_app: Option<String>,
    #[serde(default)]
    pub routing_pipeline_order: RoutingPipelineOrder,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserRuleMutationReply {
    pub rule_id: String,
    pub rule: String,
    pub updated: bool,
    pub profile_id: String,
    pub closed_connections: usize,
}

fn accent_index(color: AccentColor) -> u8 {
    AccentColor::ALL
        .iter()
        .position(|candidate| *candidate == color)
        .unwrap_or(0) as u8
}

fn theme_mode_tag(mode: Option<ThemeMode>, dark: bool) -> &'static str {
    match mode.unwrap_or(if dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    }) {
        ThemeMode::System => "system",
        ThemeMode::Light => "light",
        ThemeMode::Dark => "dark",
    }
}

fn format_custom_rule_parts(
    id: String,
    rule: String,
    enabled: bool,
    duplicate: bool,
    position: usize,
) -> BrowserCustomRule {
    let (kind, payload, policy) = match rule_manager::parts(&rule) {
        Ok(parts) => (
            parts.kind.to_owned(),
            parts.payload.to_owned(),
            parts.policy.to_owned(),
        ),
        Err(_) => (String::new(), String::new(), String::new()),
    };
    BrowserCustomRule {
        id,
        rule,
        kind,
        payload,
        policy,
        enabled,
        duplicate,
        position,
        target: None,
        target_label: String::new(),
        scope: SiteRuleScope::Global,
        rule_layer: None,
    }
}

fn format_target_label(
    target: &Target,
    profiles: &[Profile],
    active_profile_id: Option<&str>,
) -> String {
    match target.kind {
        TargetKind::Follow => "跟随配置".to_owned(),
        TargetKind::Direct => "DIRECT".to_owned(),
        TargetKind::Reject => "REJECT".to_owned(),
        TargetKind::Profile => {
            let name = profiles
                .iter()
                .find(|p| p.id == target.profile_id)
                .map(|p| p.name.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(if target.name.is_empty() {
                    target.profile_id.as_str()
                } else {
                    target.name.as_str()
                });
            format!("{name} · 完整规则")
        }
        TargetKind::LoadBalanceGroup => target.name.clone(),
        TargetKind::Group | TargetKind::Node => {
            if !target.profile_id.is_empty()
                && Some(target.profile_id.as_str()) != active_profile_id
            {
                let pname = profiles
                    .iter()
                    .find(|p| p.id == target.profile_id)
                    .map(|p| p.name.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(target.profile_id.as_str());
                format!("{pname} · {}", target.name)
            } else {
                target.name.clone()
            }
        }
    }
}

fn format_display_outbound(raw: &str, profiles: &[Profile]) -> String {
    if let Some(rest) = raw
        .strip_prefix("peko-sub-")
        .or_else(|| raw.strip_prefix("cor-sub-"))
    {
        for profile in profiles {
            let hash = peko_client_core::file_hash::hex(Sha256::digest(profile.id.as_bytes()));
            let hash8 = &hash[..8];
            if let Some(after_hash) = rest.strip_prefix(hash8)
                && let Some(mut inner) = after_hash.strip_prefix('-')
            {
                if let Some((maybe_idx, remainder)) = inner.split_once('-')
                    && !maybe_idx.is_empty()
                    && maybe_idx.bytes().all(|b| b.is_ascii_digit())
                    && !remainder.is_empty()
                {
                    inner = remainder;
                }
                if inner == "entry" {
                    return format!("{} · 完整规则", profile.name);
                }
                return format!("{} · {inner}", profile.name);
            }
        }
    }
    multi_subscription::strip_any_secondary_prefix(raw).to_owned()
}

fn format_display_chains(chains: &[String], profiles: &[Profile]) -> Vec<String> {
    chains
        .iter()
        .map(|step| format_display_outbound(step, profiles))
        .collect()
}

fn extract_yaml_kind_map(raw: &str, profile_id: &str, out: &mut HashMap<(String, String), String>) {
    let Ok(map) = parse_profile(raw) else {
        return;
    };
    for key in ["proxies", "proxy-groups"] {
        if let Some(items) = map.get(Value::from(key)).and_then(Value::as_sequence) {
            for item in items {
                let Some(obj) = item.as_mapping() else {
                    continue;
                };
                let Some(name) = obj.get(Value::from("name")).and_then(Value::as_str) else {
                    continue;
                };
                let kind = obj
                    .get(Value::from("type"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                if !kind.is_empty() {
                    out.entry((profile_id.to_owned(), name.to_owned()))
                        .or_insert_with(|| kind.to_owned());
                }
            }
        }
    }
}

fn find_live_synthesized_key(proxies: &Proxies, profile_id: &str, name: &str) -> Option<String> {
    let hash = peko_client_core::file_hash::hex(Sha256::digest(profile_id.as_bytes()));
    let base = format!("peko-sub-{}", &hash[..8]);
    let exact = format!("{base}-{name}");
    if proxies.proxies.contains_key(exact.as_str()) {
        return Some(exact);
    }
    let suffix = format!("-{name}");
    let prefix_dash = format!("{base}-");
    proxies
        .proxies
        .keys()
        .find(|key| {
            let s = key.as_str();
            if let Some(rest) = s.strip_prefix(&prefix_dash)
                && let Some(mid) = rest.strip_suffix(&suffix)
            {
                !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit())
            } else {
                false
            }
        })
        .map(|k| k.as_str().to_owned())
}

fn format_custom_rule(position: usize, row: &Row) -> Option<BrowserCustomRule> {
    if row.source != Source::Custom {
        return None;
    }
    let id = row.id.strip_prefix("c:")?.to_owned();
    let mut item = format_custom_rule_parts(
        id,
        row.raw.as_ref().to_owned(),
        row.enabled,
        row.duplicate,
        position,
    );
    item.rule_layer = Some(PolicyBlock::Subscription);
    Some(item)
}

fn browser_rule_policy_supported(rule: &str, policies: &[String]) -> bool {
    let Ok(parts) = rule_manager::parts(rule) else {
        return false;
    };
    policies.iter().any(|p| p == parts.policy)
        || matches!(parts.policy, "COMPATIBLE" | "PASS-RULE" | "GLOBAL")
}

fn browser_rule_supported(
    rule: &BrowserSiteRule,
    policies: &[String],
    raw_targets: &[Target],
    active_profile_id: Option<&str>,
) -> bool {
    if let Some(target) = &rule.target {
        let is_app_scope = matches!(rule.scope, SiteRuleScope::App { .. });
        return match target.kind {
            TargetKind::Follow => is_app_scope,
            TargetKind::Direct | TargetKind::Reject => true,
            TargetKind::Profile => {
                (is_app_scope && Some(target.profile_id.as_str()) == active_profile_id)
                    || (Some(target.profile_id.as_str()) != active_profile_id
                        && raw_targets
                            .iter()
                            .any(|candidate| target.matches(candidate)))
            }
            TargetKind::LoadBalanceGroup => raw_targets.iter().any(|candidate| {
                candidate.kind == TargetKind::LoadBalanceGroup && candidate.name == target.name
            }),
            TargetKind::Group | TargetKind::Node => {
                let norm_profile_id = if Some(target.profile_id.as_str()) == active_profile_id {
                    ""
                } else {
                    target.profile_id.as_str()
                };
                raw_targets.iter().any(|candidate| {
                    candidate.kind == target.kind
                        && candidate.name == target.name
                        && candidate.profile_id == norm_profile_id
                        && (target.fingerprint.is_empty()
                            || candidate.fingerprint == target.fingerprint)
                })
            }
        };
    }
    browser_rule_policy_supported(&rule.rule, policies)
}

fn normalize_chains(raw_chains: &[peko_client_core::api::Text]) -> Vec<String> {
    raw_chains
        .iter()
        .rev()
        .map(|s| s.as_str().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn connection_matches_host(raw_host: &str, target_host: &str) -> bool {
    let Some(normalized) = site_routing::normalize_host(raw_host) else {
        return false;
    };
    site_routing::hosts_match_ip_or_domain(&normalized, target_host)
}

fn map_connection(
    conn: &peko_client_core::api::Connection,
    profiles: &[Profile],
) -> BrowserConnection {
    let chains = format_display_chains(&normalize_chains(&conn.chains), profiles);
    let policy = chains.first().cloned().unwrap_or_default();
    let outbound = chains.last().cloned().unwrap_or_else(|| policy.clone());
    BrowserConnection {
        id: conn.id.as_ref().to_owned(),
        host: connection_hostname(conn).to_owned(),
        destination_ip: conn.metadata.destination_ip.as_ref().to_owned(),
        destination_port: conn.metadata.destination_port.as_str().to_owned(),
        network: conn.metadata.network.as_str().to_owned(),
        process: conn.metadata.process.as_str().to_owned(),
        chains,
        outbound,
        policy,
        rule: conn.rule.as_str().to_owned(),
        rule_payload: conn.rule_payload.as_str().to_owned(),
        upload: conn.upload,
        download: conn.download,
        start: conn.start.as_ref().to_owned(),
    }
}

fn build_groups(
    mode: &str,
    default_route: Option<&str>,
    proxies: &Proxies,
) -> Vec<BrowserProxyGroup> {
    let active_group = default_route.and_then(|r| active_route::group(mode, r, proxies));
    let rule_group = default_route.and_then(|r| active_route::group("rule", r, proxies));

    let mut group_names: Vec<String> = proxies
        .proxies
        .iter()
        .filter(|(_, proxy)| !proxy.all.is_empty())
        .map(|(name, _)| name.as_str().to_owned())
        .collect();

    active_route::arrange_groups(
        &mut group_names,
        |name| name.as_str(),
        mode,
        active_group,
        rule_group,
        proxies,
    );

    group_names
        .into_iter()
        .filter_map(|name| {
            let group = proxies.proxies.get(name.as_str())?;
            let resolved_leaf = active_route::from_snapshot(&name, proxies);
            let selectable = group.kind.as_str().eq_ignore_ascii_case("Selector")
                || group.kind.as_str().eq_ignore_ascii_case("select");
            let group_delay = group.delay.or_else(|| {
                resolved_leaf
                    .as_deref()
                    .and_then(|leaf| proxies.proxies.get(leaf).and_then(|p| p.delay))
            });
            let members = group
                .all
                .iter()
                .map(|member_name| {
                    let entry = proxies.proxies.get(member_name.as_str());
                    let is_group = entry.is_some_and(|p| !p.all.is_empty());
                    let member_delay = entry.and_then(|p| {
                        p.delay.or_else(|| {
                            is_group
                                .then(|| active_route::from_snapshot(member_name.as_str(), proxies))
                                .flatten()
                                .and_then(|leaf| {
                                    proxies.proxies.get(leaf.as_str()).and_then(|l| l.delay)
                                })
                        })
                    });
                    BrowserProxyMember {
                        name: member_name.as_str().to_owned(),
                        kind: entry
                            .map(|p| p.kind.as_str().to_owned())
                            .unwrap_or_default(),
                        delay: member_delay,
                        is_group,
                        selected: member_name.as_str() == group.now.as_str(),
                    }
                })
                .collect();
            Some(BrowserProxyGroup {
                name,
                kind: group.kind.as_str().to_owned(),
                now: group.now.as_str().to_owned(),
                resolved_leaf,
                delay: group_delay,
                selectable,
                members,
            })
        })
        .collect()
}

fn http_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        site_routing::normalize_host(trimmed)
    } else {
        None
    }
}

fn normalize_caller_app(caller_app: Option<String>) -> Option<String> {
    caller_app
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn strip_app_suffix(name: &str) -> &str {
    if name.len() > 4 && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".app") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

fn app_scope_matches(rule_app: &str, caller_app: &str) -> bool {
    let a = rule_app.trim();
    let b = caller_app.trim();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let a_stem = strip_app_suffix(a);
    let b_stem = strip_app_suffix(b);
    a.eq_ignore_ascii_case(b)
        || a.eq_ignore_ascii_case(b_stem)
        || a_stem.eq_ignore_ascii_case(b)
        || a_stem.eq_ignore_ascii_case(b_stem)
}

fn same_site_rule_scope(left: &SiteRuleScope, right: &SiteRuleScope) -> bool {
    match (left, right) {
        (SiteRuleScope::Pinned, SiteRuleScope::Pinned)
        | (SiteRuleScope::Global, SiteRuleScope::Global) => true,
        (SiteRuleScope::App { app: left }, SiteRuleScope::App { app: right }) => {
            app_scope_matches(left, right)
        }
        _ => false,
    }
}

fn policy_block_for_scope(scope: &SiteRuleScope) -> PolicyBlock {
    match scope {
        SiteRuleScope::Pinned => PolicyBlock::Pinned,
        SiteRuleScope::Global => PolicyBlock::GlobalSite,
        SiteRuleScope::App { .. } => PolicyBlock::AppSite,
    }
}

fn resolve_site_rule_scope(
    scope: Option<SiteRuleScope>,
    caller_app: Option<&str>,
) -> Result<SiteRuleScope> {
    match scope {
        None => Ok(SiteRuleScope::Global),
        Some(SiteRuleScope::Pinned) => Ok(SiteRuleScope::Pinned),
        Some(SiteRuleScope::Global) => Ok(SiteRuleScope::Global),
        Some(SiteRuleScope::App { app }) => {
            let trimmed = app.trim();
            let resolved = if !trimmed.is_empty() {
                trimmed.to_owned()
            } else if let Some(caller) = caller_app.map(str::trim).filter(|s| !s.is_empty()) {
                caller.to_owned()
            } else {
                anyhow::bail!("指定应用作用域规则时必须提供有效的应用名称");
            };
            ensure!(
                !resolved.chars().any(char::is_control),
                "站点规则所属应用名称无效"
            );
            Ok(SiteRuleScope::App { app: resolved })
        }
    }
}

fn upsert_scoped_browser_site_rule(
    rules: &mut Vec<BrowserSiteRule>,
    raw: String,
    target: Option<Target>,
    scope: SiteRuleScope,
) -> Result<site_routing::UpsertOutcome> {
    rule_manager::parts(&raw)?;
    let target_key = site_routing::rule_target_key(&raw);

    let existing_index = target_key.as_ref().and_then(|key| {
        rules.iter().position(|item| {
            same_site_rule_scope(&item.scope, &scope)
                && site_routing::rule_target_key(&item.rule).as_ref() == Some(key)
        })
    });

    if let Some(index) = existing_index {
        let mut item = rules.remove(index);
        item.rule = raw.clone();
        item.enabled = true;
        item.target = target;
        item.scope = scope;
        let id = item.id.clone();
        rules.insert(0, item);
        rule_manager::validate_browser_site_rule_list(rules)?;
        return Ok(site_routing::UpsertOutcome {
            id,
            rule: raw,
            updated: true,
        });
    }

    let id = uuid::Uuid::new_v4().to_string();
    rules.insert(
        0,
        BrowserSiteRule {
            id: id.clone(),
            rule: raw.clone(),
            enabled: true,
            target,
            scope,
        },
    );
    rule_manager::validate_browser_site_rule_list(rules)?;
    Ok(site_routing::UpsertOutcome {
        id,
        rule: raw,
        updated: false,
    })
}

struct PipelineEvaluation {
    eval: site_routing::SiteRuleEvaluation,
    matched_scope: Option<SiteRuleScope>,
    rule_layer: Option<PolicyBlock>,
    matched_target: Option<Target>,
}

fn merge_opaque(acc: &mut Vec<String>, extra: &[String]) {
    for label in extra {
        if acc.len() >= 16 {
            break;
        }
        if !acc.contains(label) {
            acc.push(label.clone());
        }
    }
}

fn finalize_pipeline_eval(
    mut eval: site_routing::SiteRuleEvaluation,
    mut acc_opaque: Vec<String>,
    matched_scope: Option<SiteRuleScope>,
    rule_layer: Option<PolicyBlock>,
    matched_target: Option<Target>,
) -> PipelineEvaluation {
    merge_opaque(&mut acc_opaque, &eval.intervening_opaque);
    eval.intervening_opaque = acc_opaque;
    if !eval.intervening_opaque.is_empty() {
        eval.certainty = RuleCertainty::Approximate;
    }
    PipelineEvaluation {
        eval,
        matched_scope,
        rule_layer,
        matched_target,
    }
}

fn synthetic_rule_for_host(host: &str, target: &Target) -> BrowserSiteRule {
    let raw = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(_) => format!("IP-CIDR,{host}/32,DIRECT,no-resolve"),
            std::net::IpAddr::V6(_) => format!("IP-CIDR6,{host}/128,DIRECT,no-resolve"),
        }
    } else {
        format!("DOMAIN,{host},DIRECT")
    };
    BrowserSiteRule {
        id: String::new(),
        rule: raw,
        enabled: true,
        target: Some(target.clone()),
        scope: SiteRuleScope::Global,
    }
}

fn evaluate_target_decision(
    target: &Target,
    rule_kind: &str,
    rule_payload: &str,
    host: &str,
    proxies: Option<&Proxies>,
) -> site_routing::SiteRuleEvaluation {
    let synthetic = synthetic_rule_for_host(host, target);
    let mut eval =
        site_routing::evaluate_site_rules("rule", &[synthetic], &[], &[], &[], host, proxies);
    eval.rule_kind = rule_kind.to_owned();
    eval.rule_payload = rule_payload.to_owned();
    eval.matched_custom_id = None;
    eval
}

fn is_effective_follow_target(target: &Target, active_profile_id: Option<&str>) -> bool {
    target.kind == TargetKind::Follow
        || (target.kind == TargetKind::Profile
            && active_profile_id.is_some_and(|id| id == target.profile_id))
}

fn sorted_matching_app_rule<'a>(eff_rules: &'a [Rule], app: &str) -> Option<&'a Rule> {
    let mut matches: Vec<&Rule> = eff_rules
        .iter()
        .filter(|rule| desktop_application_rules::rule_matches_browser_scope(rule, app))
        .collect();
    matches.sort_by_key(|rule| match rule.match_mode {
        desktop_application_rules::MatchMode::ExactPath => (0u8, 0usize),
        desktop_application_rules::MatchMode::DirectoryImage => (
            1u8,
            usize::MAX - rule.match_directory.as_deref().map_or(0, str::len),
        ),
        desktop_application_rules::MatchMode::ProcessName => (2u8, 0usize),
    });
    matches.into_iter().next()
}

fn is_builtin_policy_target(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
    )
}

fn evaluate_subscription_block(
    rows: &[Row],
    global_append: &[String],
    host: &str,
    proxies: Option<&Proxies>,
    follow_override_target: Option<&Target>,
    accumulated_opaque: Vec<String>,
) -> PipelineEvaluation {
    let mut eval =
        site_routing::evaluate_site_rules("rule", &[], rows, &[], global_append, host, proxies);
    if !eval.rule_kind.is_empty() {
        let matched_target = if let Some(override_target) = follow_override_target
            && !is_builtin_policy_target(&eval.policy)
        {
            let prev_certainty = eval.certainty;
            let prev_opaque = std::mem::take(&mut eval.intervening_opaque);
            let prev_kind = std::mem::take(&mut eval.rule_kind);
            let prev_payload = std::mem::take(&mut eval.rule_payload);
            let mut updated =
                evaluate_target_decision(override_target, &prev_kind, &prev_payload, host, proxies);
            updated.certainty = prev_certainty;
            updated.intervening_opaque = prev_opaque;
            eval = updated;
            Some(override_target.clone())
        } else {
            None
        };
        return finalize_pipeline_eval(
            eval,
            accumulated_opaque,
            None,
            Some(PolicyBlock::Subscription),
            matched_target,
        );
    }
    if let Some(override_target) = follow_override_target {
        let eval = evaluate_target_decision(override_target, "MATCH", "", host, proxies);
        return finalize_pipeline_eval(
            eval,
            accumulated_opaque,
            None,
            Some(PolicyBlock::Subscription),
            Some(override_target.clone()),
        );
    }
    finalize_pipeline_eval(eval, accumulated_opaque, None, None, None)
}

fn evaluate_global_site_block(
    active_browser_rules: &[BrowserSiteRule],
    global_prepend: &[String],
    host: &str,
    proxies: Option<&Proxies>,
    accumulated_opaque: &mut Vec<String>,
) -> Option<PipelineEvaluation> {
    let global_rules: Vec<BrowserSiteRule> = active_browser_rules
        .iter()
        .filter(|r| matches!(r.scope, SiteRuleScope::Global))
        .cloned()
        .collect();
    let eval = site_routing::evaluate_site_rules(
        "rule",
        &global_rules,
        &[],
        global_prepend,
        &[],
        host,
        proxies,
    );
    if !eval.rule_kind.is_empty() {
        let matched_target = eval
            .matched_custom_id
            .as_deref()
            .and_then(|id| global_rules.iter().find(|r| r.id == id))
            .and_then(|r| r.target.clone());
        return Some(finalize_pipeline_eval(
            eval,
            std::mem::take(accumulated_opaque),
            Some(SiteRuleScope::Global),
            Some(PolicyBlock::GlobalSite),
            matched_target,
        ));
    }
    merge_opaque(accumulated_opaque, &eval.intervening_opaque);
    None
}

#[allow(clippy::too_many_arguments)]
fn evaluate_follow_tail(
    pipeline_order: RoutingPipelineOrder,
    active_browser_rules: &[BrowserSiteRule],
    global_prepend: &[String],
    rows: &[Row],
    global_append: &[String],
    host: &str,
    proxies: Option<&Proxies>,
    mut accumulated_opaque: Vec<String>,
) -> PipelineEvaluation {
    if matches!(
        pipeline_order,
        RoutingPipelineOrder::Default | RoutingPipelineOrder::AppDefaultBeforeGlobalSite
    ) && let Some(hit) = evaluate_global_site_block(
        active_browser_rules,
        global_prepend,
        host,
        proxies,
        &mut accumulated_opaque,
    ) {
        return hit;
    }

    evaluate_subscription_block(rows, global_append, host, proxies, None, accumulated_opaque)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_pipeline_site_rules(
    mode: &str,
    settings: &Settings,
    active_profile_id: Option<&str>,
    active_browser_rules: &[BrowserSiteRule],
    rows: &[Row],
    global_prepend: &[String],
    global_append: &[String],
    host: &str,
    proxies: Option<&Proxies>,
    caller_app: Option<&str>,
) -> PipelineEvaluation {
    if mode.eq_ignore_ascii_case("direct") || mode.eq_ignore_ascii_case("global") {
        let eval = site_routing::evaluate_site_rules(mode, &[], &[], &[], &[], host, proxies);
        return PipelineEvaluation {
            eval,
            matched_scope: None,
            rule_layer: None,
            matched_target: None,
        };
    }

    let profile_key = active_profile_id.unwrap_or(desktop_application_rules::GLOBAL_PROFILE_ID);
    let (eff_rules, eff_default) =
        desktop_application_rules::effective_rules_and_default(settings, profile_key);
    let eff_default = eff_default.filter(|d| {
        !(d.target.kind == TargetKind::Profile
            && active_profile_id == Some(d.target.profile_id.as_str()))
    });
    let caller = caller_app.map(str::trim).filter(|s| !s.is_empty());
    let matched_app_rule = caller.and_then(|app| sorted_matching_app_rule(&eff_rules, app));

    let mut accumulated_opaque = Vec::new();
    let mut follow_override_target: Option<Target> = None;

    for block in settings.routing_pipeline_order.blocks() {
        match block {
            PolicyBlock::Pinned => {
                let pinned: Vec<BrowserSiteRule> = active_browser_rules
                    .iter()
                    .filter(|r| matches!(r.scope, SiteRuleScope::Pinned))
                    .cloned()
                    .collect();
                let eval = site_routing::evaluate_site_rules(
                    "rule",
                    &pinned,
                    &[],
                    &[],
                    &[],
                    host,
                    proxies,
                );
                if !eval.rule_kind.is_empty() {
                    let matched_target = eval
                        .matched_custom_id
                        .as_deref()
                        .and_then(|id| pinned.iter().find(|r| r.id == id))
                        .and_then(|r| r.target.clone());
                    return finalize_pipeline_eval(
                        eval,
                        accumulated_opaque,
                        Some(SiteRuleScope::Pinned),
                        Some(PolicyBlock::Pinned),
                        matched_target,
                    );
                }
                merge_opaque(&mut accumulated_opaque, &eval.intervening_opaque);
            }
            PolicyBlock::AppSite => {
                if let Some(app) = caller
                    && settings.claude_protection.is_none()
                {
                    if let Some(app_rule) = matched_app_rule {
                        for cr in &app_rule.custom_rules {
                            let kind = cr.normalized_kind();
                            let payload = cr.normalized_value();
                            match site_routing::rule_matches_host(&kind, payload, host) {
                                RuleMatchKind::Match => {
                                    if is_effective_follow_target(&cr.target, active_profile_id) {
                                        return evaluate_follow_tail(
                                            settings.routing_pipeline_order,
                                            active_browser_rules,
                                            global_prepend,
                                            rows,
                                            global_append,
                                            host,
                                            proxies,
                                            accumulated_opaque,
                                        );
                                    }
                                    let eval = evaluate_target_decision(
                                        &cr.target, &kind, payload, host, proxies,
                                    );
                                    return finalize_pipeline_eval(
                                        eval,
                                        accumulated_opaque,
                                        Some(SiteRuleScope::App {
                                            app: app.to_owned(),
                                        }),
                                        Some(PolicyBlock::AppSite),
                                        Some(cr.target.clone()),
                                    );
                                }
                                RuleMatchKind::NoMatch => {}
                                RuleMatchKind::Opaque => {
                                    let label = if payload.is_empty() {
                                        kind
                                    } else {
                                        format!("{kind},{payload}")
                                    };
                                    merge_opaque(&mut accumulated_opaque, &[label]);
                                }
                            }
                        }
                    }

                    for rule in active_browser_rules {
                        let SiteRuleScope::App { app: rule_app } = &rule.scope else {
                            continue;
                        };
                        if !app_scope_matches(rule_app, app) {
                            continue;
                        }
                        let Ok(parts) = rule_manager::parts(&rule.rule) else {
                            continue;
                        };
                        match site_routing::rule_matches_host(parts.kind, parts.payload, host) {
                            RuleMatchKind::Match => {
                                if let Some(target) = &rule.target
                                    && is_effective_follow_target(target, active_profile_id)
                                {
                                    return evaluate_follow_tail(
                                        settings.routing_pipeline_order,
                                        active_browser_rules,
                                        global_prepend,
                                        rows,
                                        global_append,
                                        host,
                                        proxies,
                                        accumulated_opaque,
                                    );
                                }
                                let mut eval = if let Some(target) = &rule.target {
                                    evaluate_target_decision(
                                        target,
                                        parts.kind,
                                        parts.payload,
                                        host,
                                        proxies,
                                    )
                                } else {
                                    let mut clone = rule.clone();
                                    clone.scope = SiteRuleScope::Global;
                                    site_routing::evaluate_site_rules(
                                        "rule",
                                        &[clone],
                                        &[],
                                        &[],
                                        &[],
                                        host,
                                        proxies,
                                    )
                                };
                                eval.matched_custom_id = Some(rule.id.clone());
                                return finalize_pipeline_eval(
                                    eval,
                                    accumulated_opaque,
                                    Some(rule.scope.clone()),
                                    Some(PolicyBlock::AppSite),
                                    rule.target.clone(),
                                );
                            }
                            RuleMatchKind::NoMatch => {}
                            RuleMatchKind::Opaque => {
                                let label = if parts.payload.is_empty() {
                                    parts.kind.to_owned()
                                } else {
                                    format!("{},{}", parts.kind, parts.payload)
                                };
                                merge_opaque(&mut accumulated_opaque, &[label]);
                            }
                        }
                    }
                }
            }
            PolicyBlock::GlobalSite => {
                if let Some(hit) = evaluate_global_site_block(
                    active_browser_rules,
                    global_prepend,
                    host,
                    proxies,
                    &mut accumulated_opaque,
                ) {
                    return hit;
                }
            }
            PolicyBlock::AppDefault => {
                if let Some(app) = caller
                    && settings.claude_protection.is_none()
                {
                    if let Some(app_rule) = matched_app_rule {
                        if !is_effective_follow_target(&app_rule.target, active_profile_id) {
                            let terminates = app_rule.route_mode == RouteMode::ForceOutbound
                                || !desktop_application_rules::supports_route_mode(
                                    &app_rule.target.kind,
                                );
                            if terminates {
                                let eval = evaluate_target_decision(
                                    &app_rule.target,
                                    "PROCESS-NAME",
                                    app,
                                    host,
                                    proxies,
                                );
                                return finalize_pipeline_eval(
                                    eval,
                                    accumulated_opaque,
                                    Some(SiteRuleScope::App {
                                        app: app.to_owned(),
                                    }),
                                    Some(PolicyBlock::AppDefault),
                                    Some(app_rule.target.clone()),
                                );
                            }
                            follow_override_target = Some(app_rule.target.clone());
                        }
                    } else if let Some(def) = eff_default.as_ref()
                        && !def.is_follow()
                    {
                        let terminates = def.route_mode == RouteMode::ForceOutbound
                            || !desktop_application_rules::supports_route_mode(&def.target.kind);
                        if terminates {
                            let eval =
                                evaluate_target_decision(&def.target, "MATCH", "", host, proxies);
                            return finalize_pipeline_eval(
                                eval,
                                accumulated_opaque,
                                None,
                                Some(PolicyBlock::AppDefault),
                                Some(def.target.clone()),
                            );
                        }
                        follow_override_target = Some(def.target.clone());
                    }
                }
            }
            PolicyBlock::Subscription => {
                return evaluate_subscription_block(
                    rows,
                    global_append,
                    host,
                    proxies,
                    follow_override_target.as_ref(),
                    accumulated_opaque,
                );
            }
        }
    }

    evaluate_subscription_block(
        rows,
        global_append,
        host,
        proxies,
        follow_override_target.as_ref(),
        accumulated_opaque,
    )
}

fn rule_kind_payload_matches(raw: &str, live_rule: &str, live_payload: &str) -> bool {
    let Ok(parts) = rule_manager::parts(raw) else {
        return false;
    };
    parts.kind.eq_ignore_ascii_case(live_rule.trim()) && parts.payload.trim() == live_payload.trim()
}

#[allow(clippy::too_many_arguments)]
fn map_live_rule_layer(
    mode: &str,
    live_rule: &str,
    live_payload: &str,
    conn_process: Option<&str>,
    caller_app: Option<&str>,
    settings: &Settings,
    active_profile_id: Option<&str>,
    active_browser_rules: &[BrowserSiteRule],
    global_prepend: &[String],
    rows: &[Row],
    global_append: &[String],
    fallback_eval: &PipelineEvaluation,
) -> (Option<SiteRuleScope>, Option<PolicyBlock>) {
    if mode.eq_ignore_ascii_case("direct") || mode.eq_ignore_ascii_case("global") {
        return (None, None);
    }
    let effective_app = conn_process
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| caller_app.map(str::trim).filter(|s| !s.is_empty()));
    if live_rule.eq_ignore_ascii_case("LOCAL-APPLICATION-RULES") {
        return (
            effective_app.map(|app| SiteRuleScope::App {
                app: app.to_owned(),
            }),
            Some(PolicyBlock::AppDefault),
        );
    }

    let profile_key = active_profile_id.unwrap_or(desktop_application_rules::GLOBAL_PROFILE_ID);
    let (eff_rules, _) =
        desktop_application_rules::effective_rules_and_default(settings, profile_key);
    let matched_app_rule = effective_app.and_then(|app| sorted_matching_app_rule(&eff_rules, app));

    for block in settings.routing_pipeline_order.blocks() {
        match block {
            PolicyBlock::Pinned => {
                if active_browser_rules.iter().any(|r| {
                    matches!(r.scope, SiteRuleScope::Pinned)
                        && rule_kind_payload_matches(&r.rule, live_rule, live_payload)
                }) {
                    return (Some(SiteRuleScope::Pinned), Some(PolicyBlock::Pinned));
                }
            }
            PolicyBlock::AppSite => {
                if let Some(app) = effective_app {
                    if let Some(app_rule) = matched_app_rule
                        && app_rule.custom_rules.iter().any(|cr| {
                            cr.normalized_kind().eq_ignore_ascii_case(live_rule.trim())
                                && cr.normalized_value() == live_payload.trim()
                        })
                    {
                        return (
                            Some(SiteRuleScope::App {
                                app: app.to_owned(),
                            }),
                            Some(PolicyBlock::AppSite),
                        );
                    }
                    if let Some(found) = active_browser_rules.iter().find(|r| {
                        matches!(&r.scope, SiteRuleScope::App { app: rule_app } if app_scope_matches(rule_app, app))
                            && rule_kind_payload_matches(&r.rule, live_rule, live_payload)
                    }) {
                        return (Some(found.scope.clone()), Some(PolicyBlock::AppSite));
                    }
                }
            }
            PolicyBlock::GlobalSite => {
                let in_global = active_browser_rules.iter().any(|r| {
                    matches!(r.scope, SiteRuleScope::Global)
                        && rule_kind_payload_matches(&r.rule, live_rule, live_payload)
                }) || global_prepend
                    .iter()
                    .any(|raw| rule_kind_payload_matches(raw, live_rule, live_payload));
                if in_global {
                    return (Some(SiteRuleScope::Global), Some(PolicyBlock::GlobalSite));
                }
            }
            PolicyBlock::AppDefault => {}
            PolicyBlock::Subscription => {
                let in_sub = rows
                    .iter()
                    .filter(|row| row.enabled)
                    .any(|row| rule_kind_payload_matches(&row.raw, live_rule, live_payload))
                    || global_append
                        .iter()
                        .any(|raw| rule_kind_payload_matches(raw, live_rule, live_payload));
                if in_sub {
                    return (None, Some(PolicyBlock::Subscription));
                }
            }
        }
    }

    if !live_rule.trim().is_empty() {
        if fallback_eval.rule_layer.is_some()
            && fallback_eval
                .eval
                .rule_kind
                .eq_ignore_ascii_case(live_rule.trim())
        {
            return (
                fallback_eval.matched_scope.clone(),
                fallback_eval.rule_layer,
            );
        }
        return (None, Some(PolicyBlock::Subscription));
    }
    (None, None)
}

pub(super) async fn inspect(
    shared: &Arc<Mutex<Engine>>,
    owner: Owner,
    host: Option<String>,
    url: Option<String>,
    sub_hosts: Vec<String>,
    caller_app: Option<String>,
) -> Result<BrowserInspectReply> {
    let caller_app = normalize_caller_app(caller_app);
    let target_host = url
        .as_deref()
        .and_then(http_url_host)
        .or_else(|| host.as_deref().and_then(site_routing::normalize_host));

    let (
        api,
        running,
        diagnostics_enabled,
        settings,
        active_profile,
        rows,
        policies,
        global_prepend,
        global_append,
        default_route,
        system_proxy_mode,
        pac_bypassed,
        all_profiles,
        raw_targets,
        yaml_kind_map,
    ) = {
        let engine = shared.lock().await;
        let running = engine.running();
        let diagnostics_enabled = engine.request_diagnostics_enabled();
        let settings = engine.settings.clone();
        let all_profiles = engine.profiles.clone();
        let active_profile_obj = settings
            .active_profile
            .as_deref()
            .and_then(|id| engine.profiles.iter().find(|p| p.id == id))
            .cloned();
        let active_profile = active_profile_obj
            .as_ref()
            .map(|profile| BrowserProfileSummary {
                id: profile.id.clone(),
                name: profile.name.clone(),
                builtin: profile.is_default(),
            });

        let (rows, policies) = if let Some(profile) = &active_profile_obj {
            if let Ok(document) = engine.rule_document(&profile.id) {
                let draft = ProfileRules::for_profile(&settings, &profile.id, profile.is_default());
                let (rows, _) = document.rows_for(&draft, settings.geo_source);
                (rows, document.policies)
            } else {
                (Vec::new(), default_policies())
            }
        } else {
            (Vec::new(), default_policies())
        };

        let active_id_str = active_profile_obj
            .as_ref()
            .map(|p| p.id.as_str())
            .unwrap_or("");
        let active_raw = if let Some(profile) = &active_profile_obj {
            engine
                .rule_source(&profile.id)
                .map(|(_, raw)| raw)
                .unwrap_or_else(|_| "proxies: []\nrules: []\n".to_owned())
        } else {
            "proxies: []\nrules: []\n".to_owned()
        };
        let lb_groups = active_profile_obj
            .as_ref()
            .and_then(|p| settings.load_balance_groups.get(&p.id))
            .map_or(&[][..], Vec::as_slice);
        let loaded_secondary = crate::engine::desktop_application::load_secondary_profiles(
            &engine.store,
            Some(&engine.profiles),
            active_id_str,
            None,
        );
        let secondary_views: Vec<multi_subscription::SecondaryProfile<'_>> = loaded_secondary
            .iter()
            .map(
                |(sec_id, sec_name, sec_raw)| multi_subscription::SecondaryProfile {
                    id: sec_id.as_str(),
                    name: sec_name.as_str(),
                    raw: sec_raw.as_str(),
                },
            )
            .collect();
        let raw_targets = desktop_application_rules::targets_with_context(
            &active_raw,
            lb_groups,
            &secondary_views,
        )
        .unwrap_or_default();
        let mut yaml_kind_map = HashMap::new();
        extract_yaml_kind_map(&active_raw, "", &mut yaml_kind_map);
        for (sec_id, _, sec_raw) in &loaded_secondary {
            extract_yaml_kind_map(sec_raw, sec_id, &mut yaml_kind_map);
        }

        let is_builtin = active_profile_obj.as_ref().is_some_and(|p| p.is_default());
        let (global_prepend, global_append) =
            GlobalOverride::applied(&engine.store, settings.global_override_enabled, is_builtin)
                .ok()
                .flatten()
                .map(|ov| (ov.prepend_rules().to_vec(), ov.append_rules().to_vec()))
                .unwrap_or_default();

        let default_route = engine.default_route().ok();
        let system_proxy_mode = engine.owned_system_proxy().ok();
        let selection = settings.proxy_selection();
        let pac_active = matches!(system_proxy_mode, Some(crate::engine::ProxyMode::Pac))
            || (running && selection.pac);
        let pac_bypassed = if running && pac_active && !selection.tun {
            let pac_target = target_host.as_deref().map(|h| {
                url.as_deref()
                    .filter(|u| http_url_host(u).is_some())
                    .unwrap_or(h)
            });
            if let Some(target) = pac_target {
                engine
                    .preview_pac(target)
                    .is_ok_and(|preview| preview.decision == Decision::Direct)
            } else {
                false
            }
        } else {
            false
        };

        (
            engine.api.clone(),
            running,
            diagnostics_enabled,
            settings,
            active_profile,
            rows,
            policies,
            global_prepend,
            global_append,
            default_route,
            system_proxy_mode,
            pac_bypassed,
            all_profiles,
            raw_targets,
            yaml_kind_map,
        )
    };

    let (configs, proxies, connections, history) = if running {
        let configs_fut =
            tokio::time::timeout(CONTROLLER_QUERY_TIMEOUT, api.get::<ConfigStatus>("configs"));
        let proxies_fut =
            tokio::time::timeout(CONTROLLER_QUERY_TIMEOUT, api.get::<Proxies>("proxies"));
        let connections_fut = tokio::time::timeout(
            CONTROLLER_QUERY_TIMEOUT,
            api.get::<Connections>("connections"),
        );
        let history_fut = async {
            if diagnostics_enabled {
                tokio::time::timeout(
                    CONTROLLER_QUERY_TIMEOUT,
                    api.connection_history(HistoryQuery {
                        before: None,
                        limit: 128,
                    }),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
            } else {
                None
            }
        };
        let (configs_res, proxies_res, connections_res, history_res) =
            tokio::join!(configs_fut, proxies_fut, connections_fut, history_fut);
        (
            configs_res.ok().and_then(Result::ok),
            proxies_res.ok().and_then(Result::ok),
            connections_res.ok().and_then(Result::ok),
            history_res,
        )
    } else {
        (None, None, None, None)
    };

    let mode = configs
        .as_ref()
        .map(|c| c.mode.as_str())
        .filter(|m| !m.is_empty())
        .unwrap_or(settings.run_mode.as_str())
        .to_owned();

    let saved_selection = settings.proxy_selection();
    let proxy_selection = if running {
        BrowserProxySelection {
            system_proxy: system_proxy_mode
                .map(|m| m == crate::engine::ProxyMode::System)
                .unwrap_or(saved_selection.system_proxy),
            tun: configs
                .as_ref()
                .map(|c| c.tun.enable)
                .unwrap_or(saved_selection.tun),
            pac: system_proxy_mode
                .map(|m| m == crate::engine::ProxyMode::Pac)
                .unwrap_or(saved_selection.pac),
        }
    } else {
        BrowserProxySelection {
            system_proxy: saved_selection.system_proxy,
            tun: saved_selection.tun,
            pac: saved_selection.pac,
        }
    };

    let active_profile_id_owned = active_profile.as_ref().map(|p| p.id.clone());
    let active_profile_id = active_profile_id_owned.as_deref();
    let active_profile_name = active_profile
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_default();

    let active_browser_rules: Vec<BrowserSiteRule> = settings
        .browser_site_rules
        .iter()
        .filter(|rule| {
            rule.enabled && browser_rule_supported(rule, &policies, &raw_targets, active_profile_id)
        })
        .cloned()
        .collect();

    let mut custom_rules: Vec<BrowserCustomRule> = settings
        .browser_site_rules
        .iter()
        .enumerate()
        .map(|(idx, rule)| {
            let mut item = format_custom_rule_parts(
                rule.id.clone(),
                rule.rule.clone(),
                rule.enabled
                    && browser_rule_supported(rule, &policies, &raw_targets, active_profile_id),
                false,
                idx + 1,
            );
            item.scope = rule.scope.clone();
            item.rule_layer = Some(policy_block_for_scope(&rule.scope));
            if let Some(target) = &rule.target {
                item.target_label = format_target_label(target, &all_profiles, active_profile_id);
                item.target = Some(target.clone());
            }
            item
        })
        .collect();
    let browser_offset = custom_rules.len();
    custom_rules.extend(
        rows.iter()
            .enumerate()
            .filter_map(|(idx, row)| format_custom_rule(browser_offset + idx + 1, row)),
    );

    let peko = BrowserPekoStatus {
        version: crate::VERSION.to_owned(),
        running,
        owner,
        mode: mode.clone(),
        proxy_selection,
        mixed_port: settings.mixed_port,
        protected: settings.claude_protection.is_some(),
        request_diagnostics_enabled: diagnostics_enabled,
        theme: BrowserTheme {
            dark: settings.dark,
            theme_mode: theme_mode_tag(settings.theme_mode, settings.dark).to_owned(),
            accent_index: accent_index(settings.accent_color),
            language: settings.language.tag().to_owned(),
        },
        active_profile,
    };

    let groups = proxies
        .as_ref()
        .map(|p| build_groups(&mode, default_route.as_deref(), p))
        .unwrap_or_default();

    let profiles_summary: Vec<BrowserProfileSummary> = all_profiles
        .iter()
        .map(|profile| BrowserProfileSummary {
            id: profile.id.clone(),
            name: profile.name.clone(),
            builtin: profile.is_default(),
        })
        .collect();

    let site_targets: Vec<BrowserSiteTarget> = raw_targets
        .iter()
        .filter(|target| {
            !matches!(
                target.kind,
                TargetKind::Follow | TargetKind::Direct | TargetKind::Reject
            )
        })
        .map(|target| {
            let is_current_profile = target.kind != TargetKind::Profile
                && (target.profile_id.is_empty()
                    || active_profile_id == Some(target.profile_id.as_str()));
            let profile_name = if target.kind == TargetKind::Profile {
                all_profiles
                    .iter()
                    .find(|p| p.id == target.profile_id)
                    .map(|p| p.name.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| target.name.clone())
            } else if is_current_profile {
                active_profile_name.clone()
            } else {
                all_profiles
                    .iter()
                    .find(|p| p.id == target.profile_id)
                    .map(|p| p.name.clone())
                    .unwrap_or_default()
            };

            let lookup_key = proxies.as_ref().and_then(|p| {
                if target.kind == TargetKind::Profile {
                    None
                } else if is_current_profile || target.kind == TargetKind::LoadBalanceGroup {
                    p.proxies
                        .contains_key(target.name.as_str())
                        .then(|| target.name.clone())
                } else {
                    find_live_synthesized_key(p, &target.profile_id, &target.name)
                }
            });

            let live_entry = proxies
                .as_ref()
                .zip(lookup_key.as_deref())
                .and_then(|(p, key)| p.proxies.get(key));

            let resolved_leaf = if matches!(
                target.kind,
                TargetKind::Group | TargetKind::LoadBalanceGroup
            ) {
                proxies
                    .as_ref()
                    .zip(lookup_key.as_deref())
                    .and_then(|(p, key)| active_route::from_snapshot(key, p))
                    .map(|leaf| multi_subscription::strip_any_secondary_prefix(&leaf).to_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let delay = live_entry.and_then(|entry| {
                entry.delay.or_else(|| {
                    proxies
                        .as_ref()
                        .zip(lookup_key.as_deref())
                        .and_then(|(p, key)| {
                            active_route::from_snapshot(key, p)
                                .and_then(|leaf| p.proxies.get(leaf.as_str()).and_then(|l| l.delay))
                        })
                })
            });

            let yaml_lookup_profile = if is_current_profile {
                ""
            } else {
                target.profile_id.as_str()
            };
            let proxy_kind = live_entry
                .map(|entry| entry.kind.as_str().trim())
                .filter(|k| !k.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    yaml_kind_map
                        .get(&(yaml_lookup_profile.to_owned(), target.name.clone()))
                        .cloned()
                })
                .unwrap_or_default();

            BrowserSiteTarget {
                kind: target.kind.clone(),
                name: target.name.clone(),
                provider: target.provider.clone(),
                fingerprint: target.fingerprint.clone(),
                profile_id: target.profile_id.clone(),
                profile_name,
                delay,
                proxy_kind,
                resolved_leaf,
                is_current_profile,
            }
        })
        .collect();

    let all_connections: Vec<&peko_client_core::api::Connection> = connections
        .as_ref()
        .map(|c| c.connections.iter().collect())
        .unwrap_or_default();

    let site = target_host.as_ref().map(|site_host| {
        let root_domain = site_routing::registrable_domain(site_host);
        let is_ip = site_routing::is_ip_literal(site_host);

        let host_live: Vec<&peko_client_core::api::Connection> = all_connections
            .iter()
            .copied()
            .filter(|conn| connection_matches_host(connection_hostname(conn), site_host))
            .collect();
        let matching_live_full: Vec<&peko_client_core::api::Connection> =
            if let Some(caller) = caller_app.as_deref() {
                let caller_exact: Vec<&peko_client_core::api::Connection> = host_live
                    .iter()
                    .copied()
                    .filter(|conn| {
                        crate::engine::desktop_application::connection_matches_app_scope(
                            &conn.metadata,
                            caller,
                        )
                    })
                    .collect();
                if !caller_exact.is_empty() {
                    caller_exact
                } else {
                    host_live
                        .into_iter()
                        .filter(|conn| {
                            conn.metadata.process.trim().is_empty()
                                && conn.metadata.process_path.trim().is_empty()
                        })
                        .collect()
                }
            } else {
                host_live
            };
        let live_count = matching_live_full.len();
        let live_upload: u64 = matching_live_full.iter().map(|c| c.upload).sum();
        let live_download: u64 = matching_live_full.iter().map(|c| c.download).sum();
        let live_connections: Vec<BrowserConnection> = matching_live_full
            .iter()
            .rev()
            .take(MAX_LIVE_CONNECTIONS)
            .map(|c| map_connection(c, &all_profiles))
            .collect();

        let recent_history_with_proc: Vec<(Option<String>, BrowserHistoryItem)> = history
            .as_ref()
            .map(|page| {
                page.entries
                    .iter()
                    .filter(|entry| {
                        connection_matches_host(connection_hostname(&entry.connection), site_host)
                            && caller_app.as_deref().is_none_or(|caller| {
                                let proc_name = entry.connection.metadata.process.trim();
                                let proc_path = entry.connection.metadata.process_path.trim();
                                (proc_name.is_empty() && proc_path.is_empty())
                                    || crate::engine::desktop_application::connection_matches_app_scope(
                                        &entry.connection.metadata,
                                        caller,
                                    )
                            })
                    })
                    .take(MAX_HISTORY_ITEMS)
                    .map(|entry| {
                        let chains = format_display_chains(
                            &normalize_chains(&entry.connection.chains),
                            &all_profiles,
                        );
                        let policy = entry
                            .diagnostic
                            .as_ref()
                            .and_then(|d| d.policy.as_deref())
                            .map(|p| format_display_outbound(p, &all_profiles))
                            .unwrap_or_else(|| chains.first().cloned().unwrap_or_default());
                        let outbound = entry
                            .diagnostic
                            .as_ref()
                            .and_then(|d| d.outbound.as_deref())
                            .map(|o| format_display_outbound(o, &all_profiles))
                            .unwrap_or_else(|| {
                                chains.last().cloned().unwrap_or_else(|| policy.clone())
                            });
                        let proc_opt = (!entry.connection.metadata.process.trim().is_empty())
                            .then(|| entry.connection.metadata.process.as_str().to_owned());
                        (
                            proc_opt,
                            BrowserHistoryItem {
                                seq: entry.seq,
                                host: connection_hostname(&entry.connection).to_owned(),
                                outcome: entry
                                    .diagnostic
                                    .as_ref()
                                    .map(|d| format!("{:?}", d.outcome))
                                    .unwrap_or_default(),
                                outbound,
                                policy,
                                chains,
                                rule: entry.connection.rule.as_str().to_owned(),
                                rule_payload: entry.connection.rule_payload.as_str().to_owned(),
                                start: entry.connection.start.as_ref().to_owned(),
                            },
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let recent_history: Vec<BrowserHistoryItem> = recent_history_with_proc
            .iter()
            .map(|(_, item)| item.clone())
            .collect();

        let pipeline_eval = evaluate_pipeline_site_rules(
            &mode,
            &settings,
            active_profile_id,
            &active_browser_rules,
            &rows,
            &global_prepend,
            &global_append,
            site_host,
            proxies.as_ref(),
            caller_app.as_deref(),
        );

        let matching_custom_rules: Vec<BrowserCustomRule> = custom_rules
            .iter()
            .filter(|item| {
                if let SiteRuleScope::App { app } = &item.scope {
                    let Some(caller) = caller_app.as_deref() else {
                        return false;
                    };
                    if !app_scope_matches(app, caller) {
                        return false;
                    }
                }
                let kind = item.kind.as_str();
                matches!(
                    site_routing::rule_matches_host(kind, &item.payload, site_host),
                    RuleMatchKind::Match
                ) || (kind.eq_ignore_ascii_case("DOMAIN-SUFFIX")
                    && site_routing::normalize_host(
                        item.payload.trim_start_matches(['.', '+', '*']),
                    )
                    .as_deref()
                        == Some(root_domain.as_str()))
            })
            .cloned()
            .collect();

        let (
            verdict,
            evidence_source,
            effective_policy,
            effective_chains,
            effective_outbound,
            effective_rule,
            effective_rule_payload,
            certainty_note,
            intervening_opaque,
            matched_scope,
            rule_layer,
        ) = if let Some(latest) = live_connections.first() {
            let chains = latest.chains.clone();
            let policy = latest.policy.clone();
            let outbound = latest.outbound.clone();
            let verdict = site_routing::verdict_from_chain(&chains, &policy);
            let (matched_scope, rule_layer) = map_live_rule_layer(
                &mode,
                &latest.rule,
                &latest.rule_payload,
                (!latest.process.trim().is_empty()).then_some(latest.process.as_str()),
                caller_app.as_deref(),
                &settings,
                active_profile_id,
                &active_browser_rules,
                &global_prepend,
                &rows,
                &global_append,
                &pipeline_eval,
            );
            (
                verdict,
                "live".to_owned(),
                policy,
                chains,
                outbound,
                latest.rule.clone(),
                latest.rule_payload.clone(),
                None,
                Vec::new(),
                matched_scope,
                rule_layer,
            )
        } else if let Some((proc_name, latest)) = recent_history_with_proc.first() {
            let chains = latest.chains.clone();
            let policy = latest.policy.clone();
            let outbound = latest.outbound.clone();
            let verdict = site_routing::verdict_from_chain(&chains, &policy);
            let (matched_scope, rule_layer) = map_live_rule_layer(
                &mode,
                &latest.rule,
                &latest.rule_payload,
                proc_name.as_deref(),
                caller_app.as_deref(),
                &settings,
                active_profile_id,
                &active_browser_rules,
                &global_prepend,
                &rows,
                &global_append,
                &pipeline_eval,
            );
            (
                verdict,
                "history".to_owned(),
                policy,
                chains,
                outbound,
                latest.rule.clone(),
                latest.rule_payload.clone(),
                None,
                Vec::new(),
                matched_scope,
                rule_layer,
            )
        } else if !running {
            let evaluation = &pipeline_eval.eval;
            let mut chains = format_display_chains(&evaluation.chains, &all_profiles);
            let mut policy = format_display_outbound(&evaluation.policy, &all_profiles);
            let mut outbound = format_display_outbound(&evaluation.outbound, &all_profiles);
            if let Some(matched_target) = pipeline_eval.matched_target.as_ref()
                && (matched_target.kind == TargetKind::Profile
                    || (!matched_target.profile_id.is_empty()
                        && active_profile_id != Some(matched_target.profile_id.as_str())))
            {
                let label = format_target_label(matched_target, &all_profiles, active_profile_id);
                policy = label.clone();
                outbound = label.clone();
                chains = vec![label];
            }
            (
                evaluation.verdict,
                "stopped".to_owned(),
                policy,
                chains,
                outbound,
                evaluation.rule_kind.clone(),
                evaluation.rule_payload.clone(),
                Some("核心未运行，以下为基于当前规则的静态预估".to_owned()),
                evaluation.intervening_opaque.clone(),
                pipeline_eval.matched_scope.clone(),
                pipeline_eval.rule_layer,
            )
        } else if mode.eq_ignore_ascii_case("direct") || mode.eq_ignore_ascii_case("global") {
            let evaluation = &pipeline_eval.eval;
            (
                evaluation.verdict,
                "mode".to_owned(),
                format_display_outbound(&evaluation.policy, &all_profiles),
                format_display_chains(&evaluation.chains, &all_profiles),
                format_display_outbound(&evaluation.outbound, &all_profiles),
                evaluation.rule_kind.clone(),
                evaluation.rule_payload.clone(),
                None,
                Vec::new(),
                None,
                None,
            )
        } else {
            let evaluation = &pipeline_eval.eval;
            let (source, note) = match evaluation.certainty {
                RuleCertainty::Exact => ("rule_exact".to_owned(), None),
                RuleCertainty::Approximate => (
                    "rule_approx".to_owned(),
                    Some(if evaluation.intervening_opaque.is_empty() {
                        "暂未观察到此站点活跃连接，规则去向为静态预估".to_owned()
                    } else {
                        "前置包含 GEOSITE / RULE-SET 等动态规则，最终命中以真实连接为准".to_owned()
                    }),
                ),
            };
            let mut chains = format_display_chains(&evaluation.chains, &all_profiles);
            let mut policy = format_display_outbound(&evaluation.policy, &all_profiles);
            let mut outbound = format_display_outbound(&evaluation.outbound, &all_profiles);
            if let Some(matched_target) = pipeline_eval.matched_target.as_ref()
                && matched_target.kind == TargetKind::Profile
            {
                let label = format_target_label(matched_target, &all_profiles, active_profile_id);
                policy = label.clone();
                outbound = label.clone();
                chains = vec![label];
            }
            (
                evaluation.verdict,
                source,
                policy,
                chains,
                outbound,
                evaluation.rule_kind.clone(),
                evaluation.rule_payload.clone(),
                note,
                evaluation.intervening_opaque.clone(),
                pipeline_eval.matched_scope.clone(),
                pipeline_eval.rule_layer,
            )
        };

        BrowserSiteReport {
            host: site_host.clone(),
            root_domain,
            is_ip,
            verdict,
            evidence_source,
            effective_policy,
            effective_chains,
            effective_outbound,
            effective_rule,
            effective_rule_payload,
            certainty_note,
            intervening_opaque,
            pac_bypassed,
            live_connections,
            live_count,
            live_upload,
            live_download,
            recent_history,
            matching_custom_rules,
            caller_app: caller_app.clone(),
            matched_scope,
            rule_layer,
        }
    });

    let mut candidate_hosts = BTreeSet::new();
    for h in sub_hosts {
        if let Some(norm) = site_routing::normalize_host(&h)
            && target_host.as_deref() != Some(norm.as_str())
        {
            candidate_hosts.insert(norm);
        }
    }
    if let Some(site_root) = site.as_ref().map(|s| s.root_domain.as_str()) {
        for conn in &all_connections {
            if let Some(norm) = site_routing::normalize_host(connection_hostname(conn))
                && target_host.as_deref() != Some(norm.as_str())
                && site_routing::registrable_domain(&norm) == site_root
            {
                candidate_hosts.insert(norm);
            }
        }
    }

    let mut sub_host_reports: Vec<BrowserSubHostReport> = candidate_hosts
        .into_iter()
        .take(MAX_SUB_HOSTS)
        .map(|sub_host| {
            let root_domain = site_routing::registrable_domain(&sub_host);
            let live_for_sub: Vec<&peko_client_core::api::Connection> = all_connections
                .iter()
                .copied()
                .filter(|c| connection_matches_host(connection_hostname(c), &sub_host))
                .collect();
            let live_count = live_for_sub.len();
            let bytes_total: u64 = live_for_sub.iter().map(|c| c.upload + c.download).sum();

            let matching_custom = custom_rules.iter().find(|item| {
                if let SiteRuleScope::App { app } = &item.scope {
                    let Some(caller) = caller_app.as_deref() else {
                        return false;
                    };
                    if !app_scope_matches(app, caller) {
                        return false;
                    }
                }
                item.enabled
                    && matches!(
                        site_routing::rule_matches_host(&item.kind, &item.payload, &sub_host),
                        RuleMatchKind::Match
                    )
            });

            if let Some(latest) = live_for_sub.last() {
                let chains =
                    format_display_chains(&normalize_chains(&latest.chains), &all_profiles);
                let policy = chains.first().cloned().unwrap_or_default();
                let outbound = chains.last().cloned().unwrap_or_else(|| policy.clone());
                let verdict = site_routing::verdict_from_chain(&chains, &policy);
                BrowserSubHostReport {
                    host: sub_host,
                    root_domain,
                    verdict,
                    evidence_source: "live".to_owned(),
                    policy,
                    outbound,
                    chains,
                    rule: latest.rule.as_str().to_owned(),
                    rule_payload: latest.rule_payload.as_str().to_owned(),
                    live_count,
                    bytes_total,
                    has_custom_rule: matching_custom.is_some(),
                    custom_rule_id: matching_custom.map(|c| c.id.clone()),
                }
            } else {
                let pipeline_sub = evaluate_pipeline_site_rules(
                    &mode,
                    &settings,
                    active_profile_id,
                    &active_browser_rules,
                    &rows,
                    &global_prepend,
                    &global_append,
                    &sub_host,
                    proxies.as_ref(),
                    caller_app.as_deref(),
                );
                let eval = pipeline_sub.eval;
                let evidence_source = if !running {
                    "stopped"
                } else if mode.eq_ignore_ascii_case("direct") || mode.eq_ignore_ascii_case("global")
                {
                    "mode"
                } else if eval.certainty == RuleCertainty::Exact {
                    "rule_exact"
                } else {
                    "rule_approx"
                };
                let mut chains = format_display_chains(&eval.chains, &all_profiles);
                let mut policy = format_display_outbound(&eval.policy, &all_profiles);
                let mut outbound = format_display_outbound(&eval.outbound, &all_profiles);
                if let Some(matched_target) = pipeline_sub.matched_target.as_ref()
                    && (matched_target.kind == TargetKind::Profile
                        || (!running
                            && !matched_target.profile_id.is_empty()
                            && active_profile_id != Some(matched_target.profile_id.as_str())))
                {
                    let label =
                        format_target_label(matched_target, &all_profiles, active_profile_id);
                    policy = label.clone();
                    outbound = label.clone();
                    chains = vec![label];
                }
                BrowserSubHostReport {
                    host: sub_host,
                    root_domain,
                    verdict: eval.verdict,
                    evidence_source: evidence_source.to_owned(),
                    policy,
                    outbound,
                    chains,
                    rule: eval.rule_kind,
                    rule_payload: eval.rule_payload,
                    live_count: 0,
                    bytes_total: 0,
                    has_custom_rule: matching_custom.is_some(),
                    custom_rule_id: matching_custom.map(|c| c.id.clone()),
                }
            }
        })
        .collect();

    sub_host_reports.sort_by(|a, b| {
        b.live_count
            .cmp(&a.live_count)
            .then_with(|| b.has_custom_rule.cmp(&a.has_custom_rule))
            .then_with(|| a.host.cmp(&b.host))
    });

    Ok(BrowserInspectReply {
        peko,
        site,
        sub_hosts: sub_host_reports,
        groups,
        policies,
        custom_rules,
        profiles: profiles_summary,
        site_targets,
        caller_app,
        routing_pipeline_order: settings.routing_pipeline_order,
    })
}

fn default_policies() -> Vec<String> {
    ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn set_site_rule(
    shared: &Arc<Mutex<Engine>>,
    match_type: SiteMatchType,
    payload: String,
    policy: String,
    target: Option<Target>,
    close_connections: bool,
    scope: Option<SiteRuleScope>,
    caller_app: Option<String>,
) -> Result<BrowserRuleMutationReply> {
    let caller_app = normalize_caller_app(caller_app);
    let resolved_scope = resolve_site_rule_scope(scope, caller_app.as_deref())?;
    let (outcome, profile_id, api, running) = {
        let mut engine = shared.lock().await;
        engine.settings.require_mutable()?;
        let profile_id = engine.settings.active_profile.clone();
        let (raw, stored_target) = if let Some(req_target) = target {
            match req_target.kind {
                TargetKind::Direct => (
                    site_routing::build_site_rule_raw(match_type, &payload, "DIRECT")?,
                    None,
                ),
                TargetKind::Reject => (
                    site_routing::build_site_rule_raw(match_type, &payload, "REJECT")?,
                    None,
                ),
                TargetKind::Profile
                | TargetKind::Group
                | TargetKind::Node
                | TargetKind::LoadBalanceGroup => {
                    ensure!(
                        !(req_target.kind == TargetKind::Profile
                            && profile_id.as_deref() == Some(req_target.profile_id.as_str())),
                        "无需选择当前已启用的配置，请选择具体节点或策略组"
                    );
                    let active_id_str = profile_id.as_deref().unwrap_or("");
                    let active_raw = if let Some(id) = profile_id.as_deref() {
                        engine.rule_source(id)?.1
                    } else {
                        "proxies: []\nrules: []\n".to_owned()
                    };
                    let lb_groups = profile_id
                        .as_deref()
                        .and_then(|id| engine.settings.load_balance_groups.get(id))
                        .map_or(&[][..], Vec::as_slice);
                    let loaded_secondary =
                        crate::engine::desktop_application::load_secondary_profiles(
                            &engine.store,
                            Some(&engine.profiles),
                            active_id_str,
                            None,
                        );
                    let secondary_views: Vec<multi_subscription::SecondaryProfile<'_>> =
                        loaded_secondary
                            .iter()
                            .map(|(sec_id, sec_name, sec_raw)| {
                                multi_subscription::SecondaryProfile {
                                    id: sec_id.as_str(),
                                    name: sec_name.as_str(),
                                    raw: sec_raw.as_str(),
                                }
                            })
                            .collect();
                    let available = desktop_application_rules::targets_with_context(
                        &active_raw,
                        lb_groups,
                        &secondary_views,
                    )?;
                    let norm_profile_id =
                        if profile_id.as_deref() == Some(req_target.profile_id.as_str()) {
                            ""
                        } else {
                            req_target.profile_id.as_str()
                        };
                    let canonical = available
                        .into_iter()
                        .find(|candidate| match req_target.kind {
                            TargetKind::Profile => {
                                candidate.kind == TargetKind::Profile
                                    && candidate.profile_id == req_target.profile_id
                            }
                            TargetKind::LoadBalanceGroup => {
                                candidate.kind == TargetKind::LoadBalanceGroup
                                    && candidate.name == req_target.name
                            }
                            TargetKind::Group | TargetKind::Node => {
                                candidate.kind == req_target.kind
                                    && candidate.name == req_target.name
                                    && candidate.profile_id == norm_profile_id
                                    && (req_target.fingerprint.is_empty()
                                        || candidate.fingerprint == req_target.fingerprint)
                            }
                            TargetKind::Follow | TargetKind::Direct | TargetKind::Reject => false,
                        })
                        .context("所选代理配置或节点不存在，请刷新后重试")?;
                    let sanitized_profile_label: String;
                    let policy_label = if canonical.kind == TargetKind::Profile {
                        let cleaned: String = canonical
                            .name
                            .chars()
                            .map(|ch| {
                                if matches!(ch, ',' | '\n' | '\r' | '\0') {
                                    ' '
                                } else {
                                    ch
                                }
                            })
                            .collect();
                        let trimmed = cleaned.trim();
                        sanitized_profile_label = if trimmed.is_empty() {
                            "PROFILE".to_owned()
                        } else {
                            trimmed.to_owned()
                        };
                        sanitized_profile_label.as_str()
                    } else {
                        canonical.name.as_str()
                    };
                    let raw =
                        site_routing::build_site_rule_raw(match_type, &payload, policy_label)?;
                    (raw, Some(canonical))
                }
                TargetKind::Follow => anyhow::bail!("请选择有效的代理目标"),
            }
        } else {
            let raw = site_routing::build_site_rule_raw(match_type, &payload, &policy)?;
            let valid_policies = if let Some(id) = profile_id.as_deref() {
                engine.rule_document(id)?.policies
            } else {
                default_policies()
            };
            ensure!(
                valid_policies.iter().any(|p| p == policy.trim()),
                "当前订阅中不存在策略“{}”",
                policy.trim()
            );
            (raw, None)
        };
        let mut browser_rules = engine.settings.browser_site_rules.clone();
        let outcome = upsert_scoped_browser_site_rule(
            &mut browser_rules,
            raw,
            stored_target,
            resolved_scope.clone(),
        )?;
        engine.save_browser_site_rules(browser_rules).await?;
        engine.invalidate_views();
        (
            outcome,
            profile_id.unwrap_or_default(),
            engine.api.clone(),
            engine.running(),
        )
    };

    let closed_connections = if close_connections && running {
        close_matching_connections(
            &api,
            &outcome.rule,
            Some(&resolved_scope),
            caller_app.as_deref(),
        )
        .await
    } else {
        0
    };

    Ok(BrowserRuleMutationReply {
        rule_id: outcome.id,
        rule: outcome.rule,
        updated: outcome.updated,
        profile_id,
        closed_connections,
    })
}

pub(super) async fn remove_site_rule(
    shared: &Arc<Mutex<Engine>>,
    rule_id: String,
    close_connections: bool,
) -> Result<BrowserRuleMutationReply> {
    let (removed_rule, profile_id, api, running) = {
        let mut engine = shared.lock().await;
        engine.settings.require_mutable()?;
        let profile_id = engine.settings.active_profile.clone();
        let mut browser_rules = engine.settings.browser_site_rules.clone();
        let (removed_id, removed_rule_raw, removed_scope) = if let Some(removed) =
            site_routing::remove_browser_site_rule(&mut browser_rules, &rule_id)
        {
            engine.save_browser_site_rules(browser_rules).await?;
            (removed.id, removed.rule, Some(removed.scope))
        } else {
            let active_id = profile_id.clone().context("尚未选择活跃订阅配置")?;
            let document = engine.rule_document(&active_id)?;
            let mut draft =
                (*ProfileRules::for_profile(&engine.settings, &active_id, document.builtin))
                    .clone();
            let stripped = rule_id.strip_prefix("c:").unwrap_or(&rule_id);
            let index = draft
                .custom
                .iter()
                .position(|item| item.id == stripped)
                .context("未找到对应的自定义网站规则")?;
            let removed = draft.custom.remove(index);
            let order_key = format!("c:{}", removed.id);
            draft.order.retain(|id| id != &order_key);
            draft.validate()?;
            engine.save_profile_rules(&active_id, draft).await?;
            (removed.id, removed.rule, None)
        };
        engine.invalidate_views();
        (
            (removed_id, removed_rule_raw, removed_scope),
            profile_id.unwrap_or_default(),
            engine.api.clone(),
            engine.running(),
        )
    };

    let closed_connections = if close_connections && running {
        close_matching_connections(&api, &removed_rule.1, removed_rule.2.as_ref(), None).await
    } else {
        0
    };

    Ok(BrowserRuleMutationReply {
        rule_id: removed_rule.0,
        rule: removed_rule.1,
        updated: true,
        profile_id,
        closed_connections,
    })
}

pub(super) async fn toggle_site_rule(
    shared: &Arc<Mutex<Engine>>,
    rule_id: String,
    enabled: bool,
    close_connections: bool,
) -> Result<BrowserRuleMutationReply> {
    let (toggled_rule, profile_id, api, running) = {
        let mut engine = shared.lock().await;
        engine.settings.require_mutable()?;
        let profile_id = engine.settings.active_profile.clone();
        let stripped = rule_id.strip_prefix("c:").unwrap_or(&rule_id);
        let toggled = if let Some(index) = engine
            .settings
            .browser_site_rules
            .iter()
            .position(|item| item.id == stripped)
        {
            let mut browser_rules = engine.settings.browser_site_rules.clone();
            browser_rules[index].enabled = enabled;
            let snapshot = (
                browser_rules[index].id.clone(),
                browser_rules[index].rule.clone(),
                Some(browser_rules[index].scope.clone()),
            );
            engine.save_browser_site_rules(browser_rules).await?;
            snapshot
        } else {
            let active_id = profile_id.clone().context("尚未选择活跃订阅配置")?;
            let document = engine.rule_document(&active_id)?;
            let mut draft =
                (*ProfileRules::for_profile(&engine.settings, &active_id, document.builtin))
                    .clone();
            let index = draft
                .custom
                .iter()
                .position(|item| item.id == stripped)
                .context("未找到对应的自定义网站规则")?;
            if enabled {
                let (rows, _) = document.rows_for(&draft, engine.settings.geo_source);
                let row_id = format!("c:{stripped}");
                rule_manager::ensure_unique_enabled(
                    &rows,
                    &draft.custom[index].rule,
                    Some(&row_id),
                )?;
            }
            draft.custom[index].enabled = enabled;
            let snapshot = (
                draft.custom[index].id.clone(),
                draft.custom[index].rule.clone(),
                None,
            );
            draft.validate()?;
            engine.save_profile_rules(&active_id, draft).await?;
            snapshot
        };
        engine.invalidate_views();
        (
            toggled,
            profile_id.unwrap_or_default(),
            engine.api.clone(),
            engine.running(),
        )
    };

    let closed_connections = if close_connections && running {
        close_matching_connections(&api, &toggled_rule.1, toggled_rule.2.as_ref(), None).await
    } else {
        0
    };

    Ok(BrowserRuleMutationReply {
        rule_id: toggled_rule.0,
        rule: toggled_rule.1,
        updated: true,
        profile_id,
        closed_connections,
    })
}

async fn close_matching_connections(
    api: &peko_client_core::api::Api,
    rule: &str,
    scope: Option<&SiteRuleScope>,
    caller_app: Option<&str>,
) -> usize {
    let Ok(Ok(conns)) = tokio::time::timeout(
        Duration::from_secs(2),
        api.get::<Connections>("connections"),
    )
    .await
    else {
        return 0;
    };
    let scoped_app = match scope {
        Some(SiteRuleScope::App { app }) => {
            let trimmed = app.trim();
            (!trimmed.is_empty()).then_some(trimmed).or(caller_app)
        }
        _ => None,
    };
    let mut closed = 0usize;
    for conn in &conns.connections {
        let host = connection_hostname(conn);
        let app_matches = scoped_app.is_none_or(|app| {
            crate::engine::desktop_application::connection_matches_app_scope(&conn.metadata, app)
        });
        if app_matches
            && !host.is_empty()
            && site_routing::rule_matches_connection_host(rule, host)
            && tokio::time::timeout(Duration::from_secs(1), api.close_connection(&conn.id))
                .await
                .is_ok_and(|res| res.is_ok())
        {
            closed += 1;
        }
    }
    closed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Command, Owner, dispatch};
    use crate::engine::test_support::fixture_with_validator;
    use peko_client_core::claude_check::protection::{Previous, Protection};
    use peko_client_core::config::{Profile, Store};

    fn test_engine_with_profile() -> (tempfile::TempDir, Arc<Mutex<Engine>>, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let profile_id = uuid::Uuid::new_v4().to_string();
        let profile = Profile {
            id: profile_id.clone(),
            name: "Test Sub".into(),
            source: "https://example.invalid/sub".into(),
            updated: 0,
            usage: None,
            builtin: false,
            age_secret_key: None,
        };
        let yaml = "proxies:\n  - {name: NodeA, type: trojan, server: 1.1.1.1, port: 443, password: pw}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [NodeA]}\nrules:\n  - DOMAIN-SUFFIX,github.com,Proxy\n  - MATCH,DIRECT\n";
        std::fs::write(store.profile_path(&profile_id).unwrap(), yaml).unwrap();
        let mut engine = fixture_with_validator(store);
        engine.profiles.push(profile);
        engine.settings.active_profile = Some(profile_id.clone());
        (dir, Arc::new(Mutex::new(engine)), profile_id)
    }

    #[tokio::test]
    async fn inspect_reports_stopped_core_and_site_rule_crud_updates_draft() {
        let (_dir, shared, profile_id) = test_engine_with_profile();

        let initial = inspect(
            &shared,
            Owner::Daemon,
            Some("gist.github.com".into()),
            Some("https://gist.github.com/test".into()),
            vec!["avatars.githubusercontent.com".into()],
            None,
        )
        .await
        .unwrap();
        assert!(!initial.peko.running);
        let site = initial.site.unwrap();
        assert_eq!(site.host, "gist.github.com");
        assert_eq!(site.root_domain, "github.com");
        assert_eq!(site.evidence_source, "stopped");
        assert_eq!(site.effective_policy, "Proxy");
        assert_eq!(initial.sub_hosts.len(), 1);
        assert_eq!(initial.sub_hosts[0].host, "avatars.githubusercontent.com");

        let created = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "github.com".into(),
            "DIRECT".into(),
            None,
            true,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(created.profile_id, profile_id);
        assert_eq!(created.rule, "DOMAIN-SUFFIX,github.com,DIRECT");
        assert!(!created.updated);

        let after_set = inspect(
            &shared,
            Owner::Daemon,
            Some("gist.github.com".into()),
            None,
            vec![],
            None,
        )
        .await
        .unwrap();
        let site = after_set.site.unwrap();
        assert_eq!(site.effective_policy, "DIRECT");
        assert_eq!(site.verdict, RouteVerdict::Direct);
        assert_eq!(site.matching_custom_rules.len(), 1);

        let toggled = toggle_site_rule(&shared, created.rule_id.clone(), false, true)
            .await
            .unwrap();
        assert!(toggled.updated);

        let after_disable = inspect(
            &shared,
            Owner::Daemon,
            Some("gist.github.com".into()),
            None,
            vec![],
            None,
        )
        .await
        .unwrap();
        assert_eq!(after_disable.site.unwrap().effective_policy, "Proxy");

        let removed = remove_site_rule(&shared, created.rule_id, true)
            .await
            .unwrap();
        assert!(removed.updated);
        assert!(
            inspect(&shared, Owner::Daemon, None, None, vec![], None)
                .await
                .unwrap()
                .custom_rules
                .is_empty()
        );
        let non_http = inspect(
            &shared,
            Owner::Daemon,
            None,
            Some("chrome://extensions".into()),
            vec![],
            None,
        )
        .await
        .unwrap();
        assert!(non_http.site.is_none());
    }

    #[tokio::test]
    async fn claude_protection_allows_browser_inspect_and_blocks_site_rule_mutations() {
        let (_dir, shared, _) = test_engine_with_profile();
        {
            let mut engine = shared.lock().await;
            engine.settings.claude_protection = Some(Arc::new(Protection::new(
                uuid::Uuid::new_v4().to_string(),
                "guard".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: peko_client_core::model::ProxyMode::Off,
                    selectors: Default::default(),
                },
            )));
        }

        let inspect_res = dispatch::execute(
            &shared,
            Command::BrowserInspect {
                host: Some("github.com".into()),
                url: None,
                sub_hosts: vec![],
                caller_app: None,
            },
            Owner::Daemon,
            None,
        )
        .await;
        assert!(inspect_res.is_ok());

        let set_res = dispatch::execute(
            &shared,
            Command::BrowserSiteRuleSet {
                match_type: SiteMatchType::DomainSuffix,
                payload: "github.com".into(),
                policy: "DIRECT".into(),
                target: None,
                close_connections: true,
                scope: None,
                caller_app: None,
            },
            Owner::Daemon,
            None,
        )
        .await;
        assert!(set_res.is_err());

        let remove_res = dispatch::execute(
            &shared,
            Command::BrowserSiteRuleRemove {
                rule_id: "missing".into(),
                close_connections: true,
            },
            Owner::Daemon,
            None,
        )
        .await;
        assert!(remove_res.is_err());
    }

    #[tokio::test]
    async fn browser_site_rules_override_global_prepend_and_persist_in_portable_backup() {
        let (_dir, shared, _profile_id) = test_engine_with_profile();
        {
            let engine = shared.lock().await;
            std::fs::write(
                engine.store.root.join("merge.yaml"),
                "prepend-rules:\n  - DOMAIN-SUFFIX,github.com,Proxy\n",
            )
            .unwrap();
        }
        {
            let mut engine = shared.lock().await;
            engine.settings.global_override_enabled = true;
        }

        let created = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "github.com".into(),
            "DIRECT".into(),
            None,
            true,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(created.rule, "DOMAIN-SUFFIX,github.com,DIRECT");

        let reply = inspect(
            &shared,
            Owner::Daemon,
            Some("gist.github.com".into()),
            None,
            vec![],
            None,
        )
        .await
        .unwrap();
        let site = reply.site.unwrap();
        assert_eq!(site.effective_policy, "DIRECT");
        assert_eq!(site.verdict, RouteVerdict::Direct);

        let engine = shared.lock().await;
        assert_eq!(engine.settings.browser_site_rules.len(), 1);
        let snapshot = peko_client_core::config::backup::PortableSnapshot::from_store(
            &engine.store,
            &engine.settings,
        )
        .unwrap();
        let portable_rules = snapshot.settings.unwrap().browser_site_rules;
        assert_eq!(portable_rules, engine.settings.browser_site_rules);
    }

    #[tokio::test]
    async fn inspect_lists_multi_profile_targets_and_set_site_rule_compiles_secondary_routes() {
        let (_dir, shared, primary_id) = test_engine_with_profile();
        let sec_id = uuid::Uuid::new_v4().to_string();
        let sec_yaml = "proxies:\n  - {name: SecNode, type: trojan, server: 2.2.2.2, port: 443, password: pw}\nproxy-groups:\n  - {name: SecGroup, type: select, proxies: [SecNode]}\nrules:\n  - MATCH,SecGroup\n";
        {
            let mut engine = shared.lock().await;
            std::fs::write(engine.store.profile_path(&sec_id).unwrap(), sec_yaml).unwrap();
            engine.profiles.push(Profile {
                id: sec_id.clone(),
                name: "AirportB".into(),
                source: "https://example.invalid/sec".into(),
                updated: 0,
                usage: None,
                builtin: false,
                age_secret_key: None,
            });
        }

        let initial = inspect(
            &shared,
            Owner::Daemon,
            Some("claude.ai".into()),
            None,
            vec![],
            None,
        )
        .await
        .unwrap();
        assert_eq!(initial.profiles.len(), 2);
        assert!(
            initial.site_targets.iter().any(|t| {
                t.is_current_profile && t.kind == TargetKind::Group && t.name == "Proxy"
            })
        );
        assert!(
            initial.site_targets.iter().any(|t| {
                t.is_current_profile && t.kind == TargetKind::Node && t.name == "NodeA"
            })
        );
        let sec_profile_target = initial
            .site_targets
            .iter()
            .find(|t| {
                !t.is_current_profile && t.kind == TargetKind::Profile && t.profile_id == sec_id
            })
            .cloned()
            .unwrap();
        let sec_node_target = initial
            .site_targets
            .iter()
            .find(|t| {
                !t.is_current_profile
                    && t.kind == TargetKind::Node
                    && t.profile_id == sec_id
                    && t.name == "SecNode"
            })
            .cloned()
            .unwrap();

        set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "claude.ai".into(),
            String::new(),
            Some(Target {
                kind: sec_profile_target.kind,
                name: sec_profile_target.name,
                provider: String::new(),
                fingerprint: String::new(),
                profile_id: sec_profile_target.profile_id,
            }),
            true,
            None,
            None,
        )
        .await
        .unwrap();

        set_site_rule(
            &shared,
            SiteMatchType::Domain,
            "api.openai.com".into(),
            String::new(),
            Some(Target {
                kind: sec_node_target.kind,
                name: sec_node_target.name,
                provider: String::new(),
                fingerprint: sec_node_target.fingerprint,
                profile_id: sec_node_target.profile_id,
            }),
            true,
            None,
            None,
        )
        .await
        .unwrap();

        let after_profile = inspect(
            &shared,
            Owner::Daemon,
            Some("claude.ai".into()),
            None,
            vec![],
            None,
        )
        .await
        .unwrap();
        let claude_site = after_profile.site.unwrap();
        assert_eq!(claude_site.verdict, RouteVerdict::Proxy);
        assert_eq!(claude_site.effective_outbound, "AirportB · 完整规则");
        assert_eq!(claude_site.matching_custom_rules.len(), 1);
        assert_eq!(
            claude_site.matching_custom_rules[0].target_label,
            "AirportB · 完整规则"
        );

        let after_node = inspect(
            &shared,
            Owner::Daemon,
            Some("api.openai.com".into()),
            None,
            vec![],
            None,
        )
        .await
        .unwrap();
        let openai_site = after_node.site.unwrap();
        assert_eq!(openai_site.verdict, RouteVerdict::Proxy);
        assert_eq!(openai_site.effective_outbound, "AirportB · SecNode");

        let engine = shared.lock().await;
        let raw = std::fs::read_to_string(engine.store.profile_path(&primary_id).unwrap()).unwrap();
        let compiled = engine
            .profile_payload(&raw, &engine.settings, &primary_id)
            .unwrap();
        assert!(compiled.ordinary.contains("peko-sub-"));
        assert!(compiled.ordinary.contains("-entry"));
        assert!(compiled.ordinary.contains("-SecNode"));
    }

    #[tokio::test]
    async fn pipeline_order_and_scoped_site_rules_evaluate_and_dedup_cleanly() {
        use peko_client_core::desktop_application_rules::{AppCustomRule, GLOBAL_PROFILE_ID};

        let (_dir, shared, primary_id) = test_engine_with_profile();

        // 1. Add Global, Chrome App, Arc App, and Pinned rules for the same payload without cross-scope overwrite.
        let global_res = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "example.com".into(),
            "Proxy".into(),
            None,
            false,
            Some(SiteRuleScope::Global),
            None,
        )
        .await
        .unwrap();
        let chrome_res = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "example.com".into(),
            "REJECT".into(),
            None,
            false,
            Some(SiteRuleScope::App { app: String::new() }),
            Some("Google Chrome".into()),
        )
        .await
        .unwrap();
        let arc_res = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "example.com".into(),
            "DIRECT".into(),
            None,
            false,
            Some(SiteRuleScope::App { app: "Arc".into() }),
            Some("Arc".into()),
        )
        .await
        .unwrap();
        assert_ne!(global_res.rule_id, chrome_res.rule_id);
        assert_ne!(chrome_res.rule_id, arc_res.rule_id);
        assert!(!global_res.updated && !chrome_res.updated && !arc_res.updated);

        // Updating Chrome rule updates in-place without clobbering Global or Arc.
        let chrome_upd = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "example.com".into(),
            "DIRECT".into(),
            None,
            false,
            Some(SiteRuleScope::App {
                app: "Google Chrome".into(),
            }),
            Some("Google Chrome".into()),
        )
        .await
        .unwrap();
        assert_eq!(chrome_upd.rule_id, chrome_res.rule_id);
        assert!(chrome_upd.updated);

        // Missing app name on Scope::App must error.
        let err = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "bad.example".into(),
            "DIRECT".into(),
            None,
            false,
            Some(SiteRuleScope::App { app: String::new() }),
            None,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("应用名称"));

        // 2. Verify order sensitivity: Default -> Chrome hits AppSite (DIRECT),
        //    GlobalSiteBeforeAppSite -> Chrome hits GlobalSite (Proxy),
        //    Pinned -> beats everything!
        let chrome_default = inspect(
            &shared,
            Owner::Daemon,
            Some("sub.example.com".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap();
        assert_eq!(
            chrome_default.routing_pipeline_order,
            RoutingPipelineOrder::Default
        );
        let site = chrome_default.site.unwrap();
        assert_eq!(site.effective_policy, "DIRECT");
        assert_eq!(site.rule_layer, Some(PolicyBlock::AppSite));
        assert_eq!(
            site.matched_scope,
            Some(SiteRuleScope::App {
                app: "Google Chrome".into(),
            })
        );
        assert_eq!(site.caller_app.as_deref(), Some("Google Chrome"));

        {
            let mut engine = shared.lock().await;
            engine
                .set_routing_pipeline_order(RoutingPipelineOrder::GlobalSiteBeforeAppSite)
                .await
                .unwrap();
        }
        let chrome_global_first = inspect(
            &shared,
            Owner::Daemon,
            Some("sub.example.com".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap();
        let site = chrome_global_first.site.unwrap();
        assert_eq!(site.effective_policy, "Proxy");
        assert_eq!(site.rule_layer, Some(PolicyBlock::GlobalSite));
        assert_eq!(site.matched_scope, Some(SiteRuleScope::Global));

        let pinned_res = set_site_rule(
            &shared,
            SiteMatchType::DomainSuffix,
            "example.com".into(),
            "REJECT".into(),
            None,
            false,
            Some(SiteRuleScope::Pinned),
            None,
        )
        .await
        .unwrap();
        assert!(!pinned_res.updated);
        let pinned_win = inspect(
            &shared,
            Owner::Daemon,
            Some("sub.example.com".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap();
        let site = pinned_win.site.unwrap();
        assert_eq!(site.effective_policy, "REJECT");
        assert_eq!(site.rule_layer, Some(PolicyBlock::Pinned));
        assert_eq!(site.matched_scope, Some(SiteRuleScope::Pinned));

        // 3. Test AppDefault ForceOutbound vs FollowRules and AppDefaultBeforeGlobalSite.
        {
            let mut engine = shared.lock().await;
            engine.settings.browser_site_rules.clear();
            let mut app_rule = Rule::exact(
                "/Applications/Google Chrome.app",
                Target {
                    kind: TargetKind::Group,
                    name: "Proxy".into(),
                    provider: String::new(),
                    fingerprint: String::new(),
                    profile_id: String::new(),
                },
                true,
            );
            app_rule.match_mode = desktop_application_rules::MatchMode::ProcessName;
            app_rule.route_mode = RouteMode::ForceOutbound;
            app_rule.custom_rules.push(AppCustomRule {
                kind: "DOMAIN".into(),
                value: "appcustom.test".into(),
                target: Target {
                    kind: TargetKind::Direct,
                    name: String::new(),
                    provider: String::new(),
                    fingerprint: String::new(),
                    profile_id: String::new(),
                },
                reject_missing: true,
            });
            engine
                .settings
                .desktop_application_rules
                .insert(GLOBAL_PROFILE_ID.into(), Arc::new(vec![app_rule]));
            engine.settings.routing_pipeline_order =
                RoutingPipelineOrder::AppDefaultBeforeGlobalSite;
            std::fs::write(
                engine.store.profile_path(&primary_id).unwrap(),
                "proxies:\n  - {name: NodeA, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-128-gcm, password: secret}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [NodeA]}\n  - {name: AltGroup, type: select, proxies: [NodeA]}\nrules:\n  - DOMAIN,direct-site.test,DIRECT\n  - DOMAIN,sub-proxy.test,AltGroup\n  - MATCH,AltGroup\n",
            )
            .unwrap();
        }
        set_site_rule(
            &shared,
            SiteMatchType::Domain,
            "global.test".into(),
            "DIRECT".into(),
            None,
            false,
            Some(SiteRuleScope::Global),
            None,
        )
        .await
        .unwrap();

        // ForceOutbound terminates BEFORE GlobalSite when order is AppDefaultBeforeGlobalSite.
        let force_global = inspect(
            &shared,
            Owner::Daemon,
            Some("global.test".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap()
        .site
        .unwrap();
        assert_eq!(force_global.effective_policy, "Proxy");
        assert_eq!(force_global.rule_layer, Some(PolicyBlock::AppDefault));

        // App custom_rules terminate in AppSite before AppDefault.
        let app_custom = inspect(
            &shared,
            Owner::Daemon,
            Some("appcustom.test".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap()
        .site
        .unwrap();
        assert_eq!(app_custom.effective_policy, "DIRECT");
        assert_eq!(app_custom.rule_layer, Some(PolicyBlock::AppSite));

        // Switch Chrome rule to FollowRules -> GlobalSite wins for global.test, DIRECT stays DIRECT in Subscription,
        // and AltGroup in Subscription is rewritten to Proxy!
        {
            let mut engine = shared.lock().await;
            let rules = Arc::make_mut(
                engine
                    .settings
                    .desktop_application_rules
                    .get_mut(GLOBAL_PROFILE_ID)
                    .unwrap(),
            );
            rules[0].route_mode = RouteMode::FollowRules;
        }
        let follow_global = inspect(
            &shared,
            Owner::Daemon,
            Some("global.test".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap()
        .site
        .unwrap();
        assert_eq!(follow_global.effective_policy, "DIRECT");
        assert_eq!(follow_global.rule_layer, Some(PolicyBlock::GlobalSite));

        let follow_direct_sub = inspect(
            &shared,
            Owner::Daemon,
            Some("direct-site.test".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap()
        .site
        .unwrap();
        assert_eq!(follow_direct_sub.effective_policy, "DIRECT");
        assert_eq!(
            follow_direct_sub.rule_layer,
            Some(PolicyBlock::Subscription)
        );

        let follow_rewritten_sub = inspect(
            &shared,
            Owner::Daemon,
            Some("sub-proxy.test".into()),
            None,
            vec![],
            Some("Google Chrome".into()),
        )
        .await
        .unwrap()
        .site
        .unwrap();
        assert_eq!(follow_rewritten_sub.effective_policy, "Proxy");
        assert_eq!(
            follow_rewritten_sub.rule_layer,
            Some(PolicyBlock::Subscription)
        );
    }

    #[tokio::test]
    async fn app_site_follow_target_reenters_follow_tail_across_all_pipeline_orders() {
        use peko_client_core::desktop_application_rules::{AppCustomRule, GLOBAL_PROFILE_ID};

        let (_dir, shared, primary_id) = test_engine_with_profile();
        {
            let mut engine = shared.lock().await;
            std::fs::write(
                engine.store.profile_path(&primary_id).unwrap(),
                "proxies:\n  - {name: NodeA, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-128-gcm, password: secret}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [NodeA]}\n  - {name: SubTail, type: select, proxies: [NodeA]}\nrules:\n  - MATCH,SubTail\n",
            )
            .unwrap();

            // ForceOutbound AppDefault would send everything to Proxy unless Follow jumps to follow_tail.
            let mut app_rule = Rule::exact(
                "/Applications/Google Chrome.app",
                Target {
                    kind: TargetKind::Group,
                    name: "Proxy".into(),
                    provider: String::new(),
                    fingerprint: String::new(),
                    profile_id: String::new(),
                },
                true,
            );
            app_rule.match_mode = desktop_application_rules::MatchMode::ProcessName;
            app_rule.route_mode = RouteMode::ForceOutbound;
            app_rule.custom_rules = vec![
                AppCustomRule {
                    kind: "DOMAIN".into(),
                    value: "custom-follow-global.test".into(),
                    target: Target::default(),
                    reject_missing: true,
                },
                AppCustomRule {
                    kind: "DOMAIN".into(),
                    value: "custom-follow-sub.test".into(),
                    target: Target::default(),
                    reject_missing: true,
                },
            ];
            engine
                .settings
                .desktop_application_rules
                .insert(GLOBAL_PROFILE_ID.into(), Arc::new(vec![app_rule]));

            engine.settings.browser_site_rules = vec![
                BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN,site-follow-global.test,DIRECT".into(),
                    enabled: true,
                    target: Some(Target::default()),
                    scope: SiteRuleScope::App {
                        app: "Google Chrome".into(),
                    },
                },
                BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN,site-follow-sub.test,DIRECT".into(),
                    enabled: true,
                    target: Some(Target::default()),
                    scope: SiteRuleScope::App {
                        app: "Google Chrome".into(),
                    },
                },
                BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN,custom-follow-global.test,DIRECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::Global,
                },
                BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN,site-follow-global.test,DIRECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::Global,
                },
            ];
        }

        // Default & AppDefaultBeforeGlobalSite: Follow in both AppCustomRule and SiteRuleScope::App
        // evaluates GlobalSite first (hitting DIRECT/GlobalSite), then Subscription (SubTail/Subscription),
        // never falling into ForceOutbound AppDefault (Proxy).
        for order in [
            RoutingPipelineOrder::Default,
            RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
        ] {
            {
                shared.lock().await.settings.routing_pipeline_order = order;
            }
            for host in ["custom-follow-global.test", "site-follow-global.test"] {
                let site = inspect(
                    &shared,
                    Owner::Daemon,
                    Some(host.into()),
                    None,
                    vec![],
                    Some("Google Chrome".into()),
                )
                .await
                .unwrap()
                .site
                .unwrap();
                assert_eq!(site.effective_policy, "DIRECT", "{order:?} / {host}");
                assert_eq!(
                    site.rule_layer,
                    Some(PolicyBlock::GlobalSite),
                    "{order:?} / {host}"
                );
                assert_eq!(site.matched_scope, Some(SiteRuleScope::Global));
            }
            for host in ["custom-follow-sub.test", "site-follow-sub.test"] {
                let site = inspect(
                    &shared,
                    Owner::Daemon,
                    Some(host.into()),
                    None,
                    vec![],
                    Some("Google Chrome".into()),
                )
                .await
                .unwrap()
                .site
                .unwrap();
                assert_eq!(site.effective_policy, "SubTail", "{order:?} / {host}");
                assert_eq!(
                    site.rule_layer,
                    Some(PolicyBlock::Subscription),
                    "{order:?} / {host}"
                );
            }
        }

        // GlobalSiteBeforeAppSite: follow_tail evaluates only Subscription (verified directly on helper,
        // and via full inspect for sub-only hosts bypassing ForceOutbound AppDefault).
        {
            shared.lock().await.settings.routing_pipeline_order =
                RoutingPipelineOrder::GlobalSiteBeforeAppSite;
        }
        let sub_only_eval = evaluate_follow_tail(
            RoutingPipelineOrder::GlobalSiteBeforeAppSite,
            &[],
            &["DOMAIN,custom-follow-global.test,REJECT".into()],
            &[],
            &[],
            "custom-follow-global.test",
            None,
            Vec::new(),
        );
        assert_eq!(sub_only_eval.rule_layer, None);

        for host in ["custom-follow-sub.test", "site-follow-sub.test"] {
            let site = inspect(
                &shared,
                Owner::Daemon,
                Some(host.into()),
                None,
                vec![],
                Some("Google Chrome".into()),
            )
            .await
            .unwrap()
            .site
            .unwrap();
            assert_eq!(
                site.effective_policy, "SubTail",
                "GlobalSiteBeforeAppSite / {host}"
            );
            assert_eq!(site.rule_layer, Some(PolicyBlock::Subscription));
        }
    }
}
