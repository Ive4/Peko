//! Browser companion inspect & dynamic per-site rule handlers.
use super::Owner;
use crate::engine::Engine;
use anyhow::{Context, Result, ensure};
use peko_client_core::{
    active_route,
    api::{ConfigStatus, Connections, HistoryQuery, Proxies},
    config::{AccentColor, ThemeMode, overrides::GlobalOverride},
    connection::hostname as connection_hostname,
    pac_rules::Decision,
    rule_manager::{self, ProfileRules, Row, Source},
    site_routing::{self, RouteVerdict, RuleCertainty, RuleMatchKind, SiteMatchType},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::sync::Mutex;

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
    }
}

fn format_custom_rule(position: usize, row: &Row) -> Option<BrowserCustomRule> {
    if row.source != Source::Custom {
        return None;
    }
    let id = row.id.strip_prefix("c:")?.to_owned();
    Some(format_custom_rule_parts(
        id,
        row.raw.as_ref().to_owned(),
        row.enabled,
        row.duplicate,
        position,
    ))
}

fn browser_rule_policy_supported(rule: &str, policies: &[String]) -> bool {
    let Ok(parts) = rule_manager::parts(rule) else {
        return false;
    };
    policies.iter().any(|p| p == parts.policy)
        || matches!(parts.policy, "COMPATIBLE" | "PASS-RULE" | "GLOBAL")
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

fn map_connection(conn: &peko_client_core::api::Connection) -> BrowserConnection {
    let chains = normalize_chains(&conn.chains);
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

pub(super) async fn inspect(
    shared: &Arc<Mutex<Engine>>,
    owner: Owner,
    host: Option<String>,
    url: Option<String>,
    sub_hosts: Vec<String>,
) -> Result<BrowserInspectReply> {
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
    ) = {
        let engine = shared.lock().await;
        let running = engine.running();
        let diagnostics_enabled = engine.request_diagnostics_enabled();
        let settings = engine.settings.clone();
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

    let active_browser_rules: Vec<rule_manager::CustomRule> = settings
        .browser_site_rules
        .iter()
        .filter(|rule| rule.enabled && browser_rule_policy_supported(&rule.rule, &policies))
        .cloned()
        .collect();

    let mut custom_rules: Vec<BrowserCustomRule> = settings
        .browser_site_rules
        .iter()
        .enumerate()
        .map(|(idx, rule)| {
            format_custom_rule_parts(
                rule.id.clone(),
                rule.rule.clone(),
                rule.enabled && browser_rule_policy_supported(&rule.rule, &policies),
                false,
                idx + 1,
            )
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

    let all_connections: Vec<&peko_client_core::api::Connection> = connections
        .as_ref()
        .map(|c| c.connections.iter().collect())
        .unwrap_or_default();

    let site = target_host.as_ref().map(|site_host| {
        let root_domain = site_routing::registrable_domain(site_host);
        let is_ip = site_routing::is_ip_literal(site_host);

        let matching_live_full: Vec<&peko_client_core::api::Connection> = all_connections
            .iter()
            .copied()
            .filter(|conn| connection_matches_host(connection_hostname(conn), site_host))
            .collect();
        let live_count = matching_live_full.len();
        let live_upload: u64 = matching_live_full.iter().map(|c| c.upload).sum();
        let live_download: u64 = matching_live_full.iter().map(|c| c.download).sum();
        let live_connections: Vec<BrowserConnection> = matching_live_full
            .iter()
            .rev()
            .take(MAX_LIVE_CONNECTIONS)
            .map(|c| map_connection(c))
            .collect();

        let recent_history: Vec<BrowserHistoryItem> = history
            .as_ref()
            .map(|page| {
                page.entries
                    .iter()
                    .filter(|entry| {
                        connection_matches_host(connection_hostname(&entry.connection), site_host)
                    })
                    .take(MAX_HISTORY_ITEMS)
                    .map(|entry| {
                        let chains = normalize_chains(&entry.connection.chains);
                        let policy = entry
                            .diagnostic
                            .as_ref()
                            .and_then(|d| d.policy.as_deref())
                            .map(str::to_owned)
                            .unwrap_or_else(|| chains.first().cloned().unwrap_or_default());
                        let outbound = entry
                            .diagnostic
                            .as_ref()
                            .and_then(|d| d.outbound.as_deref())
                            .map(str::to_owned)
                            .unwrap_or_else(|| {
                                chains.last().cloned().unwrap_or_else(|| policy.clone())
                            });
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
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let evaluation = site_routing::evaluate_site_rules(
            &mode,
            &active_browser_rules,
            &rows,
            &global_prepend,
            &global_append,
            site_host,
            proxies.as_ref(),
        );

        let matching_custom_rules: Vec<BrowserCustomRule> = custom_rules
            .iter()
            .filter(|item| {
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
        ) = if let Some(latest) = live_connections.first() {
            let chains = latest.chains.clone();
            let policy = latest.policy.clone();
            let outbound = latest.outbound.clone();
            let verdict = site_routing::verdict_from_chain(&chains, &policy);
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
            )
        } else if let Some(latest) = recent_history.first() {
            let chains = latest.chains.clone();
            let policy = latest.policy.clone();
            let outbound = latest.outbound.clone();
            let verdict = site_routing::verdict_from_chain(&chains, &policy);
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
            )
        } else if !running {
            (
                evaluation.verdict,
                "stopped".to_owned(),
                evaluation.policy,
                evaluation.chains,
                evaluation.outbound,
                evaluation.rule_kind,
                evaluation.rule_payload,
                Some("核心未运行，以下为基于当前规则的静态预估".to_owned()),
                evaluation.intervening_opaque,
            )
        } else if mode.eq_ignore_ascii_case("direct") || mode.eq_ignore_ascii_case("global") {
            (
                evaluation.verdict,
                "mode".to_owned(),
                evaluation.policy,
                evaluation.chains,
                evaluation.outbound,
                evaluation.rule_kind,
                evaluation.rule_payload,
                None,
                Vec::new(),
            )
        } else {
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
            (
                evaluation.verdict,
                source,
                evaluation.policy,
                evaluation.chains,
                evaluation.outbound,
                evaluation.rule_kind,
                evaluation.rule_payload,
                note,
                evaluation.intervening_opaque,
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
                item.enabled
                    && matches!(
                        site_routing::rule_matches_host(&item.kind, &item.payload, &sub_host),
                        RuleMatchKind::Match
                    )
            });

            if let Some(latest) = live_for_sub.last() {
                let chains = normalize_chains(&latest.chains);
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
                let eval = site_routing::evaluate_site_rules(
                    &mode,
                    &active_browser_rules,
                    &rows,
                    &global_prepend,
                    &global_append,
                    &sub_host,
                    proxies.as_ref(),
                );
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
                BrowserSubHostReport {
                    host: sub_host,
                    root_domain,
                    verdict: eval.verdict,
                    evidence_source: evidence_source.to_owned(),
                    policy: eval.policy,
                    outbound: eval.outbound,
                    chains: eval.chains,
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
    })
}

fn default_policies() -> Vec<String> {
    ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

pub(super) async fn set_site_rule(
    shared: &Arc<Mutex<Engine>>,
    match_type: SiteMatchType,
    payload: String,
    policy: String,
    close_connections: bool,
) -> Result<BrowserRuleMutationReply> {
    let raw = site_routing::build_site_rule_raw(match_type, &payload, &policy)?;
    let (outcome, profile_id, api, running) = {
        let mut engine = shared.lock().await;
        engine.settings.require_mutable()?;
        let profile_id = engine.settings.active_profile.clone();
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
        let mut browser_rules = engine.settings.browser_site_rules.clone();
        let outcome = site_routing::upsert_browser_site_rule(&mut browser_rules, raw)?;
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
        close_matching_connections(&api, &outcome.rule).await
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
        let removed = if let Some(removed) =
            site_routing::remove_browser_site_rule(&mut browser_rules, &rule_id)
        {
            engine.save_browser_site_rules(browser_rules).await?;
            removed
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
            removed
        };
        engine.invalidate_views();
        (
            removed,
            profile_id.unwrap_or_default(),
            engine.api.clone(),
            engine.running(),
        )
    };

    let closed_connections = if close_connections && running {
        close_matching_connections(&api, &removed_rule.rule).await
    } else {
        0
    };

    Ok(BrowserRuleMutationReply {
        rule_id: removed_rule.id,
        rule: removed_rule.rule,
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
            let snapshot = browser_rules[index].clone();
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
            let snapshot = draft.custom[index].clone();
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
        close_matching_connections(&api, &toggled_rule.rule).await
    } else {
        0
    };

    Ok(BrowserRuleMutationReply {
        rule_id: toggled_rule.id,
        rule: toggled_rule.rule,
        updated: true,
        profile_id,
        closed_connections,
    })
}

async fn close_matching_connections(api: &peko_client_core::api::Api, rule: &str) -> usize {
    let Ok(Ok(conns)) = tokio::time::timeout(
        Duration::from_secs(2),
        api.get::<Connections>("connections"),
    )
    .await
    else {
        return 0;
    };
    let mut closed = 0usize;
    for conn in &conns.connections {
        let host = connection_hostname(conn);
        if !host.is_empty()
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
            true,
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
        )
        .await
        .unwrap();
        assert_eq!(after_disable.site.unwrap().effective_policy, "Proxy");

        let removed = remove_site_rule(&shared, created.rule_id, true)
            .await
            .unwrap();
        assert!(removed.updated);
        assert!(
            inspect(&shared, Owner::Daemon, None, None, vec![])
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
                close_connections: true,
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
            true,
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
}
