//! Shared site-routing evaluation and per-site custom rule helpers.
use crate::{
    active_route, api,
    geodata::GeoSource,
    rule_manager::{self, CustomRule, Document, ProfileRules, Row, Source},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

const REGEX_SIZE_LIMIT: usize = 1 << 18;
const MAX_INTERVENING_OPAQUE: usize = 6;

const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.jp",
    "ac.uk",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.th",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.hk",
    "com.mx",
    "com.my",
    "com.ph",
    "com.pl",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.vn",
    "edu.cn",
    "edu.hk",
    "edu.tw",
    "github.io",
    "go.jp",
    "gov.cn",
    "gov.hk",
    "gov.tw",
    "gov.uk",
    "ne.jp",
    "net.au",
    "net.cn",
    "netlify.app",
    "or.jp",
    "or.kr",
    "org.au",
    "org.cn",
    "org.hk",
    "org.tw",
    "org.uk",
    "pages.dev",
    "vercel.app",
    "workers.dev",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SiteMatchType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteVerdict {
    Proxy,
    Direct,
    Reject,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCertainty {
    Exact,
    Approximate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMatchKind {
    Match,
    NoMatch,
    Opaque,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteRuleEvaluation {
    pub verdict: RouteVerdict,
    pub policy: String,
    pub chains: Vec<String>,
    pub outbound: String,
    pub rule_kind: String,
    pub rule_payload: String,
    pub matched_custom_id: Option<String>,
    pub certainty: RuleCertainty,
    pub intervening_opaque: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertOutcome {
    pub id: String,
    pub rule: String,
    pub updated: bool,
}

/// Normalize a host string, optional URL, or `host:port` to lowercase canonical form.
pub fn normalize_host(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.is_empty()
        || text.len() > 512
        || text.chars().any(char::is_whitespace)
        || text.chars().any(|c| c.is_control() || c == ',')
    {
        return None;
    }
    if let Some((_, rest)) = text.split_once("://") {
        text = rest;
    }
    if let Some((before_path, _)) = text.split_once(['/', '?', '#']) {
        text = before_path;
    }
    if let Some((_, after_auth)) = text.rsplit_once('@') {
        text = after_auth;
    }
    if text.starts_with('[') {
        let closing = text.find(']')?;
        let inside = &text[1..closing];
        let trailing = &text[closing + 1..];
        if !trailing.is_empty() && !trailing.starts_with(':') {
            return None;
        }
        if !trailing.is_empty() && trailing[1..].parse::<u16>().is_err() {
            return None;
        }
        let ip: Ipv6Addr = inside.parse().ok()?;
        return Some(ip.to_string());
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some((host, port)) = text.rsplit_once(':') {
        if port.is_empty() || port.parse::<u16>().is_err() || host.contains(':') {
            return None;
        }
        text = host;
    }
    let trimmed = text.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.contains("..") {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    Some(trimmed.to_ascii_lowercase())
}

pub fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

pub fn registrable_domain(host: &str) -> String {
    let Some(normalized) = normalize_host(host) else {
        return host.trim().to_ascii_lowercase();
    };
    if is_ip_literal(&normalized) || normalized == "localhost" {
        return normalized;
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() <= 2 {
        return normalized;
    }
    let suffix_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_LABEL_PUBLIC_SUFFIXES.contains(&suffix_two.as_str()) && labels.len() >= 3 {
        return format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        );
    }
    suffix_two
}

pub fn match_ip_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((base_raw, prefix_raw)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(base) = base_raw.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_raw.trim().parse::<u8>() else {
        return false;
    };
    match (ip, base) {
        (IpAddr::V4(ip4), IpAddr::V4(base4)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip4) & mask) == (u32::from(base4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(base6)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip6) & mask) == (u128::from(base6) & mask)
        }
        _ => false,
    }
}

pub fn rule_matches_host(kind: &str, payload: &str, host: &str) -> RuleMatchKind {
    let kind = kind.trim();
    let payload = payload.trim();
    if kind.eq_ignore_ascii_case("MATCH") {
        return RuleMatchKind::Match;
    }
    let Some(host) = normalize_host(host) else {
        return RuleMatchKind::NoMatch;
    };
    if kind.eq_ignore_ascii_case("DOMAIN") {
        let Some(target) = normalize_host(payload) else {
            return RuleMatchKind::NoMatch;
        };
        return if host == target {
            RuleMatchKind::Match
        } else {
            RuleMatchKind::NoMatch
        };
    }
    if kind.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
        let suffix = payload
            .trim_start_matches(['.', '+', '*'])
            .trim_end_matches('.');
        if suffix.is_empty() {
            return RuleMatchKind::NoMatch;
        }
        let suffix = suffix.to_ascii_lowercase();
        let matched = host == suffix
            || (host.ends_with(&suffix)
                && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.'));
        return if matched {
            RuleMatchKind::Match
        } else {
            RuleMatchKind::NoMatch
        };
    }
    if kind.eq_ignore_ascii_case("DOMAIN-KEYWORD") {
        let keyword = payload.to_ascii_lowercase();
        return if !keyword.is_empty() && !is_ip_literal(&host) && host.contains(&keyword) {
            RuleMatchKind::Match
        } else {
            RuleMatchKind::NoMatch
        };
    }
    if kind.eq_ignore_ascii_case("DOMAIN-REGEX") {
        if is_ip_literal(&host) || payload.is_empty() {
            return RuleMatchKind::NoMatch;
        }
        let Ok(re) = regex::RegexBuilder::new(payload)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
        else {
            return RuleMatchKind::Opaque;
        };
        return if re.is_match(&host) {
            RuleMatchKind::Match
        } else {
            RuleMatchKind::NoMatch
        };
    }
    if kind.eq_ignore_ascii_case("IP-CIDR") || kind.eq_ignore_ascii_case("IP-CIDR6") {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return if match_ip_cidr(ip, payload) {
                RuleMatchKind::Match
            } else {
                RuleMatchKind::NoMatch
            };
        }
        // Without DNS resolution, an IP rule might still match the resolved IP.
        return RuleMatchKind::Opaque;
    }
    RuleMatchKind::Opaque
}

/// Convert display-ordered chains `[policy, ..., leaf]` into a route verdict.
pub fn verdict_from_chain(chains: &[String], fallback_policy: &str) -> RouteVerdict {
    let terminal_or_first = chains
        .last()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| chains.first().map(String::as_str).filter(|s| !s.is_empty()))
        .unwrap_or(fallback_policy);
    if terminal_or_first.eq_ignore_ascii_case("DIRECT") {
        RouteVerdict::Direct
    } else if terminal_or_first.eq_ignore_ascii_case("REJECT")
        || terminal_or_first.eq_ignore_ascii_case("REJECT-DROP")
    {
        RouteVerdict::Reject
    } else if terminal_or_first.is_empty() {
        RouteVerdict::Unknown
    } else {
        RouteVerdict::Proxy
    }
}

fn resolve_policy_chain(policy: &str, proxies: Option<&api::Proxies>) -> (Vec<String>, String) {
    if policy.is_empty() {
        return (Vec::new(), String::new());
    }
    if active_route::terminal(policy) {
        return (vec![policy.to_owned()], policy.to_owned());
    }
    if let Some(proxies) = proxies
        && let Some(chain) = active_route::path_from_snapshot(policy, proxies)
        && !chain.is_empty()
    {
        let outbound = chain.last().cloned().unwrap_or_else(|| policy.to_owned());
        return (chain, outbound);
    }
    (vec![policy.to_owned()], policy.to_owned())
}

/// Evaluate how Peko's active configuration routes `host` when no live connection is present.
pub fn evaluate_site_rules(
    mode: &str,
    browser_rules: &[CustomRule],
    rows: &[Row],
    global_prepend: &[String],
    global_append: &[String],
    host: &str,
    proxies: Option<&api::Proxies>,
) -> SiteRuleEvaluation {
    if mode.eq_ignore_ascii_case("direct") {
        return SiteRuleEvaluation {
            verdict: RouteVerdict::Direct,
            policy: "DIRECT".into(),
            chains: vec!["DIRECT".into()],
            outbound: "DIRECT".into(),
            rule_kind: "MODE".into(),
            rule_payload: "direct".into(),
            matched_custom_id: None,
            certainty: RuleCertainty::Exact,
            intervening_opaque: Vec::new(),
        };
    }
    if mode.eq_ignore_ascii_case("global") {
        let (chains, outbound) = resolve_policy_chain("GLOBAL", proxies);
        return SiteRuleEvaluation {
            verdict: verdict_from_chain(&chains, "GLOBAL"),
            policy: "GLOBAL".into(),
            chains,
            outbound,
            rule_kind: "MODE".into(),
            rule_payload: "global".into(),
            matched_custom_id: None,
            certainty: RuleCertainty::Exact,
            intervening_opaque: Vec::new(),
        };
    }

    let enabled_rows: Vec<&Row> = rows.iter().filter(|row| row.enabled).collect();
    let fallback_pos = enabled_rows
        .iter()
        .position(|row| {
            rule_manager::parts(&row.raw)
                .is_ok_and(|parts| parts.kind.eq_ignore_ascii_case("MATCH"))
        })
        .unwrap_or(enabled_rows.len());

    let mut effective_rules: Vec<(Option<&str>, &str)> = Vec::with_capacity(
        browser_rules.len() + global_prepend.len() + enabled_rows.len() + global_append.len(),
    );
    for rule in browser_rules.iter().filter(|rule| rule.enabled) {
        effective_rules.push((Some(rule.id.as_str()), rule.rule.as_str()));
    }
    for raw in global_prepend {
        effective_rules.push((None, raw.as_str()));
    }
    for row in &enabled_rows[..fallback_pos] {
        let custom_id = (row.source == Source::Custom)
            .then(|| row.id.strip_prefix("c:"))
            .flatten();
        effective_rules.push((custom_id, row.raw.as_ref()));
    }
    for raw in global_append {
        effective_rules.push((None, raw.as_str()));
    }
    for row in &enabled_rows[fallback_pos..] {
        let custom_id = (row.source == Source::Custom)
            .then(|| row.id.strip_prefix("c:"))
            .flatten();
        effective_rules.push((custom_id, row.raw.as_ref()));
    }

    let mut intervening_opaque = Vec::new();
    for (custom_id, raw) in effective_rules {
        let Ok(parts) = rule_manager::parts(raw) else {
            continue;
        };
        match rule_matches_host(parts.kind, parts.payload, host) {
            RuleMatchKind::Match => {
                let (chains, outbound) = resolve_policy_chain(parts.policy, proxies);
                let certainty = if intervening_opaque.is_empty() {
                    RuleCertainty::Exact
                } else {
                    RuleCertainty::Approximate
                };
                return SiteRuleEvaluation {
                    verdict: verdict_from_chain(&chains, parts.policy),
                    policy: parts.policy.to_owned(),
                    chains,
                    outbound,
                    rule_kind: parts.kind.to_owned(),
                    rule_payload: parts.payload.to_owned(),
                    matched_custom_id: custom_id.map(str::to_owned),
                    certainty,
                    intervening_opaque,
                };
            }
            RuleMatchKind::NoMatch => {}
            RuleMatchKind::Opaque => {
                if intervening_opaque.len() < MAX_INTERVENING_OPAQUE {
                    let label = if parts.payload.is_empty() {
                        parts.kind.to_owned()
                    } else {
                        format!("{},{}", parts.kind, parts.payload)
                    };
                    if !intervening_opaque.contains(&label) {
                        intervening_opaque.push(label);
                    }
                }
            }
        }
    }

    SiteRuleEvaluation {
        verdict: RouteVerdict::Unknown,
        policy: String::new(),
        chains: Vec::new(),
        outbound: String::new(),
        rule_kind: String::new(),
        rule_payload: String::new(),
        matched_custom_id: None,
        certainty: RuleCertainty::Approximate,
        intervening_opaque,
    }
}

/// Build and validate a single-line Clash/Meow rule from browser site controls.
pub fn build_site_rule_raw(
    match_type: SiteMatchType,
    payload: &str,
    policy: &str,
) -> Result<String> {
    let policy = policy.trim();
    ensure!(
        !policy.is_empty() && !policy.contains([',', '\n', '\r', '\0']),
        "策略名称无效"
    );
    let raw = match match_type {
        SiteMatchType::Domain => {
            let host = normalize_host(payload).context("请输入有效的域名")?;
            ensure!(
                !is_ip_literal(&host),
                "域名规则不能直接填写 IP 地址，请改用 IP-CIDR"
            );
            format!("DOMAIN,{host},{policy}")
        }
        SiteMatchType::DomainSuffix => {
            let trimmed = payload.trim().trim_start_matches(['.', '+', '*']);
            let host = normalize_host(trimmed).context("请输入有效的主域名")?;
            ensure!(
                !is_ip_literal(&host),
                "主域名规则不能直接填写 IP 地址，请改用 IP-CIDR"
            );
            format!("DOMAIN-SUFFIX,{host},{policy}")
        }
        SiteMatchType::DomainKeyword => {
            let keyword = payload.trim().to_ascii_lowercase();
            ensure!(
                !keyword.is_empty()
                    && !keyword.contains([',', '\n', '\r', '\0'])
                    && !keyword.chars().any(char::is_whitespace),
                "关键词不能为空且不能包含逗号或空白"
            );
            format!("DOMAIN-KEYWORD,{keyword},{policy}")
        }
        SiteMatchType::IpCidr => {
            let text = payload.trim();
            ensure!(!text.is_empty(), "请输入有效的 IP 或 CIDR");
            let (kind, cidr) = if let Some((addr_raw, prefix_raw)) = text.split_once('/') {
                let ip: IpAddr = addr_raw
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse()
                    .context("IP/CIDR 地址格式无效")?;
                let prefix: u8 = prefix_raw.trim().parse().context("CIDR 前缀长度无效")?;
                match ip {
                    IpAddr::V4(v4) => {
                        ensure!(prefix <= 32, "IPv4 CIDR 前缀长度必须在 0–32 之间");
                        ("IP-CIDR", format!("{v4}/{prefix}"))
                    }
                    IpAddr::V6(v6) => {
                        ensure!(prefix <= 128, "IPv6 CIDR 前缀长度必须在 0–128 之间");
                        ("IP-CIDR6", format!("{v6}/{prefix}"))
                    }
                }
            } else {
                let cleaned = text.trim_start_matches('[').trim_end_matches(']');
                let ip: IpAddr = cleaned.parse().context("请输入有效的 IPv4 或 IPv6 地址")?;
                match ip {
                    IpAddr::V4(v4) => ("IP-CIDR", format!("{v4}/32")),
                    IpAddr::V6(v6) => ("IP-CIDR6", format!("{v6}/128")),
                }
            };
            format!("{kind},{cidr},{policy},no-resolve")
        }
    };
    rule_manager::parts(&raw)?;
    Ok(raw)
}

/// Canonical rule-target key `(UPPER_KIND, normalized_payload)` for deduplicating custom site rules.
pub fn rule_target_key(raw: &str) -> Option<(String, String)> {
    let parts = rule_manager::parts(raw).ok()?;
    let kind = parts.kind.to_ascii_uppercase();
    let payload = if matches!(kind.as_str(), "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD") {
        parts
            .payload
            .trim()
            .trim_start_matches(['.', '+', '*'])
            .trim_end_matches('.')
            .to_ascii_lowercase()
    } else if matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6") {
        canonical_cidr(parts.payload).unwrap_or_else(|| parts.payload.trim().to_ascii_lowercase())
    } else {
        parts.payload.trim().to_owned()
    };
    Some((kind, payload))
}

fn canonical_cidr(raw: &str) -> Option<String> {
    let (addr_raw, prefix_raw) = raw.trim().split_once('/')?;
    let ip: IpAddr = addr_raw.trim().parse().ok()?;
    let prefix: u8 = prefix_raw.trim().parse().ok()?;
    match ip {
        IpAddr::V4(v4) if prefix <= 32 => Some(format!("{v4}/{prefix}")),
        IpAddr::V6(v6) if prefix <= 128 => Some(format!("{v6}/{prefix}")),
        _ => None,
    }
}

/// Check whether a rule string matches a live connection host (for targeted connection closing).
pub fn rule_matches_connection_host(raw: &str, host: &str) -> bool {
    let Ok(parts) = rule_manager::parts(raw) else {
        return false;
    };
    matches!(
        rule_matches_host(parts.kind, parts.payload, host),
        RuleMatchKind::Match
    )
}

/// Insert or update a site custom rule at top priority in `draft`.
pub fn upsert_site_custom_rule(
    document: &Document,
    draft: &mut ProfileRules,
    raw: String,
    geo_source: GeoSource,
) -> Result<UpsertOutcome> {
    rule_manager::parts(&raw)?;
    let target_key = rule_target_key(&raw);
    let (rows, _) = document.rows_for(draft, geo_source);

    let existing_index = target_key.as_ref().and_then(|key| {
        draft
            .custom
            .iter()
            .position(|item| rule_target_key(&item.rule).as_ref() == Some(key))
    });

    if let Some(index) = existing_index {
        let id = draft.custom[index].id.clone();
        let row_id = format!("c:{id}");
        if rows
            .iter()
            .any(|row| row.enabled && row.id != row_id && row.raw.trim() == raw.trim())
        {
            bail!("订阅或其他规则中已包含完全相同的启用规则");
        }
        draft.custom[index].rule = raw.clone();
        draft.custom[index].enabled = true;
        if draft.order.is_empty() {
            draft.order = rows.iter().map(|row| row.id.clone()).collect();
        }
        draft.order.retain(|entry| entry != &row_id);
        draft.order.insert(0, row_id);
        draft.validate()?;
        return Ok(UpsertOutcome {
            id,
            rule: raw,
            updated: true,
        });
    }

    rule_manager::ensure_unique_enabled(&rows, &raw, None)?;
    let id = Uuid::new_v4().to_string();
    let row_id = format!("c:{id}");
    draft.custom.push(CustomRule {
        id: id.clone(),
        rule: raw.clone(),
        enabled: true,
    });
    if draft.order.is_empty() {
        draft.order = rows.iter().map(|row| row.id.clone()).collect();
    }
    draft.order.retain(|entry| entry != &row_id);
    draft.order.insert(0, row_id);
    draft.validate()?;
    Ok(UpsertOutcome {
        id,
        rule: raw,
        updated: false,
    })
}

/// Insert or update a global highest-priority browser site rule at index `0`.
pub fn upsert_browser_site_rule(rules: &mut Vec<CustomRule>, raw: String) -> Result<UpsertOutcome> {
    rule_manager::parts(&raw)?;
    let target_key = rule_target_key(&raw);

    let existing_index = target_key.as_ref().and_then(|key| {
        rules
            .iter()
            .position(|item| rule_target_key(&item.rule).as_ref() == Some(key))
    });

    if let Some(index) = existing_index {
        let mut item = rules.remove(index);
        item.rule = raw.clone();
        item.enabled = true;
        let id = item.id.clone();
        rules.insert(0, item);
        rule_manager::validate_custom_rule_list(rules)?;
        return Ok(UpsertOutcome {
            id,
            rule: raw,
            updated: true,
        });
    }

    let id = Uuid::new_v4().to_string();
    rules.insert(
        0,
        CustomRule {
            id: id.clone(),
            rule: raw.clone(),
            enabled: true,
        },
    );
    rule_manager::validate_custom_rule_list(rules)?;
    Ok(UpsertOutcome {
        id,
        rule: raw,
        updated: false,
    })
}

/// Remove a browser site rule by ID (accepting optional `"c:"` prefix).
pub fn remove_browser_site_rule(rules: &mut Vec<CustomRule>, rule_id: &str) -> Option<CustomRule> {
    let stripped = rule_id.strip_prefix("c:").unwrap_or(rule_id);
    let index = rules.iter().position(|item| item.id == stripped)?;
    Some(rules.remove(index))
}

/// Check if an IPv4/IPv6 literal matches another host (exact IP comparison fallback).
pub fn hosts_match_ip_or_domain(a: &str, b: &str) -> bool {
    match (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>()) {
        (Ok(x), Ok(y)) => x == y,
        _ => match (a.parse::<Ipv6Addr>(), b.parse::<Ipv6Addr>()) {
            (Ok(x), Ok(y)) => x == y,
            _ => a.eq_ignore_ascii_case(b),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hosts_urls_ports_and_ipv6_literals() {
        assert_eq!(
            normalize_host("https://Docs.GitHub.COM:8443/en/get-started?x=1").as_deref(),
            Some("docs.github.com")
        );
        assert_eq!(
            normalize_host("Example.COM.:443").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_host("http://[2001:db8::1]:8080/test").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            normalize_host("127.0.0.1:7890").as_deref(),
            Some("127.0.0.1")
        );
        assert!(normalize_host("").is_none());
        assert!(normalize_host("bad host.com").is_none());
        assert!(normalize_host("a,b.com").is_none());
    }

    #[test]
    fn extracts_registrable_domains_including_multi_label_suffixes() {
        assert_eq!(registrable_domain("gist.github.com"), "github.com");
        assert_eq!(registrable_domain("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("api.shop.com.cn"), "shop.com.cn");
        assert_eq!(registrable_domain("ive4.github.io"), "ive4.github.io");
        assert_eq!(registrable_domain("192.168.1.1"), "192.168.1.1");
        assert_eq!(registrable_domain("2001:db8::1"), "2001:db8::1");
        assert_eq!(registrable_domain("localhost"), "localhost");
    }

    #[test]
    fn evaluates_exact_and_approximate_rules_with_global_overrides() {
        let doc = Document::from_raw(
            "p1",
            false,
            "proxies: [{name: NodeA}]\nproxy-groups: [{name: Proxy, type: select, proxies: [NodeA]}]\nrules:\n  - GEOSITE,cn,DIRECT\n  - DOMAIN-SUFFIX,github.com,Proxy\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let proxies: api::Proxies = serde_json::from_value(serde_json::json!({
            "proxies": {
                "GLOBAL": { "type": "Selector", "now": "Proxy", "all": ["Proxy"] },
                "Proxy": { "type": "Selector", "now": "NodeA", "all": ["NodeA"] },
                "NodeA": { "type": "Trojan" }
            }
        }))
        .unwrap();
        let mut draft = ProfileRules::default();
        let (rows, _) = doc.rows(&draft);

        // GEOSITE precedes DOMAIN-SUFFIX, so evaluation marks Approximate and cites intervening GEOSITE.
        let approx = evaluate_site_rules(
            "rule",
            &[],
            &rows,
            &[],
            &[],
            "gist.github.com",
            Some(&proxies),
        );
        assert_eq!(approx.verdict, RouteVerdict::Proxy);
        assert_eq!(approx.policy, "Proxy");
        assert_eq!(approx.outbound, "NodeA");
        assert_eq!(approx.chains, vec!["Proxy", "NodeA"]);
        assert_eq!(approx.certainty, RuleCertainty::Approximate);
        assert_eq!(approx.intervening_opaque, vec!["GEOSITE,cn"]);

        // Adding a top-priority custom rule before GEOSITE yields Exact certainty.
        let raw = build_site_rule_raw(SiteMatchType::DomainSuffix, "github.com", "DIRECT").unwrap();
        let outcome = upsert_site_custom_rule(&doc, &mut draft, raw, GeoSource::MetaCubeX).unwrap();
        assert!(!outcome.updated);
        let (rows, _) = doc.rows(&draft);
        let exact = evaluate_site_rules(
            "rule",
            &[],
            &rows,
            &[],
            &[],
            "gist.github.com",
            Some(&proxies),
        );
        assert_eq!(exact.verdict, RouteVerdict::Direct);
        assert_eq!(exact.certainty, RuleCertainty::Exact);
        assert_eq!(
            exact.matched_custom_id.as_deref(),
            Some(outcome.id.as_str())
        );
        assert!(exact.intervening_opaque.is_empty());

        // Global prepend overrides subscription rules; browser rules override global prepend;
        // direct/global modes bypass rule list.
        let prepended = evaluate_site_rules(
            "rule",
            &[],
            &rows,
            &["DOMAIN,api.example.com,REJECT".into()],
            &[],
            "api.example.com",
            Some(&proxies),
        );
        assert_eq!(prepended.verdict, RouteVerdict::Reject);
        assert_eq!(prepended.certainty, RuleCertainty::Exact);

        let mut browser_rules = Vec::new();
        let browser_outcome =
            upsert_browser_site_rule(&mut browser_rules, "DOMAIN,api.example.com,DIRECT".into())
                .unwrap();
        let browser_override = evaluate_site_rules(
            "rule",
            &browser_rules,
            &rows,
            &["DOMAIN,api.example.com,REJECT".into()],
            &[],
            "api.example.com",
            Some(&proxies),
        );
        assert_eq!(browser_override.verdict, RouteVerdict::Direct);
        assert_eq!(
            browser_override.matched_custom_id.as_deref(),
            Some(browser_outcome.id.as_str())
        );

        let global = evaluate_site_rules(
            "global",
            &browser_rules,
            &rows,
            &[],
            &[],
            "api.example.com",
            Some(&proxies),
        );
        assert_eq!(global.verdict, RouteVerdict::Proxy);
        assert_eq!(global.policy, "GLOBAL");
        assert_eq!(global.outbound, "NodeA");
    }

    #[test]
    fn upsert_updates_existing_custom_rule_for_same_target_and_promotes_to_top() {
        let doc = Document::from_raw(
            "p1",
            false,
            "proxies: []\nproxy-groups: [{name: Proxy, type: select, proxies: [DIRECT]}]\nrules:\n  - DOMAIN,keep.test,DIRECT\n  - MATCH,Proxy\n",
        )
        .unwrap();
        let mut draft = ProfileRules::default();
        let first = upsert_site_custom_rule(
            &doc,
            &mut draft,
            "DOMAIN-SUFFIX,example.com,DIRECT".into(),
            GeoSource::MetaCubeX,
        )
        .unwrap();
        assert!(!first.updated);
        let second = upsert_site_custom_rule(
            &doc,
            &mut draft,
            "DOMAIN-SUFFIX,other.com,REJECT".into(),
            GeoSource::MetaCubeX,
        )
        .unwrap();
        assert!(!second.updated);

        // Updating example.com reuses the same custom rule ID and moves it to index 0.
        let updated = upsert_site_custom_rule(
            &doc,
            &mut draft,
            "DOMAIN-SUFFIX,example.com,Proxy".into(),
            GeoSource::MetaCubeX,
        )
        .unwrap();
        assert!(updated.updated);
        assert_eq!(updated.id, first.id);
        assert_eq!(draft.custom.len(), 2);
        assert_eq!(draft.order[0], format!("c:{}", first.id));
    }

    #[test]
    fn builds_ipv4_and_ipv6_cidr_rules_with_no_resolve() {
        assert_eq!(
            build_site_rule_raw(SiteMatchType::IpCidr, "1.1.1.1", "DIRECT").unwrap(),
            "IP-CIDR,1.1.1.1/32,DIRECT,no-resolve"
        );
        assert_eq!(
            build_site_rule_raw(SiteMatchType::IpCidr, "[2001:db8::1]", "Proxy").unwrap(),
            "IP-CIDR6,2001:db8::1/128,Proxy,no-resolve"
        );
        assert!(build_site_rule_raw(SiteMatchType::Domain, "1.1.1.1", "DIRECT").is_err());
    }
}
