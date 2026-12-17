use crate::application_rules::{Target, TargetKind, fingerprint};
use crate::config::parse_profile;
use anyhow::{Context, Result};
use fancy_regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use yaml_serde::{Mapping, Value};

#[derive(Debug, Clone, Copy)]
pub struct SecondaryProfile<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub raw: &'a str,
}

#[derive(Debug, Clone)]
pub struct SynthesizedProfile {
    pub prefix: String,
    pub entry_proxy: String,
    outbounds: BTreeMap<String, Option<(TargetKind, String)>>,
}

impl SynthesizedProfile {
    pub fn namespaced_target(&self, target: &Target) -> Option<String> {
        let name = target.name.as_str();
        if !selectable_name(name) {
            return None;
        }
        let (kind, fp) = self.outbounds.get(name)?.as_ref()?;
        if *kind != target.kind {
            return None;
        }
        if target.kind == TargetKind::Node && fp != &target.fingerprint {
            return None;
        }
        Some(format!("{}-{name}", self.prefix))
    }
}

pub(crate) fn is_builtin_target(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
    )
}

fn selectable_name(name: &str) -> bool {
    !name.trim().is_empty() && !is_builtin_target(name)
}

fn is_merge_key(key: &Value) -> bool {
    matches!(key, Value::String(name) if name == "<<")
}

pub(super) fn effective_value<'a>(config: &'a Mapping, key: &str) -> Option<&'a Value> {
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

pub(super) fn ensure_explicit_sequence<'a>(
    config: &'a mut Mapping,
    key: &str,
) -> Result<&'a mut Vec<Value>> {
    let explicit = config
        .keys()
        .find(|existing| existing.as_str() == Some(key))
        .cloned();
    let target_key = explicit.unwrap_or_else(|| {
        let new_key = Value::from(key);
        let inherited = effective_value(config, key)
            .cloned()
            .unwrap_or_else(|| Value::Sequence(Vec::new()));
        config.insert(new_key.clone(), inherited);
        new_key
    });
    config
        .get_mut(&target_key)
        .and_then(Value::as_sequence_mut)
        .with_context(|| format!("配置字段 `{key}` 格式无效"))
}

pub(super) fn ensure_explicit_mapping<'a>(
    config: &'a mut Mapping,
    key: &str,
) -> Result<&'a mut Mapping> {
    let explicit = config
        .keys()
        .find(|existing| existing.as_str() == Some(key))
        .cloned();
    let target_key = explicit.unwrap_or_else(|| {
        let new_key = Value::from(key);
        let inherited = effective_value(config, key)
            .cloned()
            .unwrap_or_else(|| Value::Mapping(Mapping::new()));
        config.insert(new_key.clone(), inherited);
        new_key
    });
    config
        .get_mut(&target_key)
        .and_then(Value::as_mapping_mut)
        .with_context(|| format!("配置字段 `{key}` 格式无效"))
}

fn collect_occupied_names(config: &Mapping, occupied: &mut BTreeSet<String>) {
    for key in ["proxies", "proxy-groups"] {
        for item in effective_value(config, key)
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            if let Some(name) = item
                .as_mapping()
                .and_then(|values| effective_value(values, "name"))
                .and_then(Value::as_str)
            {
                occupied.insert(name.to_owned());
            }
        }
    }
    for key in ["proxy-providers", "rule-providers", "sub-rules"] {
        if let Some(map) = effective_value(config, key).and_then(Value::as_mapping) {
            for field in map.keys().filter_map(Value::as_str) {
                occupied.insert(field.to_owned());
            }
        }
    }
}

/// Strip the `peko-sub-<8hex>-` namespace prefix added when synthesizing a secondary profile.
pub fn strip_secondary_prefix<'a>(policy: &'a str, source_id: &str) -> &'a str {
    if source_id.is_empty() {
        return policy;
    }
    let hash = crate::file_hash::hex(Sha256::digest(source_id.as_bytes()));
    let prefix = format!("peko-sub-{}-", &hash[..8]);
    policy.strip_prefix(&prefix).unwrap_or(policy)
}

/// Strip any internal `peko-sub-<8hex>(-<digits>)?-` namespace prefix when `source_id` is absent.
pub fn strip_any_secondary_prefix(policy: &str) -> &str {
    let Some(rest) = policy.strip_prefix("peko-sub-") else {
        return policy;
    };
    let bytes = rest.as_bytes();
    if bytes.len() <= 9 || !bytes[..8].iter().all(|b| b.is_ascii_hexdigit()) {
        return policy;
    }
    let sep = 8usize;
    if bytes.get(sep) != Some(&b'-') {
        return policy;
    }
    let digit_start = sep + 1;
    let mut cursor = digit_start;
    while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
        cursor += 1;
    }
    if cursor > digit_start && bytes.get(cursor) == Some(&b'-') {
        return &rest[cursor + 1..];
    }
    &rest[sep + 1..]
}

fn flatten_merge_keys(map: &Mapping) -> Mapping {
    let mut out = Mapping::new();
    for (k, v) in map {
        if !is_merge_key(k) {
            out.insert(k.clone(), flatten_value_merges(v));
        }
    }
    for (k, v) in map {
        if !is_merge_key(k) {
            continue;
        }
        if let Some(merged) = v.as_mapping() {
            for (mk, mv) in flatten_merge_keys(merged) {
                if !out.contains_key(&mk) {
                    out.insert(mk, mv);
                }
            }
        } else if let Some(seq) = v.as_sequence() {
            for item in seq {
                if let Some(merged) = item.as_mapping() {
                    for (mk, mv) in flatten_merge_keys(merged) {
                        if !out.contains_key(&mk) {
                            out.insert(mk, mv);
                        }
                    }
                }
            }
        }
    }
    out
}

fn flatten_value_merges(val: &Value) -> Value {
    match val {
        Value::Mapping(map) => Value::Mapping(flatten_merge_keys(map)),
        Value::Sequence(seq) => Value::Sequence(seq.iter().map(flatten_value_merges).collect()),
        _ => val.clone(),
    }
}

fn sanitize_component_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "provider".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct HttpRuleProviderKey {
    url: String,
    behavior: String,
    format: String,
    header: String,
}

fn canonical_yaml_string(val: &Value) -> String {
    match val {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("{s:?}"),
        Value::Sequence(seq) => {
            let parts: Vec<String> = seq.iter().map(canonical_yaml_string).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Mapping(map) => {
            let mut entries: Vec<(String, String)> = map
                .iter()
                .map(|(k, v)| (canonical_yaml_string(k), canonical_yaml_string(v)))
                .collect();
            entries.sort();
            let parts: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Tagged(tagged) => {
            format!("!{}{}", tagged.tag, canonical_yaml_string(&tagged.value))
        }
    }
}

fn http_rule_provider_key(map: &Mapping) -> Option<HttpRuleProviderKey> {
    if effective_value(map, "payload").is_some() {
        return None;
    }
    let provider_type = effective_value(map, "type").and_then(Value::as_str);
    let url = effective_value(map, "url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|url| !url.is_empty())?;
    let is_http =
        provider_type.is_some_and(|t| t.eq_ignore_ascii_case("http")) || provider_type.is_none();
    if !is_http {
        return None;
    }
    let behavior = effective_value(map, "behavior")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let format = effective_value(map, "format")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "yaml".to_owned());
    let header = effective_value(map, "header")
        .map(canonical_yaml_string)
        .unwrap_or_default();
    Some(HttpRuleProviderKey {
        url: url.to_owned(),
        behavior,
        format,
        header,
    })
}

fn isolate_provider_path(map: &mut Mapping, prefix: &str, name: &str) {
    let provider_type = map.get(Value::from("type")).and_then(Value::as_str);
    if provider_type.is_some_and(|t| t.eq_ignore_ascii_case("inline")) {
        map.remove(Value::from("path"));
        return;
    }
    let is_http = provider_type.is_some_and(|t| t.eq_ignore_ascii_case("http"))
        || (provider_type.is_none() && map.contains_key(Value::from("url")));
    if !is_http {
        return;
    }
    let Some(raw_path) = map.get(Value::from("path")).and_then(Value::as_str) else {
        return;
    };
    let parts: Vec<&str> = raw_path
        .split(['/', '\\'])
        .filter(|seg| {
            !seg.is_empty()
                && !matches!(*seg, "." | "..")
                && !(seg.len() == 2
                    && seg.as_bytes()[1] == b':'
                    && seg.as_bytes()[0].is_ascii_alphabetic())
        })
        .collect();
    let isolated = if parts.is_empty() {
        format!("peko-sub/{prefix}/{}.yaml", sanitize_component_name(name))
    } else {
        format!("peko-sub/{prefix}/{}", parts.join("/"))
    };
    map.insert(Value::from("path"), Value::from(isolated));
}

fn parse_exclude_types(map: &Mapping) -> Vec<String> {
    let normalize = |token: &str| match token.trim().to_ascii_lowercase().as_str() {
        "ss" => "shadowsocks".to_owned(),
        "ssr" => "shadowsocksr".to_owned(),
        other => other.to_owned(),
    };
    let Some(val) = map.get(Value::from("exclude-type")) else {
        return Vec::new();
    };
    if let Some(s) = val.as_str() {
        return s
            .split('|')
            .map(normalize)
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(seq) = val.as_sequence() {
        return seq
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split('|'))
            .map(normalize)
            .filter(|s| !s.is_empty())
            .collect();
    }
    Vec::new()
}

fn type_matches_excluded(proxy_type: &str, excluded: &[String]) -> bool {
    if excluded.is_empty() {
        return false;
    }
    let lowered = proxy_type.trim().to_ascii_lowercase();
    let normalized = match lowered.as_str() {
        "ss" => "shadowsocks",
        "ssr" => "shadowsocksr",
        other => other,
    };
    excluded.iter().any(|ex| ex == normalized)
}

fn allocate_prefix(profile_id: &str, occupied: &mut BTreeSet<String>) -> String {
    let hash = crate::file_hash::hex(Sha256::digest(profile_id.as_bytes()));
    let base = format!("peko-sub-{}", &hash[..8]);
    let mut candidate = base.clone();
    let mut index = 1usize;
    while occupied
        .iter()
        .any(|name| name == &candidate || name.starts_with(&format!("{candidate}-")))
    {
        candidate = format!("{base}-{index}");
        index += 1;
    }
    occupied.insert(candidate.clone());
    candidate
}

fn extract_outbounds(config: &Mapping) -> Result<BTreeMap<String, Option<(TargetKind, String)>>> {
    let mut names: BTreeMap<String, Option<(TargetKind, String)>> = BTreeMap::new();
    for (key, kind) in [
        ("proxies", TargetKind::Node),
        ("proxy-groups", TargetKind::Group),
    ] {
        for item in effective_value(config, key)
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            if let Some(name) = item
                .as_mapping()
                .and_then(|values| effective_value(values, "name"))
                .and_then(Value::as_str)
            {
                let fp = if kind == TargetKind::Node {
                    fingerprint(item)?
                } else {
                    String::new()
                };
                names
                    .entry(name.to_owned())
                    .and_modify(|entry| *entry = None)
                    .or_insert_with(|| Some((kind.clone(), fp)));
            }
        }
    }
    Ok(names)
}

fn prefix_name(prefix: &str, name: &str) -> String {
    format!("{prefix}-{name}")
}

fn rewrite_target_name(prefix: &str, name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() || is_builtin_target(trimmed) {
        name.to_owned()
    } else {
        prefix_name(prefix, trimmed)
    }
}

fn rewrite_dialer_proxy(map: &mut Mapping, prefix: &str) {
    let key = Value::from("dialer-proxy");
    if let Some(current) = map.get(&key).and_then(Value::as_str)
        && !current.trim().is_empty()
        && !is_builtin_target(current.trim())
    {
        let updated = prefix_name(prefix, current.trim());
        map.insert(key, Value::from(updated));
    }
}

fn split_top_level_commas(rule: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in rule.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&rule[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&rule[start..]);
    parts
}

fn rewrite_condition_rule_sets(
    condition: &str,
    prefix: &str,
    rule_provider_aliases: &BTreeMap<String, String>,
) -> String {
    let bytes = condition.as_bytes();
    let mut out = String::with_capacity(condition.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            out.push('(');
            i += 1;
            let ws_start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push_str(&condition[ws_start..i]);
            let rest = &condition[i..];
            if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case("RULE-SET,") {
                out.push_str(&rest[..9]);
                i += 9;
                let name_start = i;
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b')' {
                    i += 1;
                }
                let raw_name = &condition[name_start..i];
                let trimmed = raw_name.trim();
                if !trimmed.is_empty() {
                    let resolved = rule_provider_aliases
                        .get(trimmed)
                        .cloned()
                        .unwrap_or_else(|| prefix_name(prefix, trimmed));
                    out.push_str(&resolved);
                } else {
                    out.push_str(raw_name);
                }
            }
            continue;
        }
        let ch = condition[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn rewrite_rule(
    rule: &str,
    prefix: &str,
    rule_provider_aliases: &BTreeMap<String, String>,
) -> String {
    let mut parts: Vec<String> = split_top_level_commas(rule)
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    if parts.is_empty() {
        return rule.to_owned();
    }
    let kind = parts[0].trim().to_ascii_uppercase();
    match kind.as_str() {
        "MATCH" => {
            if parts.len() >= 2 {
                parts[1] = rewrite_target_name(prefix, &parts[1]);
            }
        }
        "SUB-RULE" => {
            if parts.len() >= 2 {
                parts[1] = rewrite_condition_rule_sets(&parts[1], prefix, rule_provider_aliases);
            }
            if parts.len() >= 3 {
                let block = parts[2].trim();
                if !block.is_empty() {
                    parts[2] = prefix_name(prefix, block);
                }
            }
        }
        "RULE-SET" => {
            if parts.len() >= 2 {
                let provider = parts[1].trim();
                if !provider.is_empty() {
                    parts[1] = rule_provider_aliases
                        .get(provider)
                        .cloned()
                        .unwrap_or_else(|| prefix_name(prefix, provider));
                }
            }
            if parts.len() >= 3 {
                parts[2] = rewrite_target_name(prefix, &parts[2]);
            }
        }
        "AND" | "OR" | "NOT" => {
            if parts.len() >= 2 {
                parts[1] = rewrite_condition_rule_sets(&parts[1], prefix, rule_provider_aliases);
            }
            if parts.len() >= 3 {
                parts[2] = rewrite_target_name(prefix, &parts[2]);
            }
        }
        _ => {
            if parts.len() >= 3 {
                parts[2] = rewrite_target_name(prefix, &parts[2]);
            }
        }
    }
    parts.join(",")
}

fn is_prefix_candidate_for_hash(candidate: &str, base: &str) -> bool {
    if candidate == base {
        return true;
    }
    let Some(suffix) = candidate
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
}

fn find_existing_synthesized_prefix(config: &Mapping, profile_id: &str) -> Option<String> {
    let hash = crate::file_hash::hex(Sha256::digest(profile_id.as_bytes()));
    let base = format!("peko-sub-{}", &hash[..8]);

    let mut candidates = Vec::new();
    for item in effective_value(config, "proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
    {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        let is_rematch = effective_value(map, "type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("rematch"));
        if !is_rematch {
            continue;
        }
        let Some(name) = effective_value(map, "name").and_then(Value::as_str) else {
            continue;
        };
        let Some(candidate) = name.strip_suffix("-entry") else {
            continue;
        };
        if !is_prefix_candidate_for_hash(candidate, &base) {
            continue;
        }
        let expected_rules = format!("{candidate}-rules");
        if effective_value(map, "target-sub-rule").and_then(Value::as_str)
            == Some(expected_rules.as_str())
        {
            candidates.push(candidate.to_owned());
        }
    }

    for candidate in candidates {
        let prefix_dash = format!("{candidate}-");
        let mut saw_any_source_id = false;
        let mut matched_source_id = false;

        for item in effective_value(config, "proxies")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(map) = item.as_mapping() else {
                continue;
            };
            let Some(name) = effective_value(map, "name").and_then(Value::as_str) else {
                continue;
            };
            if !name.starts_with(&prefix_dash) {
                continue;
            }
            if let Some(src) = effective_value(map, "source-id").and_then(Value::as_str) {
                saw_any_source_id = true;
                if src == profile_id {
                    matched_source_id = true;
                }
            }
        }

        if let Some(providers) =
            effective_value(config, "proxy-providers").and_then(Value::as_mapping)
        {
            for (k, v) in providers {
                let Some(pname) = k.as_str() else {
                    continue;
                };
                if !pname.starts_with(&prefix_dash) {
                    continue;
                }
                if let Some(map) = v.as_mapping()
                    && let Some(src) = effective_value(map, "source-id").and_then(Value::as_str)
                {
                    saw_any_source_id = true;
                    if src == profile_id {
                        matched_source_id = true;
                    }
                }
            }
        }

        if matched_source_id || (!saw_any_source_id && candidate == base) {
            return Some(candidate);
        }
    }

    None
}

/// Synthesizes referenced secondary subscriptions into isolated namespaces inside `config`.
///
/// Zero overhead when `referenced_ids` is empty. Any secondary profile that is missing or fails
/// to parse is omitted from the returned map so callers can fail closed per `reject_missing`.
pub fn synthesize(
    config: &mut Mapping,
    referenced_ids: &BTreeSet<String>,
    secondary_profiles: &[SecondaryProfile<'_>],
    occupied: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, SynthesizedProfile>> {
    if referenced_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    collect_occupied_names(config, occupied);
    let mut known_http_rule_providers: BTreeMap<HttpRuleProviderKey, String> = BTreeMap::new();
    if let Some(providers) = effective_value(config, "rule-providers").and_then(Value::as_mapping) {
        for (k, v) in providers {
            let (Some(name), Some(map)) = (k.as_str(), v.as_mapping()) else {
                continue;
            };
            if let Some(key) = http_rule_provider_key(map) {
                known_http_rule_providers
                    .entry(key)
                    .or_insert_with(|| name.to_owned());
            }
        }
    }
    let mut synthesized = BTreeMap::new();
    let mut merged_proxies = Vec::new();
    let mut merged_groups = Vec::new();
    let mut merged_proxy_providers: Vec<(String, Value)> = Vec::new();
    let mut merged_rule_providers: Vec<(String, Value)> = Vec::new();
    let mut merged_sub_rules: Vec<(String, Value)> = Vec::new();
    let mut merged_dns_policies: Vec<(Value, Value)> = Vec::new();

    for sec in secondary_profiles {
        if !referenced_ids.contains(sec.id) || synthesized.contains_key(sec.id) {
            continue;
        }
        let Ok(sec_map) = parse_profile(sec.raw) else {
            continue;
        };
        let Ok(outbounds) = extract_outbounds(&sec_map) else {
            continue;
        };
        if let Some(existing_prefix) = find_existing_synthesized_prefix(config, sec.id) {
            synthesized.insert(
                sec.id.to_owned(),
                SynthesizedProfile {
                    entry_proxy: format!("{existing_prefix}-entry"),
                    prefix: existing_prefix,
                    outbounds,
                },
            );
            continue;
        }
        let prefix = allocate_prefix(sec.id, occupied);

        // 1. Proxies
        let mut sec_leaf_proxies: Vec<(String, String)> = Vec::new();
        for item in effective_value(&sec_map, "proxies")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(orig_map) = item.as_mapping() else {
                continue;
            };
            let mut cloned = flatten_merge_keys(orig_map);
            let Some(name) = cloned
                .get(Value::from("name"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            let proxy_type = cloned
                .get(Value::from("type"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if !proxy_type.eq_ignore_ascii_case("rematch") && selectable_name(&name) {
                sec_leaf_proxies.push((name.clone(), proxy_type));
            }
            let new_name = prefix_name(&prefix, &name);
            occupied.insert(new_name.clone());
            cloned.insert(Value::from("name"), Value::from(new_name));
            cloned.insert(Value::from("source-id"), Value::from(sec.id));
            if !sec.name.trim().is_empty() {
                cloned.insert(Value::from("source-label"), Value::from(sec.name));
            }
            rewrite_dialer_proxy(&mut cloned, &prefix);
            merged_proxies.push(Value::Mapping(cloned));
        }
        sec_leaf_proxies.sort_by(|left, right| left.0.cmp(&right.0));

        // 2. Proxy providers (collected before proxy-groups so include-all-providers can expand locally)
        let mut sec_unscoped_providers: Vec<String> = Vec::new();
        if let Some(providers) =
            effective_value(&sec_map, "proxy-providers").and_then(Value::as_mapping)
        {
            for (k, v) in providers {
                let Some(provider_name) = k.as_str() else {
                    continue;
                };
                let new_name = prefix_name(&prefix, provider_name);
                occupied.insert(new_name.clone());
                let cloned_val = if let Some(orig_map) = v.as_mapping() {
                    let mut provider_map = flatten_merge_keys(orig_map);
                    if provider_map
                        .get(Value::from("scoped"))
                        .and_then(Value::as_bool)
                        != Some(true)
                    {
                        sec_unscoped_providers.push(provider_name.to_owned());
                    }
                    provider_map.insert(Value::from("source-id"), Value::from(sec.id));
                    if !sec.name.trim().is_empty() {
                        provider_map.insert(Value::from("source-label"), Value::from(sec.name));
                    }
                    provider_map.insert(Value::from("scoped"), Value::from(true));
                    rewrite_dialer_proxy(&mut provider_map, &prefix);
                    if let Some(override_map) = provider_map
                        .get_mut(Value::from("override"))
                        .and_then(Value::as_mapping_mut)
                    {
                        rewrite_dialer_proxy(override_map, &prefix);
                    }
                    isolate_provider_path(&mut provider_map, &prefix, provider_name);
                    Value::Mapping(provider_map)
                } else {
                    v.clone()
                };
                merged_proxy_providers.push((new_name, cloned_val));
            }
        }
        sec_unscoped_providers.sort();

        // 3. Proxy groups (isolate include-all* within this secondary profile only)
        for item in effective_value(&sec_map, "proxy-groups")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(orig_map) = item.as_mapping() else {
                continue;
            };
            let mut cloned = flatten_merge_keys(orig_map);
            let Some(name) = cloned
                .get(Value::from("name"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            let new_name = prefix_name(&prefix, &name);
            occupied.insert(new_name.clone());
            cloned.insert(Value::from("name"), Value::from(new_name));

            let group_type = cloned
                .get(Value::from("type"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let is_relay = group_type.eq_ignore_ascii_case("relay");
            let include_all = cloned
                .get(Value::from("include-all"))
                .and_then(Value::as_bool)
                == Some(true);
            let include_all_proxies = cloned
                .get(Value::from("include-all-proxies"))
                .and_then(Value::as_bool)
                == Some(true);
            let include_all_providers = cloned
                .get(Value::from("include-all-providers"))
                .and_then(Value::as_bool)
                == Some(true);
            let expand_proxies = include_all_proxies || (!is_relay && include_all);
            let expand_providers = include_all || include_all_providers;

            let filter_re = if expand_proxies && !is_relay {
                cloned
                    .get(Value::from("filter"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .and_then(|pat| Regex::new(pat).ok())
            } else {
                None
            };
            let exclude_re = if expand_proxies && !is_relay {
                cloned
                    .get(Value::from("exclude-filter"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .and_then(|pat| Regex::new(pat).ok())
            } else {
                None
            };
            let exclude_types = if expand_proxies && !is_relay {
                parse_exclude_types(&cloned)
            } else {
                Vec::new()
            };

            if expand_proxies {
                let mut explicit_proxies: Vec<Value> = Vec::new();
                let mut seen_proxies: BTreeSet<String> = BTreeSet::new();
                if let Some(members) = cloned
                    .get(Value::from("proxies"))
                    .and_then(Value::as_sequence)
                {
                    for member in members {
                        if let Some(m) = member.as_str() {
                            if !is_relay
                                && exclude_re
                                    .as_ref()
                                    .is_some_and(|re| re.is_match(m).unwrap_or(false))
                            {
                                continue;
                            }
                            let rewritten = rewrite_target_name(&prefix, m);
                            seen_proxies.insert(rewritten.clone());
                            explicit_proxies.push(Value::from(rewritten));
                        } else {
                            explicit_proxies.push(member.clone());
                        }
                    }
                }
                let mut expanded: Vec<Value> = Vec::new();
                for (orig_name, proxy_type) in &sec_leaf_proxies {
                    if !is_relay {
                        if let Some(re) = filter_re.as_ref()
                            && !re.is_match(orig_name).unwrap_or(false)
                        {
                            continue;
                        }
                        if let Some(re) = exclude_re.as_ref()
                            && re.is_match(orig_name).unwrap_or(false)
                        {
                            continue;
                        }
                        if type_matches_excluded(proxy_type, &exclude_types) {
                            continue;
                        }
                    }
                    let prefixed = prefix_name(&prefix, orig_name);
                    if seen_proxies.insert(prefixed.clone()) {
                        expanded.push(Value::from(prefixed));
                    }
                }
                let mut final_proxies = if is_relay {
                    let mut combined = expanded;
                    combined.extend(explicit_proxies);
                    combined
                } else {
                    explicit_proxies.extend(expanded);
                    explicit_proxies
                };
                if !final_proxies.is_empty() || cloned.contains_key(Value::from("proxies")) {
                    cloned.insert(
                        Value::from("proxies"),
                        Value::Sequence(std::mem::take(&mut final_proxies)),
                    );
                }
                cloned.remove(Value::from("include-all-proxies"));
            } else if let Some(members) = cloned
                .get_mut(Value::from("proxies"))
                .and_then(Value::as_sequence_mut)
            {
                for member in members.iter_mut() {
                    if let Some(m) = member.as_str() {
                        *member = Value::from(rewrite_target_name(&prefix, m));
                    }
                }
            }

            let mut final_use: Vec<Value> = Vec::new();
            let mut seen_use: BTreeSet<String> = BTreeSet::new();
            if let Some(providers) = cloned.get(Value::from("use")).and_then(Value::as_sequence) {
                for provider in providers {
                    if let Some(p) = provider.as_str() {
                        let trimmed = p.trim();
                        if !trimmed.is_empty() {
                            let prefixed = prefix_name(&prefix, trimmed);
                            if seen_use.insert(prefixed.clone()) {
                                final_use.push(Value::from(prefixed));
                            }
                        }
                    }
                }
            }
            if expand_providers {
                for orig_provider in &sec_unscoped_providers {
                    let prefixed = prefix_name(&prefix, orig_provider);
                    if seen_use.insert(prefixed.clone()) {
                        final_use.push(Value::from(prefixed));
                    }
                }
                cloned.remove(Value::from("include-all-providers"));
            }
            if !final_use.is_empty() || cloned.contains_key(Value::from("use")) {
                cloned.insert(Value::from("use"), Value::Sequence(final_use.clone()));
            }
            if expand_proxies || expand_providers {
                cloned.remove(Value::from("include-all"));
            }
            if expand_proxies && final_use.is_empty() {
                cloned.remove(Value::from("filter"));
                cloned.remove(Value::from("exclude-filter"));
                cloned.remove(Value::from("exclude-type"));
            }
            rewrite_dialer_proxy(&mut cloned, &prefix);

            if matches!(
                group_type.as_str(),
                "url-test" | "load-balance" | "fallback"
            ) && cloned.get(Value::from("lazy")).is_none()
            {
                cloned.insert(Value::from("lazy"), Value::from(true));
            }
            merged_groups.push(Value::Mapping(cloned));
        }

        // 4. Rule providers (reuse identical primary/earlier HTTP rule-providers to avoid redundant downloads)
        let mut rule_provider_aliases: BTreeMap<String, String> = BTreeMap::new();
        if let Some(providers) =
            effective_value(&sec_map, "rule-providers").and_then(Value::as_mapping)
        {
            for (k, v) in providers {
                let Some(provider_name) = k.as_str() else {
                    continue;
                };
                if let Some(orig_map) = v.as_mapping() {
                    let mut provider_map = flatten_merge_keys(orig_map);
                    if let Some(key) = http_rule_provider_key(&provider_map)
                        && let Some(existing_name) = known_http_rule_providers.get(&key)
                    {
                        rule_provider_aliases
                            .insert(provider_name.to_owned(), existing_name.clone());
                        continue;
                    }
                    let new_name = prefix_name(&prefix, provider_name);
                    occupied.insert(new_name.clone());
                    isolate_provider_path(&mut provider_map, &prefix, provider_name);
                    if let Some(key) = http_rule_provider_key(&provider_map) {
                        known_http_rule_providers
                            .entry(key)
                            .or_insert_with(|| new_name.clone());
                    }
                    merged_rule_providers.push((new_name, Value::Mapping(provider_map)));
                } else {
                    let new_name = prefix_name(&prefix, provider_name);
                    occupied.insert(new_name.clone());
                    merged_rule_providers.push((new_name, v.clone()));
                }
            }
        }

        // 5. Existing sub-rules
        if let Some(sub_rules) = effective_value(&sec_map, "sub-rules").and_then(Value::as_mapping)
        {
            for (k, v) in sub_rules {
                let Some(block_name) = k.as_str() else {
                    continue;
                };
                let new_name = prefix_name(&prefix, block_name);
                occupied.insert(new_name.clone());
                let rewritten = if let Some(seq) = v.as_sequence() {
                    Value::Sequence(
                        seq.iter()
                            .map(|entry| match entry.as_str() {
                                Some(rule) => {
                                    Value::from(rewrite_rule(rule, &prefix, &rule_provider_aliases))
                                }
                                None => entry.clone(),
                            })
                            .collect(),
                    )
                } else {
                    v.clone()
                };
                merged_sub_rules.push((new_name, rewritten));
            }
        }

        // 6. Rewrite rules into sub-rules block `{prefix}-rules`
        let rules_block = format!("{prefix}-rules");
        occupied.insert(rules_block.clone());
        let rewritten_rules: Vec<Value> = effective_value(&sec_map, "rules")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .map(|entry| match entry.as_str() {
                Some(rule) => Value::from(rewrite_rule(rule, &prefix, &rule_provider_aliases)),
                None => entry.clone(),
            })
            .collect();
        merged_sub_rules.push((rules_block.clone(), Value::Sequence(rewritten_rules)));

        // 7. Rematch entry proxy (only emit keys in meow-rs REMATCH_NODE_KEYS)
        let entry_proxy = format!("{prefix}-entry");
        occupied.insert(entry_proxy.clone());
        let mut entry = Mapping::new();
        entry.insert(Value::from("name"), Value::from(entry_proxy.clone()));
        entry.insert(Value::from("type"), Value::from("rematch"));
        entry.insert(Value::from("target-sub-rule"), Value::from(rules_block));
        entry.insert(Value::from("reject-missing"), Value::from(true));
        merged_proxies.push(Value::Mapping(entry));

        // 8. Collect non-conflicting dns.nameserver-policy entries unless the
        // secondary subscription explicitly disabled its own DNS block (`enable: false`),
        // preserving minimal split-DNS `nameserver-policy` blocks where `enable` is omitted.
        if let Some(dns) = effective_value(&sec_map, "dns").and_then(Value::as_mapping)
            && effective_value(dns, "enable").and_then(Value::as_bool) != Some(false)
            && let Some(policy) =
                effective_value(dns, "nameserver-policy").and_then(Value::as_mapping)
        {
            for (k, v) in policy {
                merged_dns_policies.push((k.clone(), v.clone()));
            }
        }

        synthesized.insert(
            sec.id.to_owned(),
            SynthesizedProfile {
                prefix,
                entry_proxy,
                outbounds,
            },
        );
    }

    if !synthesized.is_empty() && effective_value(config, "proxy-groups").is_some() {
        for item in ensure_explicit_sequence(config, "proxy-groups")? {
            let Some(group_map) = item.as_mapping_mut() else {
                continue;
            };
            let is_relay = effective_value(group_map, "type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("relay"));
            let include_all =
                effective_value(group_map, "include-all").and_then(Value::as_bool) == Some(true);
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
                    None => "^peko-sub-".to_owned(),
                    Some(ref cur) if cur == "^peko-sub-" || cur.contains("|^peko-sub-") => {
                        continue;
                    }
                    Some(cur) => format!("(?:{cur})|^peko-sub-"),
                };
                group_map.insert(Value::from("exclude-filter"), Value::from(next_filter));
            }
        }
    }

    if !merged_proxies.is_empty() {
        ensure_explicit_sequence(config, "proxies")?.extend(merged_proxies);
    }
    if !merged_groups.is_empty() {
        ensure_explicit_sequence(config, "proxy-groups")?.extend(merged_groups);
    }
    if !merged_proxy_providers.is_empty() {
        let providers = ensure_explicit_mapping(config, "proxy-providers")?;
        for (k, v) in merged_proxy_providers {
            providers.insert(Value::from(k), v);
        }
    }
    if !merged_rule_providers.is_empty() {
        let providers = ensure_explicit_mapping(config, "rule-providers")?;
        for (k, v) in merged_rule_providers {
            providers.insert(Value::from(k), v);
        }
    }
    if !merged_sub_rules.is_empty() {
        let sub_rules = ensure_explicit_mapping(config, "sub-rules")?;
        for (k, v) in merged_sub_rules {
            sub_rules.insert(Value::from(k), v);
        }
    }
    if !merged_dns_policies.is_empty() {
        let dns = ensure_explicit_mapping(config, "dns")?;
        let policy = ensure_explicit_mapping(dns, "nameserver-policy")?;
        for (k, v) in merged_dns_policies {
            if !policy.contains_key(&k) {
                policy.insert(k, v);
            }
        }
    }

    Ok(synthesized)
}

#[cfg(test)]
mod tests {
    use super::{SecondaryProfile, strip_any_secondary_prefix, strip_secondary_prefix, synthesize};
    use crate::config::parse_profile;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use yaml_serde::Value;

    #[test]
    fn strip_secondary_prefix_removes_matching_hash_prefix_only() {
        let hash = crate::file_hash::hex(Sha256::digest(b"sub-sec-1"));
        let prefixed = format!("peko-sub-{}-HK-01", &hash[..8]);
        assert_eq!(strip_secondary_prefix(&prefixed, "sub-sec-1"), "HK-01");
        assert_eq!(strip_secondary_prefix(&prefixed, "other-sub"), prefixed);
        assert_eq!(strip_secondary_prefix("HK-01", ""), "HK-01");

        assert_eq!(strip_any_secondary_prefix(&prefixed), "HK-01");
        let collision = format!("peko-sub-{}-2-Auto", &hash[..8]);
        assert_eq!(strip_any_secondary_prefix(&collision), "Auto");
        assert_eq!(strip_any_secondary_prefix("Proxy"), "Proxy");
    }

    #[test]
    fn synthesize_isolates_include_all_merge_keys_and_providers() {
        let primary_raw = r#"
proxies:
  - { name: "香港 Primary-01", type: ss, server: 198.51.100.1, port: 8388, cipher: aes-128-gcm, password: p }
proxy-groups:
  - { name: "PrimaryAll", type: select, include-all: true, filter: "^香港" }
  - { name: "PrimaryExcl", type: url-test, include-all-proxies: true, exclude-filter: "Traffic" }
rules:
  - MATCH,PrimaryAll
"#;
        let secondary_raw = r#"
x-base: &group_base
  type: url-test
  include-all: true
  filter: "^香港"
  url: https://cp.cloudflare.com/generate_204
  interval: 300
proxies:
  - { name: "香港 Sec-01", type: vmess, server: 198.51.100.2, port: 443, uuid: 11111111-1111-1111-1111-111111111111, alterId: 0, cipher: auto }
  - { name: "香港 Sec-SS", type: ss, server: 198.51.100.3, port: 8388, cipher: aes-128-gcm, password: p }
  - { name: "美国 Sec-02", type: vmess, server: 198.51.100.4, port: 443, uuid: 11111111-1111-1111-1111-111111111111, alterId: 0, cipher: auto }
proxy-providers:
  SubPool:
    type: http
    url: https://example.com/pool.yaml
    path: ./providers/pool.yaml
  ScopedPool:
    type: http
    url: https://example.com/scoped.yaml
    path: ../../etc/bad.yaml
    scoped: true
proxy-groups:
  - name: "SecHK"
    <<: *group_base
  - name: "SecFilteredExcl"
    type: select
    include-all-proxies: true
    filter: "^香港"
    exclude-type: "ss"
  - name: "SecProviders"
    type: select
    include-all-providers: true
rules:
  - MATCH,SecHK
"#;
        let mut config = parse_profile(primary_raw).unwrap();
        let referenced = BTreeSet::from(["sec-1".to_owned()]);
        let secs = [SecondaryProfile {
            id: "sec-1",
            name: "Airport Two",
            raw: secondary_raw,
        }];
        let mut occupied = BTreeSet::new();
        let res = synthesize(&mut config, &referenced, &secs, &mut occupied).unwrap();
        let prefix = &res["sec-1"].prefix;

        // Primary include-all groups exclude secondary peko-sub- entries.
        let groups = config["proxy-groups"].as_sequence().unwrap();
        let primary_all = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("PrimaryAll"))
            .unwrap();
        assert_eq!(primary_all["exclude-filter"].as_str(), Some("^peko-sub-"));
        let primary_excl = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("PrimaryExcl"))
            .unwrap();
        assert_eq!(
            primary_excl["exclude-filter"].as_str(),
            Some("(?:Traffic)|^peko-sub-")
        );

        // Secondary YAML `<<` + include-all expands ONLY secondary's own matching proxies and injects provider.
        let sec_hk_name = format!("{prefix}-SecHK");
        let sec_hk = groups
            .iter()
            .find(|g| g["name"].as_str() == Some(sec_hk_name.as_str()))
            .unwrap();
        assert!(sec_hk.get("include-all").is_none());
        let members: Vec<&str> = sec_hk["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(members.contains(&format!("{prefix}-香港 Sec-01").as_str()));
        assert!(members.contains(&format!("{prefix}-香港 Sec-SS").as_str()));
        assert!(!members.iter().any(|m| m.contains("Primary")));
        assert!(!members.iter().any(|m| m.contains("美国")));
        let use_list: Vec<&str> = sec_hk["use"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(use_list, vec![format!("{prefix}-SubPool")]);

        // exclude-type: ss removes shadowsocks leaf proxy from expansion.
        let sec_filt_name = format!("{prefix}-SecFilteredExcl");
        let sec_filt = groups
            .iter()
            .find(|g| g["name"].as_str() == Some(sec_filt_name.as_str()))
            .unwrap();
        let filt_members: Vec<&str> = sec_filt["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(filt_members, vec![format!("{prefix}-香港 Sec-01")]);

        // Secondary include-all-providers binds only non-scoped secondary providers and drops flag.
        let sec_prov_group = groups
            .iter()
            .find(|g| g["name"].as_str() == Some(format!("{prefix}-SecProviders").as_str()))
            .unwrap();
        assert!(sec_prov_group.get("include-all-providers").is_none());
        assert_eq!(
            sec_prov_group["use"].as_sequence().unwrap()[0].as_str(),
            Some(format!("{prefix}-SubPool").as_str())
        );

        // Secondary proxy-providers gain source-id, source-label, scoped: true, and isolated path.
        let sub_pool = &config["proxy-providers"][format!("{prefix}-SubPool")];
        assert_eq!(sub_pool["source-id"].as_str(), Some("sec-1"));
        assert_eq!(sub_pool["source-label"].as_str(), Some("Airport Two"));
        assert_eq!(sub_pool["scoped"].as_bool(), Some(true));
        assert_eq!(
            sub_pool["path"].as_str(),
            Some(format!("peko-sub/{prefix}/providers/pool.yaml").as_str())
        );
        let scoped_pool = &config["proxy-providers"][format!("{prefix}-ScopedPool")];
        assert_eq!(scoped_pool["source-id"].as_str(), Some("sec-1"));
        assert_eq!(scoped_pool["scoped"].as_bool(), Some(true));
        assert_eq!(
            scoped_pool["path"].as_str(),
            Some(format!("peko-sub/{prefix}/etc/bad.yaml").as_str())
        );
    }

    #[test]
    fn synthesize_is_idempotent_when_called_multiple_times_for_same_profile() {
        let primary_raw = "proxies:\n  - { name: P1, type: socks5, server: 127.0.0.1, port: 1080 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [P1] }\nrules:\n  - MATCH,Proxy\n";
        let secondary_raw = "proxies:\n  - { name: SecNode, type: socks5, server: 127.0.0.2, port: 1081 }\nproxy-groups:\n  - { name: SecGroup, type: select, proxies: [SecNode] }\nrules:\n  - MATCH,SecGroup\n";
        let mut config = parse_profile(primary_raw).unwrap();
        let referenced = BTreeSet::from(["sec-repeat".to_owned()]);
        let secs = [SecondaryProfile {
            id: "sec-repeat",
            name: "Second",
            raw: secondary_raw,
        }];
        let mut occupied1 = BTreeSet::new();
        let first = synthesize(&mut config, &referenced, &secs, &mut occupied1).unwrap();
        let count_proxies_1 = config["proxies"].as_sequence().unwrap().len();
        let count_groups_1 = config["proxy-groups"].as_sequence().unwrap().len();
        let count_sub_rules_1 = config["sub-rules"].as_mapping().unwrap().len();

        let mut occupied2 = BTreeSet::new();
        let second = synthesize(&mut config, &referenced, &secs, &mut occupied2).unwrap();
        assert_eq!(first["sec-repeat"].prefix, second["sec-repeat"].prefix);
        assert_eq!(
            first["sec-repeat"].entry_proxy,
            second["sec-repeat"].entry_proxy
        );
        assert_eq!(
            config["proxies"].as_sequence().unwrap().len(),
            count_proxies_1
        );
        assert_eq!(
            config["proxy-groups"].as_sequence().unwrap().len(),
            count_groups_1
        );
        assert_eq!(
            config["sub-rules"].as_mapping().unwrap().len(),
            count_sub_rules_1
        );
    }

    #[test]
    fn synthesize_reuses_identical_primary_http_rule_provider() {
        let primary_raw = r#"
proxies:
  - { name: P1, type: socks5, server: 127.0.0.1, port: 1080 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [P1] }
rule-providers:
  adblock_extra:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/adblock_extra.mrs
    path: ./ruleset/adblock_extra.mrs
    interval: 86400
rules:
  - RULE-SET,adblock_extra,REJECT
  - MATCH,Proxy
"#;
        let secondary_raw = r#"
proxies:
  - { name: S1, type: socks5, server: 127.0.0.2, port: 1081 }
proxy-groups:
  - { name: SecGroup, type: select, proxies: [S1] }
rule-providers:
  adblock_extra:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/adblock_extra.mrs
    path: ./ruleset/adblock_extra.mrs
    interval: 43200
  custom_extra:
    type: http
    behavior: classical
    format: text
    url: https://example.com/custom.list
    path: ./ruleset/custom.list
  diff_format_extra:
    type: http
    behavior: domain
    format: yaml
    url: https://example.com/adblock_extra.mrs
    path: ./ruleset/adblock_extra.yaml
rules:
  - RULE-SET,adblock_extra,REJECT
  - AND,((RULE-SET,adblock_extra),(NETWORK,TCP)),REJECT
  - RULE-SET,custom_extra,SecGroup
  - RULE-SET,diff_format_extra,REJECT
  - MATCH,SecGroup
"#;
        let mut config = parse_profile(primary_raw).unwrap();
        let referenced = BTreeSet::from(["sec-shared".to_owned()]);
        let secs = [SecondaryProfile {
            id: "sec-shared",
            name: "SubC",
            raw: secondary_raw,
        }];
        let mut occupied = BTreeSet::new();
        let res = synthesize(&mut config, &referenced, &secs, &mut occupied).unwrap();
        let prefix = &res["sec-shared"].prefix;

        let rule_providers = config["rule-providers"].as_mapping().unwrap();
        assert!(rule_providers.contains_key(Value::from("adblock_extra")));
        assert!(
            !rule_providers.contains_key(Value::from(format!("{prefix}-adblock_extra"))),
            "identical HTTP rule-provider must reuse primary entry instead of creating isolated copy"
        );
        let custom_key = format!("{prefix}-custom_extra");
        assert!(rule_providers.contains_key(Value::from(custom_key.as_str())));
        assert_eq!(
            rule_providers[Value::from(custom_key.as_str())]["path"].as_str(),
            Some(format!("peko-sub/{prefix}/ruleset/custom.list").as_str())
        );
        let diff_fmt_key = format!("{prefix}-diff_format_extra");
        assert!(
            rule_providers.contains_key(Value::from(diff_fmt_key.as_str())),
            "different format must remain isolated"
        );

        let rules_block = config["sub-rules"][format!("{prefix}-rules")]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(rules_block.contains(&"RULE-SET,adblock_extra,REJECT"));
        assert!(rules_block.contains(&"AND,((RULE-SET,adblock_extra),(NETWORK,TCP)),REJECT"));
        let expected_custom = format!("RULE-SET,{prefix}-custom_extra,{prefix}-SecGroup");
        assert!(
            rules_block.contains(&expected_custom.as_str()),
            "{rules_block:?}"
        );
        let expected_diff_fmt = format!("RULE-SET,{prefix}-diff_format_extra,REJECT");
        assert!(
            rules_block.contains(&expected_diff_fmt.as_str()),
            "{rules_block:?}"
        );
    }

    #[test]
    fn secondary_dns_nameserver_policy_skipped_when_dns_explicitly_disabled() {
        let primary_raw = r#"
dns:
  enable: true
  nameserver:
    - https://dns.alidns.com/dns-query
proxies:
  - name: PrimaryNode
    type: direct
rules:
  - MATCH,PrimaryNode
"#;
        let disabled_dns_raw = r#"
dns:
  enable: false
  nameserver-policy:
    onezz.top:
      - https://doh.cm.edu.kg/CMLiussss
proxies:
  - name: SecNodeA
    type: direct
rules:
  - MATCH,SecNodeA
"#;
        let omitted_enable_raw = r#"
dns:
  nameserver-policy:
    omitted.example:
      - https://doh.omitted.example/dns-query
proxies:
  - name: SecNodeB
    type: direct
rules:
  - MATCH,SecNodeB
"#;
        let mut config = parse_profile(primary_raw).unwrap();
        let referenced = BTreeSet::from(["sec-disabled".to_owned(), "sec-omitted".to_owned()]);
        let secs = [
            SecondaryProfile {
                id: "sec-disabled",
                name: "SubDisabled",
                raw: disabled_dns_raw,
            },
            SecondaryProfile {
                id: "sec-omitted",
                name: "SubOmitted",
                raw: omitted_enable_raw,
            },
        ];
        let mut occupied = BTreeSet::new();
        let _ = synthesize(&mut config, &referenced, &secs, &mut occupied).unwrap();
        let policy = config["dns"]["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(
            policy.get(Value::from("onezz.top")),
            None,
            "secondary profiles with dns.enable: false must not inject nameserver-policy"
        );
        assert_eq!(
            policy.get(Value::from("omitted.example")),
            Some(&Value::Sequence(vec![Value::from(
                "https://doh.omitted.example/dns-query"
            )])),
            "minimal secondary dns.nameserver-policy blocks omitting enable should still merge"
        );
    }

    #[test]
    fn secondary_dns_nameserver_policy_merges_non_conflicting_entries_when_dns_enabled() {
        let primary_raw = r#"
dns:
  enable: true
  nameserver-policy:
    primary.example:
      - 223.5.5.5
proxies:
  - name: PrimaryNode
    type: direct
rules:
  - MATCH,PrimaryNode
"#;
        let enabled_dns_raw = r#"
dns:
  enable: true
  nameserver-policy:
    primary.example:
      - 9.9.9.9
    sec.example:
      - 1.1.1.1
proxies:
  - name: SecNode
    type: direct
rules:
  - MATCH,SecNode
"#;
        let mut config = parse_profile(primary_raw).unwrap();
        let referenced = BTreeSet::from(["sec-enabled".to_owned()]);
        let secs = [SecondaryProfile {
            id: "sec-enabled",
            name: "SubEnabled",
            raw: enabled_dns_raw,
        }];
        let mut occupied = BTreeSet::new();
        let _ = synthesize(&mut config, &referenced, &secs, &mut occupied).unwrap();
        let policy = config["dns"]["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(
            policy.get(Value::from("primary.example")),
            Some(&Value::Sequence(vec![Value::from("223.5.5.5")])),
            "primary nameserver-policy must take precedence"
        );
        assert_eq!(
            policy.get(Value::from("sec.example")),
            Some(&Value::Sequence(vec![Value::from("1.1.1.1")])),
            "non-conflicting secondary nameserver-policy should merge when dns.enable is true"
        );
    }
}
