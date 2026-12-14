use crate::application_rules::{Target, TargetKind, fingerprint};
use crate::config::parse_profile;
use anyhow::{Context, Result};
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

fn rewrite_condition_rule_sets(condition: &str, prefix: &str) -> String {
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
                    out.push_str(&prefix_name(prefix, trimmed));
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

pub(crate) fn rewrite_rule(rule: &str, prefix: &str) -> String {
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
                parts[1] = rewrite_condition_rule_sets(&parts[1], prefix);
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
                    parts[1] = prefix_name(prefix, provider);
                }
            }
            if parts.len() >= 3 {
                parts[2] = rewrite_target_name(prefix, &parts[2]);
            }
        }
        "AND" | "OR" | "NOT" => {
            if parts.len() >= 2 {
                parts[1] = rewrite_condition_rule_sets(&parts[1], prefix);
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
        let prefix = allocate_prefix(sec.id, occupied);

        // 1. Proxies
        for item in effective_value(&sec_map, "proxies")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(orig_map) = item.as_mapping() else {
                continue;
            };
            let Some(name) = effective_value(orig_map, "name").and_then(Value::as_str) else {
                continue;
            };
            let mut cloned = orig_map.clone();
            let new_name = prefix_name(&prefix, name);
            occupied.insert(new_name.clone());
            cloned.insert(Value::from("name"), Value::from(new_name));
            cloned.insert(Value::from("source-id"), Value::from(sec.id));
            rewrite_dialer_proxy(&mut cloned, &prefix);
            merged_proxies.push(Value::Mapping(cloned));
        }

        // 2. Proxy groups
        for item in effective_value(&sec_map, "proxy-groups")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(orig_map) = item.as_mapping() else {
                continue;
            };
            let Some(name) = effective_value(orig_map, "name").and_then(Value::as_str) else {
                continue;
            };
            let mut cloned = orig_map.clone();
            let new_name = prefix_name(&prefix, name);
            occupied.insert(new_name.clone());
            cloned.insert(Value::from("name"), Value::from(new_name));

            if let Some(members) = cloned
                .get_mut(Value::from("proxies"))
                .and_then(Value::as_sequence_mut)
            {
                for member in members.iter_mut() {
                    if let Some(m) = member.as_str() {
                        *member = Value::from(rewrite_target_name(&prefix, m));
                    }
                }
            }
            if let Some(providers) = cloned
                .get_mut(Value::from("use"))
                .and_then(Value::as_sequence_mut)
            {
                for provider in providers.iter_mut() {
                    if let Some(p) = provider.as_str() {
                        let trimmed = p.trim();
                        if !trimmed.is_empty() {
                            *provider = Value::from(prefix_name(&prefix, trimmed));
                        }
                    }
                }
            }
            rewrite_dialer_proxy(&mut cloned, &prefix);

            let group_type = effective_value(&cloned, "type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(group_type, "url-test" | "load-balance" | "fallback")
                && effective_value(&cloned, "lazy").is_none()
            {
                cloned.insert(Value::from("lazy"), Value::from(true));
            }
            merged_groups.push(Value::Mapping(cloned));
        }

        // 3. Proxy providers
        if let Some(providers) =
            effective_value(&sec_map, "proxy-providers").and_then(Value::as_mapping)
        {
            for (k, v) in providers {
                let Some(provider_name) = k.as_str() else {
                    continue;
                };
                let new_name = prefix_name(&prefix, provider_name);
                occupied.insert(new_name.clone());
                let mut cloned_val = v.clone();
                if let Some(provider_map) = cloned_val.as_mapping_mut() {
                    rewrite_dialer_proxy(provider_map, &prefix);
                    if let Some(override_map) = provider_map
                        .get_mut(Value::from("override"))
                        .and_then(Value::as_mapping_mut)
                    {
                        rewrite_dialer_proxy(override_map, &prefix);
                    }
                }
                merged_proxy_providers.push((new_name, cloned_val));
            }
        }

        // 4. Rule providers
        if let Some(providers) =
            effective_value(&sec_map, "rule-providers").and_then(Value::as_mapping)
        {
            for (k, v) in providers {
                let Some(provider_name) = k.as_str() else {
                    continue;
                };
                let new_name = prefix_name(&prefix, provider_name);
                occupied.insert(new_name.clone());
                merged_rule_providers.push((new_name, v.clone()));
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
                                Some(rule) => Value::from(rewrite_rule(rule, &prefix)),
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
                Some(rule) => Value::from(rewrite_rule(rule, &prefix)),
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

        // 8. Collect non-conflicting dns.nameserver-policy entries
        if let Some(policy) = effective_value(&sec_map, "dns")
            .and_then(Value::as_mapping)
            .and_then(|dns| effective_value(dns, "nameserver-policy"))
            .and_then(Value::as_mapping)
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
    use super::strip_secondary_prefix;
    use sha2::{Digest, Sha256};

    #[test]
    fn strip_secondary_prefix_removes_matching_hash_prefix_only() {
        let hash = crate::file_hash::hex(Sha256::digest(b"sub-sec-1"));
        let prefixed = format!("peko-sub-{}-HK-01", &hash[..8]);
        assert_eq!(strip_secondary_prefix(&prefixed, "sub-sec-1"), "HK-01");
        assert_eq!(strip_secondary_prefix(&prefixed, "other-sub"), prefixed);
        assert_eq!(strip_secondary_prefix("HK-01", ""), "HK-01");
    }
}
