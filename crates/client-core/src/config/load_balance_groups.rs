//! Cross-subscription load-balance group definitions, regex preview, and safe YAML injection.
use super::{Profile, Settings, SubscriptionGroupConflictPolicy, parse_profile};
use anyhow::{Context, Result, bail, ensure};
use fancy_regex::Regex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use yaml_serde::{Mapping, Value};

pub const MAX_GROUPS_PER_PROFILE: usize = 64;
pub const MAX_SOURCES_PER_GROUP: usize = 64;
pub const MAX_FILTER_BYTES: usize = 1024;
pub const LB_SOURCE_DIR: &str = "lb-sources";

const RESERVED_TARGETS: [&str; 7] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
    "GLOBAL",
];

const BUILTIN_DIALER_TARGETS: [&str; 5] = ["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LbStrategy {
    #[default]
    RoundRobin,
    Random,
    ConsistentHashing,
}

impl LbStrategy {
    pub const ALL: [Self; 3] = [Self::RoundRobin, Self::Random, Self::ConsistentHashing];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::Random => "random",
            Self::ConsistentHashing => "consistent-hashing",
        }
    }

    pub fn from_wire(raw: &str) -> Result<Self> {
        match raw.trim() {
            "round-robin" | "" => Ok(Self::RoundRobin),
            "random" => Ok(Self::Random),
            "consistent-hashing" => Ok(Self::ConsistentHashing),
            other => bail!("不支持的负载均衡策略：{other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LbHealthPolicyConfig {
    pub url: String,
    pub expected_status: String,
    pub interval_seconds: u64,
    pub timeout_ms: u64,
    pub lazy: bool,
    pub require_initial_probe: bool,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
    pub confirm_delay_ms: u64,
    pub evict_on_refused: bool,
    pub dial_failover: bool,
}

impl Default for LbHealthPolicyConfig {
    fn default() -> Self {
        Self {
            url: "https://www.gstatic.com/generate_204".into(),
            expected_status: "204".into(),
            interval_seconds: 30,
            timeout_ms: 5000,
            lazy: true,
            require_initial_probe: true,
            failure_threshold: 2,
            recovery_threshold: 2,
            confirm_delay_ms: 1000,
            evict_on_refused: true,
            dial_failover: true,
        }
    }
}

impl LbHealthPolicyConfig {
    pub fn validate(&self) -> Result<()> {
        let url = self.url.trim();
        let parsed = Url::parse(url).context("健康检查 URL 格式无效")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.has_host(),
            "健康检查 URL 必须使用 http 或 https 且包含主机名"
        );
        validate_expected_status(&self.expected_status)?;
        ensure!(
            (1..=86_400).contains(&self.interval_seconds),
            "健康检查间隔应为 1–86400 秒"
        );
        ensure!(
            (100..=60_000).contains(&self.timeout_ms),
            "健康检查超时应为 100–60000 毫秒"
        );
        ensure!(
            self.failure_threshold >= 1,
            "连续失败摘除阈值必须大于等于 1"
        );
        ensure!(
            self.recovery_threshold >= 1,
            "连续成功恢复阈值必须大于等于 1"
        );
        ensure!(
            self.confirm_delay_ms <= 30_000,
            "首次失败后的确认探测退避不能超过 30000 毫秒"
        );
        Ok(())
    }
}

fn validate_expected_status(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "期望 HTTP 状态码不能为空");
    for token in trimmed.split('/') {
        let token = token.trim();
        ensure!(!token.is_empty(), "期望 HTTP 状态码格式无效：{raw}");
        if let Some((start, end)) = token.split_once('-') {
            let start: u16 = start.trim().parse().context("期望 HTTP 状态码范围无效")?;
            let end: u16 = end.trim().parse().context("期望 HTTP 状态码范围无效")?;
            ensure!(
                (100..=599).contains(&start) && (100..=599).contains(&end) && start <= end,
                "期望 HTTP 状态码范围超出 100–599：{token}"
            );
        } else {
            let code: u16 = token.parse().context("期望 HTTP 状态码必须是数字或范围")?;
            ensure!(
                (100..=599).contains(&code),
                "期望 HTTP 状态码超出 100–599：{token}"
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CrossSubLoadBalanceGroup {
    pub id: Uuid,
    pub name: String,
    pub sources: Vec<String>,
    pub include_filter: String,
    pub exclude_filter: String,
    pub strategy: LbStrategy,
    pub attach_to_groups: Vec<String>,
    pub health_policy: LbHealthPolicyConfig,
}

impl Default for CrossSubLoadBalanceGroup {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            sources: Vec::new(),
            include_filter: String::new(),
            exclude_filter: String::new(),
            strategy: LbStrategy::RoundRobin,
            attach_to_groups: Vec::new(),
            health_policy: LbHealthPolicyConfig::default(),
        }
    }
}

impl CrossSubLoadBalanceGroup {
    pub fn normalized(mut self) -> Self {
        self.name = self.name.trim().to_owned();
        let mut seen = BTreeSet::new();
        self.sources
            .retain(|id| !id.trim().is_empty() && seen.insert(id.trim().to_owned()));
        for source in &mut self.sources {
            *source = source.trim().to_owned();
        }
        let mut seen_groups = BTreeSet::new();
        self.attach_to_groups.retain(|group| {
            !group.trim().is_empty() && seen_groups.insert(group.trim().to_owned())
        });
        for group in &mut self.attach_to_groups {
            *group = group.trim().to_owned();
        }
        self.health_policy.url = self.health_policy.url.trim().to_owned();
        self.health_policy.expected_status = self.health_policy.expected_status.trim().to_owned();
        self
    }

    pub fn validate_structure(&self) -> Result<()> {
        let name = self.name.trim();
        ensure!(!name.is_empty(), "策略组名称不能为空");
        ensure!(name.len() <= 128, "策略组名称过长");
        ensure!(
            !name.contains([',', '\r', '\n', '\0']),
            "策略组名称不能包含逗号或换行符"
        );
        ensure!(
            !RESERVED_TARGETS
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved)),
            "策略组名称「{name}」为系统保留关键字"
        );
        ensure!(
            !self.sources.is_empty(),
            "策略组「{name}」至少需要选择一个来源订阅"
        );
        ensure!(
            self.sources.len() <= MAX_SOURCES_PER_GROUP,
            "策略组「{name}」最多选择 {MAX_SOURCES_PER_GROUP} 个来源订阅"
        );
        let mut seen = BTreeSet::new();
        for source in &self.sources {
            Uuid::parse_str(source).with_context(|| format!("来源订阅 ID 无效：{source}"))?;
            ensure!(
                seen.insert(source.as_str()),
                "策略组「{name}」存在重复来源：{source}"
            );
        }
        compile_filter(&self.include_filter)
            .with_context(|| format!("策略组「{name}」的包含正则表达式无效"))?;
        compile_filter(&self.exclude_filter)
            .with_context(|| format!("策略组「{name}」的排除正则表达式无效"))?;
        let mut seen_groups = BTreeSet::new();
        for group in &self.attach_to_groups {
            let trimmed = group.trim();
            ensure!(
                !trimmed.is_empty() && trimmed != name,
                "附加选择组名无效：{group}"
            );
            ensure!(
                seen_groups.insert(trimmed),
                "策略组「{name}」存在重复附加选择组：{trimmed}"
            );
        }
        self.health_policy.validate()?;
        Ok(())
    }
}

pub fn validate_profile_groups(groups: &[CrossSubLoadBalanceGroup]) -> Result<()> {
    ensure!(
        groups.len() <= MAX_GROUPS_PER_PROFILE,
        "单个配置最多保存 {MAX_GROUPS_PER_PROFILE} 个跨订阅负载均衡组"
    );
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for group in groups {
        ensure!(ids.insert(group.id), "负载均衡组 ID 重复：{}", group.id);
        group.validate_structure()?;
        ensure!(
            names.insert(group.name.trim()),
            "跨订阅负载均衡组名称重复：「{}」",
            group.name.trim()
        );
    }
    Ok(())
}

pub fn compile_filter(pattern: &str) -> Result<Option<Regex>> {
    if pattern.trim().is_empty() {
        return Ok(None);
    }
    ensure!(
        pattern.len() <= MAX_FILTER_BYTES,
        "正则表达式长度不能超过 {MAX_FILTER_BYTES} 字节"
    );
    Ok(Some(
        Regex::new(pattern).map_err(|error| anyhow::anyhow!("{error}"))?,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOutcome {
    Matched,
    Excluded,
    Unmatched,
}

pub fn match_node_name(
    include: Option<&Regex>,
    exclude: Option<&Regex>,
    name: &str,
) -> Result<FilterOutcome> {
    if let Some(exclude) = exclude
        && exclude.is_match(name)?
    {
        return Ok(FilterOutcome::Excluded);
    }
    match include {
        None => Ok(FilterOutcome::Matched),
        Some(include) => Ok(if include.is_match(name)? {
            FilterOutcome::Matched
        } else {
            FilterOutcome::Unmatched
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    pub profile_id: String,
    pub label: String,
    pub updated: u64,
    pub leaf_yaml: String,
    pub leaf_names: Vec<String>,
    pub skipped_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePreview {
    pub profile_id: String,
    pub label: String,
    pub updated: u64,
    pub total_leaves: usize,
    pub matched_names: Vec<String>,
    pub excluded_names: Vec<String>,
    pub skipped_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPreview {
    pub total_matched: usize,
    pub sources: Vec<SourcePreview>,
    pub error: Option<String>,
}

/// Extract leaf proxy definitions from a saved subscription YAML snapshot.
/// Nested groups are never imported into cross-subscription load-balance groups.
pub fn extract_source_snapshot(profile: &Profile, raw_yaml: Option<&str>) -> SourceSnapshot {
    let Some(raw) = raw_yaml else {
        return SourceSnapshot {
            profile_id: profile.id.clone(),
            label: profile.name.clone(),
            updated: profile.updated,
            leaf_yaml: "proxies: []\n".into(),
            leaf_names: Vec::new(),
            skipped_count: 0,
            error: Some("订阅快照文件缺失，请先更新该订阅".into()),
        };
    };

    let map = match parse_profile(raw) {
        Ok(map) => map,
        Err(error) => {
            return SourceSnapshot {
                profile_id: profile.id.clone(),
                label: profile.name.clone(),
                updated: profile.updated,
                leaf_yaml: "proxies: []\n".into(),
                leaf_names: Vec::new(),
                skipped_count: 0,
                error: Some(format!("订阅快照解析失败：{error}")),
            };
        }
    };

    let raw_proxies = match map.get("proxies") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(items)) => items.clone(),
        Some(_) => {
            return SourceSnapshot {
                profile_id: profile.id.clone(),
                label: profile.name.clone(),
                updated: profile.updated,
                leaf_yaml: "proxies: []\n".into(),
                leaf_names: Vec::new(),
                skipped_count: 0,
                error: Some("订阅中的 proxies 不是列表".into()),
            };
        }
    };

    let valid_leaf_names: BTreeSet<String> = raw_proxies
        .iter()
        .filter_map(|item| {
            let map = item.as_mapping()?;
            let kind = map.get("type")?.as_str()?;
            if kind == "rematch" {
                return None;
            }
            let name = map.get("name")?.as_str()?.trim();
            (!name.is_empty()).then(|| name.to_owned())
        })
        .collect();

    let mut leaves = Vec::with_capacity(raw_proxies.len());
    let mut leaf_names = Vec::with_capacity(raw_proxies.len());
    let mut skipped_count = 0usize;

    for item in raw_proxies {
        let Some(mut proxy_map) = item.as_mapping().cloned() else {
            skipped_count += 1;
            continue;
        };
        let Some(kind) = proxy_map.get("type").and_then(Value::as_str) else {
            skipped_count += 1;
            continue;
        };
        if kind == "rematch" {
            skipped_count += 1;
            continue;
        }
        let Some(name) = proxy_map
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
        else {
            skipped_count += 1;
            continue;
        };
        if let Some(front) = proxy_map
            .get("dialer-proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            && !front.is_empty()
            && !BUILTIN_DIALER_TARGETS.contains(&front)
            && !valid_leaf_names.contains(front)
        {
            // Drop dangling dialer references to source-only policy groups that
            // are not imported as leaf candidates.
            proxy_map.remove("dialer-proxy");
        }
        proxy_map.insert("name".into(), Value::from(name.as_str()));
        leaf_names.push(name);
        leaves.push(Value::Mapping(proxy_map));
    }

    let mut doc = Mapping::new();
    doc.insert("proxies".into(), Value::Sequence(leaves));
    match yaml_serde::to_string(&doc) {
        Ok(leaf_yaml) => SourceSnapshot {
            profile_id: profile.id.clone(),
            label: profile.name.clone(),
            updated: profile.updated,
            leaf_yaml,
            leaf_names,
            skipped_count,
            error: None,
        },
        Err(error) => SourceSnapshot {
            profile_id: profile.id.clone(),
            label: profile.name.clone(),
            updated: profile.updated,
            leaf_yaml: "proxies: []\n".into(),
            leaf_names: Vec::new(),
            skipped_count,
            error: Some(format!("序列化叶节点快照失败：{error}")),
        },
    }
}

pub fn preview_group(
    group: &CrossSubLoadBalanceGroup,
    snapshots: &BTreeMap<String, SourceSnapshot>,
    target_map: Option<&Mapping>,
) -> GroupPreview {
    preview_group_with_policy(group, snapshots, target_map, None)
}

pub fn preview_group_with_policy(
    group: &CrossSubLoadBalanceGroup,
    snapshots: &BTreeMap<String, SourceSnapshot>,
    target_map: Option<&Mapping>,
    conflict_policy: Option<SubscriptionGroupConflictPolicy>,
) -> GroupPreview {
    let mut error = group.validate_structure().err().map(|e| e.to_string());
    if error.is_none()
        && let Some(target_map) = target_map
        && let Err(conflict) =
            check_target_conflicts_with_policy(group, target_map, conflict_policy)
    {
        error = Some(conflict.to_string());
    }

    let include = compile_filter(&group.include_filter).ok().flatten();
    let exclude = compile_filter(&group.exclude_filter).ok().flatten();

    let mut total_matched = 0usize;
    let mut source_previews = Vec::with_capacity(group.sources.len());

    for source_id in &group.sources {
        let Some(snapshot) = snapshots.get(source_id) else {
            let msg = format!("缺少来源订阅：{source_id}");
            if error.is_none() {
                error = Some(msg.clone());
            }
            source_previews.push(SourcePreview {
                profile_id: source_id.clone(),
                label: source_id.clone(),
                updated: 0,
                total_leaves: 0,
                matched_names: Vec::new(),
                excluded_names: Vec::new(),
                skipped_count: 0,
                error: Some(msg),
            });
            continue;
        };

        let mut matched_names = Vec::new();
        let mut excluded_names = Vec::new();
        if snapshot.error.is_none() {
            for leaf_name in &snapshot.leaf_names {
                match match_node_name(include.as_ref(), exclude.as_ref(), leaf_name) {
                    Ok(FilterOutcome::Matched) => matched_names.push(leaf_name.clone()),
                    Ok(FilterOutcome::Excluded) => excluded_names.push(leaf_name.clone()),
                    Ok(FilterOutcome::Unmatched) => {}
                    Err(re_err) => {
                        if error.is_none() {
                            error = Some(format!("筛选正则匹配失败：{re_err}"));
                        }
                        break;
                    }
                }
            }
        } else if error.is_none() {
            error = snapshot.error.clone();
        }
        total_matched += matched_names.len();
        source_previews.push(SourcePreview {
            profile_id: snapshot.profile_id.clone(),
            label: snapshot.label.clone(),
            updated: snapshot.updated,
            total_leaves: snapshot.leaf_names.len(),
            matched_names,
            excluded_names,
            skipped_count: snapshot.skipped_count,
            error: snapshot.error.clone(),
        });
    }

    if error.is_none() && total_matched == 0 {
        error = Some("当前筛选条件下有效候选节点为 0，请调整来源或正则表达式".into());
    }

    GroupPreview {
        total_matched,
        sources: source_previews,
        error,
    }
}

fn check_target_conflicts_with_policy(
    group: &CrossSubLoadBalanceGroup,
    target_map: &Mapping,
    conflict_policy: Option<SubscriptionGroupConflictPolicy>,
) -> Result<()> {
    let allow_local_override = matches!(
        conflict_policy,
        Some(SubscriptionGroupConflictPolicy::PreferLocal)
    );
    if !allow_local_override {
        let existing_proxies = target_map
            .get("proxies")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("name").and_then(Value::as_str));
        for name in existing_proxies {
            ensure!(
                name != group.name,
                "策略组名称「{}」与目标配置中的节点名称冲突",
                group.name
            );
        }
    }

    let mut select_groups = BTreeSet::new();
    let mut all_groups = BTreeSet::new();
    if let Some(groups) = target_map.get("proxy-groups").and_then(Value::as_sequence) {
        for entry in groups {
            let Some(name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            all_groups.insert(name);
            if entry.get("type").and_then(Value::as_str) == Some("select") {
                select_groups.insert(name);
            }
        }
    }
    if !allow_local_override {
        ensure!(
            !all_groups.contains(group.name.as_str()),
            "策略组名称「{}」与目标配置中已有策略组冲突",
            group.name
        );
    } else {
        select_groups.remove(group.name.as_str());
    }
    for attach in &group.attach_to_groups {
        ensure!(
            select_groups.contains(attach.as_str()),
            "附加选择组「{attach}」不存在或不是手动选择组（select）"
        );
    }
    Ok(())
}

pub fn source_provider_key(group_id: Uuid, source_profile_id: &str) -> String {
    let g = group_id.simple().to_string();
    let s = source_profile_id.replace('-', "");
    format!("peko-lb-{g}-{s}")
}

pub fn source_snapshot_relpath(source_profile_id: &str) -> String {
    format!("./{LB_SOURCE_DIR}/{source_profile_id}.yaml")
}

/// Inject cross-subscription load-balance groups and their isolated scoped providers.
/// Must run BEFORE rule-set injection so rules/rule-sets can target the new group names.
pub fn inject_load_balance_groups(
    map: &mut Mapping,
    groups: &[CrossSubLoadBalanceGroup],
    snapshots: &BTreeMap<String, SourceSnapshot>,
    inline_providers: bool,
    require_non_empty: bool,
) -> Result<()> {
    inject_load_balance_groups_with_policy(
        map,
        groups,
        snapshots,
        inline_providers,
        require_non_empty,
        SubscriptionGroupConflictPolicy::PreferLocal,
    )
}

pub fn inject_load_balance_groups_with_policy(
    map: &mut Mapping,
    groups: &[CrossSubLoadBalanceGroup],
    snapshots: &BTreeMap<String, SourceSnapshot>,
    inline_providers: bool,
    require_non_empty: bool,
    conflict_policy: SubscriptionGroupConflictPolicy,
) -> Result<()> {
    if groups.is_empty() {
        return Ok(());
    }
    validate_profile_groups(groups)?;

    let existing_proxy_names: BTreeSet<String> = map
        .get("proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let mut existing_group_names = BTreeSet::new();
    let mut select_groups = BTreeSet::new();
    if let Some(existing_groups) = map.get("proxy-groups").and_then(Value::as_sequence) {
        for entry in existing_groups {
            let Some(name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            existing_group_names.insert(name.to_owned());
            if entry.get("type").and_then(Value::as_str) == Some("select") {
                select_groups.insert(name.to_owned());
            }
        }
    }

    let mut active_groups = Vec::with_capacity(groups.len());
    let mut conflicting_proxy_names = BTreeSet::new();
    for group in groups {
        let conflicts_group = existing_group_names.contains(group.name.as_str());
        let conflicts_proxy = existing_proxy_names.contains(group.name.as_str());
        match conflict_policy {
            SubscriptionGroupConflictPolicy::PreferUpdated => {
                if conflicts_group || conflicts_proxy {
                    continue;
                }
            }
            SubscriptionGroupConflictPolicy::PreferLocal => {
                if conflicts_group {
                    select_groups.remove(group.name.as_str());
                }
                if conflicts_proxy {
                    conflicting_proxy_names.insert(group.name.clone());
                }
            }
        }
        active_groups.push(group);
    }

    if active_groups.is_empty() {
        return Ok(());
    }

    if require_non_empty {
        for group in &active_groups {
            check_target_conflicts_with_policy(group, map, Some(conflict_policy))?;
            let preview =
                preview_group_with_policy(group, snapshots, Some(map), Some(conflict_policy));
            if let Some(error) = preview.error {
                bail!("跨订阅负载均衡组「{}」：{error}", group.name);
            }
            ensure!(
                preview.total_matched > 0,
                "跨订阅负载均衡组「{}」没有可用候选节点",
                group.name
            );
        }
    }

    if !conflicting_proxy_names.is_empty()
        && let Some(proxies) = map.get_mut("proxies").and_then(Value::as_sequence_mut)
    {
        proxies.retain(|entry| {
            entry
                .get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| !conflicting_proxy_names.contains(name))
        });
    }

    let providers_entry = map
        .entry(Value::from("proxy-providers"))
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if providers_entry.is_null() {
        *providers_entry = Value::Mapping(Mapping::new());
    }
    let providers = providers_entry
        .as_mapping_mut()
        .context("目标配置的 proxy-providers 必须是映射对象")?;

    let mut injected_groups = Vec::with_capacity(active_groups.len());
    let mut attachments: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for group in active_groups {
        let mut use_providers = Vec::with_capacity(group.sources.len());
        for source_id in &group.sources {
            let snapshot = snapshots
                .get(source_id)
                .with_context(|| format!("缺少来源订阅快照：{source_id}"))?;
            ensure!(
                snapshot.error.is_none(),
                "来源「{}」暂时无法解析：{}",
                snapshot.label,
                snapshot.error.as_deref().unwrap_or("未知错误")
            );
            let provider_key = source_provider_key(group.id, source_id);
            ensure!(
                !providers.contains_key(Value::from(provider_key.as_str())),
                "生成的隔离提供者名称冲突：{provider_key}"
            );

            let mut provider = Mapping::new();
            if inline_providers {
                provider.insert("type".into(), Value::from("inline"));
                let parsed: Mapping =
                    yaml_serde::from_str(&snapshot.leaf_yaml).context("无法解析来源快照 YAML")?;
                let nodes = parsed
                    .get("proxies")
                    .and_then(Value::as_sequence)
                    .cloned()
                    .unwrap_or_default();
                provider.insert("payload".into(), Value::Sequence(nodes));
            } else {
                provider.insert("type".into(), Value::from("file"));
                provider.insert(
                    "path".into(),
                    Value::from(source_snapshot_relpath(source_id)),
                );
            }
            provider.insert("scoped".into(), Value::from(true));
            provider.insert(
                "source-id".into(),
                Value::from(snapshot.profile_id.as_str()),
            );
            provider.insert("source-label".into(), Value::from(snapshot.label.as_str()));
            providers.insert(Value::from(provider_key.as_str()), Value::Mapping(provider));
            use_providers.push(Value::from(provider_key));
        }

        let mut health_policy = Mapping::new();
        health_policy.insert(
            "require-initial-probe".into(),
            Value::from(group.health_policy.require_initial_probe),
        );
        health_policy.insert(
            "failure-threshold".into(),
            Value::from(group.health_policy.failure_threshold),
        );
        health_policy.insert(
            "recovery-threshold".into(),
            Value::from(group.health_policy.recovery_threshold),
        );
        health_policy.insert(
            "confirm-delay-ms".into(),
            Value::from(group.health_policy.confirm_delay_ms),
        );
        health_policy.insert(
            "evict-on-refused".into(),
            Value::from(group.health_policy.evict_on_refused),
        );
        health_policy.insert(
            "dial-failover".into(),
            Value::from(group.health_policy.dial_failover),
        );

        let mut group_map = Mapping::new();
        group_map.insert("name".into(), Value::from(group.name.as_str()));
        group_map.insert("type".into(), Value::from("load-balance"));
        group_map.insert("strategy".into(), Value::from(group.strategy.as_str()));
        group_map.insert("use".into(), Value::Sequence(use_providers));
        if !group.include_filter.trim().is_empty() {
            group_map.insert("filter".into(), Value::from(group.include_filter.as_str()));
        }
        if !group.exclude_filter.trim().is_empty() {
            group_map.insert(
                "exclude-filter".into(),
                Value::from(group.exclude_filter.as_str()),
            );
        }
        group_map.insert("url".into(), Value::from(group.health_policy.url.as_str()));
        group_map.insert(
            "interval".into(),
            Value::from(group.health_policy.interval_seconds),
        );
        group_map.insert(
            "timeout".into(),
            Value::from(group.health_policy.timeout_ms),
        );
        group_map.insert(
            "expected-status".into(),
            Value::from(group.health_policy.expected_status.as_str()),
        );
        group_map.insert("lazy".into(), Value::from(group.health_policy.lazy));
        group_map.insert("health-policy".into(), Value::Mapping(health_policy));
        injected_groups.push((group.name.clone(), Value::Mapping(group_map)));

        for select_name in &group.attach_to_groups {
            if select_groups.contains(select_name.as_str()) {
                attachments
                    .entry(select_name.clone())
                    .or_default()
                    .push(group.name.clone());
            }
        }
    }

    let groups_entry = map
        .entry(Value::from("proxy-groups"))
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if groups_entry.is_null() {
        *groups_entry = Value::Sequence(Vec::new());
    }
    let group_seq = groups_entry
        .as_sequence_mut()
        .context("目标配置的 proxy-groups 必须是列表")?;

    let mut replaced_by_name: BTreeMap<String, Value> = BTreeMap::new();
    let mut appended_groups = Vec::with_capacity(injected_groups.len());
    for (name, value) in injected_groups {
        if existing_group_names.contains(&name) {
            replaced_by_name.insert(name, value);
        } else {
            appended_groups.push(value);
        }
    }

    for item in group_seq.iter_mut() {
        let Some(name) = item
            .as_mapping()
            .and_then(|mapping| mapping.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        if let Some(replacement) = replaced_by_name.remove(&name) {
            *item = replacement;
            continue;
        }
        let Some(mapping) = item.as_mapping_mut() else {
            continue;
        };
        if let Some(extra) = attachments.get(&name) {
            let proxies_entry = mapping
                .entry(Value::from("proxies"))
                .or_insert_with(|| Value::Sequence(Vec::new()));
            if proxies_entry.is_null() {
                *proxies_entry = Value::Sequence(Vec::new());
            }
            if let Some(list) = proxies_entry.as_sequence_mut() {
                for group_name in extra {
                    let already = list.iter().any(|v| v.as_str() == Some(group_name.as_str()));
                    if !already {
                        list.push(Value::from(group_name.as_str()));
                    }
                }
            }
        }
    }
    group_seq.extend(appended_groups);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupReference {
    pub profile_id: String,
    pub profile_name: String,
    pub group_id: Uuid,
    pub group_name: String,
}

/// Find every saved cross-subscription load-balance group referencing `source_profile_id`.
pub fn referencing_groups(
    settings: &Settings,
    profiles: &[Profile],
    source_profile_id: &str,
) -> Vec<GroupReference> {
    let profile_names: BTreeMap<&str, &str> = profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile.name.as_str()))
        .collect();
    let mut references = Vec::new();
    for (target_id, groups) in &settings.load_balance_groups {
        let target_name = profile_names
            .get(target_id.as_str())
            .copied()
            .unwrap_or(target_id.as_str());
        for group in groups {
            if group.sources.iter().any(|src| src == source_profile_id) {
                references.push(GroupReference {
                    profile_id: target_id.clone(),
                    profile_name: target_name.to_owned(),
                    group_id: group.id,
                    group_name: group.name.clone(),
                });
            }
        }
    }
    references
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile(id: &str, name: &str) -> Profile {
        Profile {
            id: id.into(),
            name: name.into(),
            source: "https://example.invalid/sub.yaml".into(),
            updated: 1700000000,
            usage: None,
            builtin: false,
            age_secret_key: None,
        }
    }

    #[test]
    fn duplicate_names_from_different_sources_and_exclusion_precedence_work() {
        let p_a = sample_profile(&Uuid::from_u128(1).to_string(), "机场 A");
        let p_b = sample_profile(&Uuid::from_u128(2).to_string(), "机场 B");
        let snap_a = extract_source_snapshot(
            &p_a,
            Some(
                "proxies:\n  - {name: 香港 01, type: http, server: 1.1.1.1, port: 80}\n  - {name: 到期提示 香港, type: http, server: 1.1.1.2, port: 80}\n",
            ),
        );
        let snap_b = extract_source_snapshot(
            &p_b,
            Some(
                "proxies:\n  - {name: 香港 01, type: http, server: 2.2.2.2, port: 80}\n  - {name: 美国 01, type: http, server: 2.2.2.3, port: 80}\n",
            ),
        );
        let group = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(99),
            name: "香港均衡".into(),
            sources: vec![p_a.id.clone(), p_b.id.clone()],
            include_filter: "香港|HK".into(),
            exclude_filter: "到期|剩余流量".into(),
            strategy: LbStrategy::Random,
            attach_to_groups: vec![],
            health_policy: LbHealthPolicyConfig::default(),
        };
        let snapshots = BTreeMap::from([(p_a.id.clone(), snap_a), (p_b.id.clone(), snap_b)]);
        let preview = preview_group(&group, &snapshots, None);
        assert!(preview.error.is_none(), "{:?}", preview.error);
        assert_eq!(preview.total_matched, 2);
        assert_eq!(preview.sources[0].matched_names, vec!["香港 01"]);
        assert_eq!(preview.sources[0].excluded_names, vec!["到期提示 香港"]);
        assert_eq!(preview.sources[1].matched_names, vec!["香港 01"]);
    }

    #[test]
    fn fancy_regex_lookahead_and_empty_candidate_rejection_work() {
        let p_a = sample_profile(&Uuid::from_u128(1).to_string(), "机场 A");
        let snap_a = extract_source_snapshot(
            &p_a,
            Some("proxies:\n  - {name: 日本 01, type: http, server: 1.1.1.1, port: 80}\n"),
        );
        let snapshots = BTreeMap::from([(p_a.id.clone(), snap_a)]);
        let bad_regex = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(10),
            name: "测试".into(),
            sources: vec![p_a.id.clone()],
            include_filter: "[unclosed".into(),
            ..Default::default()
        };
        assert!(bad_regex.validate_structure().is_err());

        let lookahead_empty = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(11),
            name: "测试".into(),
            sources: vec![p_a.id.clone()],
            include_filter: "^(?!.*日本).*".into(),
            ..Default::default()
        };
        let preview = preview_group(&lookahead_empty, &snapshots, None);
        assert_eq!(preview.total_matched, 0);
        assert!(preview.error.is_some());
    }

    #[test]
    fn inject_keeps_existing_include_all_untouched_and_allows_empty_on_refresh() {
        let p_a = sample_profile(&Uuid::from_u128(1).to_string(), "A");
        let snap_a = extract_source_snapshot(
            &p_a,
            Some("proxies:\n  - {name: US-01, type: http, server: 1.1.1.1, port: 80}\n"),
        );
        let snapshots = BTreeMap::from([(p_a.id.clone(), snap_a)]);
        let group = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(20),
            name: "HK-LB".into(),
            sources: vec![p_a.id.clone()],
            include_filter: "HK".into(),
            attach_to_groups: vec!["PROXY".into()],
            ..Default::default()
        };
        let mut target: Mapping = yaml_serde::from_str(
            "proxies:\n  - {name: Main, type: direct}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [Main]}\nrules: ['MATCH,PROXY']\n",
        )
        .unwrap();
        // Manual apply requires non-empty candidates.
        assert!(
            inject_load_balance_groups(
                &mut target,
                std::slice::from_ref(&group),
                &snapshots,
                false,
                true
            )
            .is_err()
        );
        // Background refresh allows degrading to empty candidates while preserving the group.
        inject_load_balance_groups(
            &mut target,
            std::slice::from_ref(&group),
            &snapshots,
            false,
            false,
        )
        .unwrap();
        let providers = target["proxy-providers"].as_mapping().unwrap();
        assert_eq!(providers.len(), 1);
        let (_, provider) = providers.iter().next().unwrap();
        assert_eq!(provider["scoped"], true);
        assert_eq!(provider["source-id"], p_a.id.as_str());
        let groups = target["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 2);
        let select_proxies = groups[0]["proxies"].as_sequence().unwrap();
        assert!(select_proxies.iter().any(|v| v.as_str() == Some("HK-LB")));
        assert_eq!(groups[1]["name"], "HK-LB");
        assert_eq!(groups[1]["type"], "load-balance");
        assert!(groups[1]["health-policy"].is_mapping());
    }

    #[test]
    fn inline_providers_emit_sequence_payload_for_sandboxed_tun() {
        let p_a = sample_profile(&Uuid::from_u128(1).to_string(), "Airport A");
        let snap_a =
            extract_source_snapshot(&p_a, Some("proxies:\n  - {name: 香港 01, type: direct}\n"));
        let snapshots = BTreeMap::from([(p_a.id.clone(), snap_a)]);
        let group = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(11),
            name: "HK-LB".into(),
            sources: vec![p_a.id.clone()],
            ..Default::default()
        };
        let mut target: Mapping = yaml_serde::from_str(
            "proxies:\n  - {name: Main, type: direct}\nrules: ['MATCH,HK-LB']\n",
        )
        .unwrap();
        inject_load_balance_groups(&mut target, &[group], &snapshots, true, true).unwrap();
        let providers = target["proxy-providers"].as_mapping().unwrap();
        let (_, provider) = providers.iter().next().unwrap();
        assert_eq!(provider["type"], "inline");
        assert_eq!(provider["scoped"], true);
        let payload = provider["payload"].as_sequence().unwrap();
        assert_eq!(payload.len(), 1);
        assert_eq!(payload[0]["name"], "香港 01");
    }

    #[test]
    fn conflict_policy_prefer_local_replaces_conflicting_group_and_keeps_others() {
        let p_a = sample_profile(&Uuid::from_u128(1).to_string(), "Airport A");
        let snap_a =
            extract_source_snapshot(&p_a, Some("proxies:\n  - {name: HK-01, type: direct}\n"));
        let snapshots = BTreeMap::from([(p_a.id.clone(), snap_a)]);
        let conflicting = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(31),
            name: "Proxy".into(),
            sources: vec![p_a.id.clone()],
            ..Default::default()
        };
        let unique = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(32),
            name: "HK-LB".into(),
            sources: vec![p_a.id.clone()],
            attach_to_groups: vec!["Manual".into(), "MissingSelect".into()],
            ..Default::default()
        };
        let mut target: Mapping = yaml_serde::from_str(
            "proxies:\n  - {name: Main, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [Main]}\n  - {name: Manual, type: select, proxies: [Main]}\nrules: ['MATCH,Proxy']\n",
        )
        .unwrap();
        inject_load_balance_groups_with_policy(
            &mut target,
            &[conflicting, unique],
            &snapshots,
            false,
            false,
            SubscriptionGroupConflictPolicy::PreferLocal,
        )
        .unwrap();
        let groups = target["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 3);
        // Conflicting group is replaced in-place by the local load-balance group.
        assert_eq!(groups[0]["name"], "Proxy");
        assert_eq!(groups[0]["type"], "load-balance");
        // Non-conflicting group from updated subscription is preserved and receives valid attachment.
        assert_eq!(groups[1]["name"], "Manual");
        assert_eq!(groups[1]["type"], "select");
        let manual_proxies = groups[1]["proxies"].as_sequence().unwrap();
        assert!(manual_proxies.iter().any(|v| v.as_str() == Some("HK-LB")));
        // Non-conflicting local LB group is appended.
        assert_eq!(groups[2]["name"], "HK-LB");
        assert_eq!(groups[2]["type"], "load-balance");
    }

    #[test]
    fn conflict_policy_prefer_updated_skips_conflicting_local_group_and_keeps_non_conflicting() {
        let p_a = sample_profile(&Uuid::from_u128(1).to_string(), "Airport A");
        let snap_a =
            extract_source_snapshot(&p_a, Some("proxies:\n  - {name: HK-01, type: direct}\n"));
        let snapshots = BTreeMap::from([(p_a.id.clone(), snap_a)]);
        let conflicting = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(41),
            name: "Proxy".into(),
            sources: vec![p_a.id.clone()],
            ..Default::default()
        };
        let unique = CrossSubLoadBalanceGroup {
            id: Uuid::from_u128(42),
            name: "HK-LB".into(),
            sources: vec![p_a.id.clone()],
            ..Default::default()
        };
        let mut target: Mapping = yaml_serde::from_str(
            "proxies:\n  - {name: Main, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [Main]}\nrules: ['MATCH,Proxy']\n",
        )
        .unwrap();
        inject_load_balance_groups_with_policy(
            &mut target,
            &[conflicting, unique],
            &snapshots,
            false,
            false,
            SubscriptionGroupConflictPolicy::PreferUpdated,
        )
        .unwrap();
        let groups = target["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 2);
        // Updated subscription's Proxy group wins.
        assert_eq!(groups[0]["name"], "Proxy");
        assert_eq!(groups[0]["type"], "select");
        // Non-conflicting local LB group is still injected.
        assert_eq!(groups[1]["name"], "HK-LB");
        assert_eq!(groups[1]["type"], "load-balance");
        // Only the non-conflicting group gets a scoped provider.
        let providers = target["proxy-providers"].as_mapping().unwrap();
        assert_eq!(providers.len(), 1);
    }

    #[test]
    fn detect_subscription_group_conflicts_reports_lb_and_standard_extension_conflicts() {
        let mut settings = Settings::default();
        let profile_id = "sub-1";
        settings.load_balance_groups.insert(
            profile_id.into(),
            vec![
                CrossSubLoadBalanceGroup {
                    id: Uuid::from_u128(51),
                    name: "Proxy".into(),
                    sources: vec!["src-a".into()],
                    ..Default::default()
                },
                CrossSubLoadBalanceGroup {
                    id: Uuid::from_u128(52),
                    name: "Unique-LB".into(),
                    sources: vec!["src-a".into()],
                    ..Default::default()
                },
            ],
        );
        let updated_yaml = "\
proxies:
  - {name: HK-01, type: direct}
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK-01]}
rules:
  - MATCH,Proxy
";
        let conflicts =
            super::super::detect_subscription_group_conflicts(updated_yaml, &settings, profile_id)
                .unwrap();
        assert_eq!(conflicts, vec!["Proxy".to_string()]);
    }
}
