//! Per-subscription edits. Original YAML is never rewritten; identities survive
//! subscription updates without copying the subscription's rule text into settings.
use crate::config::{Language, SUBSCRIPTION_RULES, Settings, parse_profile};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use yaml_serde::{Mapping, Value};

pub const FORM_TYPES: [&str; 18] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "GEOIP",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "SRC-IP-CIDR",
    "SRC-PORT",
    "DST-PORT",
    "NETWORK",
    "IN-PORT",
    "IN-TYPE",
    "RULE-SET",
    "DSCP",
    "MATCH",
];

pub(crate) const CUSTOM_RULE_LIMIT: usize = 1000;
pub(crate) const RULE_ORDER_ID_BYTES: usize = 80;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileRules {
    pub enabled: [bool; 5],
    pub custom: Vec<CustomRule>,
    /// Only persisted after an explicit reorder. Contains identities, not rule text.
    pub order: Vec<String>,
}
impl ProfileRules {
    pub fn for_profile(settings: &Settings, id: &str, builtin: bool) -> Arc<Self> {
        settings.rule_profiles.get(id).cloned().unwrap_or_else(|| {
            Arc::new(Self {
                enabled: if builtin {
                    [false; 5]
                } else {
                    settings.rule_overrides.enabled
                },
                ..Self::default()
            })
        })
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_custom_rules()?;
        if self.order.iter().any(|id| id.len() > RULE_ORDER_ID_BYTES) {
            bail!("规则排序标识无效");
        }
        let unique: BTreeSet<_> = self.order.iter().collect();
        if unique.len() != self.order.len() {
            bail!("规则排序不能包含重复项");
        }
        Ok(())
    }

    pub(crate) fn validate_custom_rules(&self) -> Result<()> {
        validate_custom_rule_list(&self.custom)
    }
}

/// Validate a slice of `CustomRule` entries (limit, unique UUIDs, rule syntax).
pub fn validate_custom_rule_list(rules: &[CustomRule]) -> Result<()> {
    if rules.len() > CUSTOM_RULE_LIMIT {
        bail!("自定义规则不能超过 {CUSTOM_RULE_LIMIT} 条");
    }
    let mut ids = BTreeSet::new();
    for rule in rules {
        uuid::Uuid::parse_str(&rule.id).context("自定义规则 ID 无效")?;
        if !ids.insert(&rule.id) {
            bail!("自定义规则 ID 重复");
        }
        // Disabled rules still need valid syntax; the core validates enabled
        // rules and referenced policies/providers before committing a draft.
        parts(&rule.rule)?;
    }
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub rule: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyBlock {
    Pinned,
    AppSite,
    GlobalSite,
    AppDefault,
    Subscription,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPipelineOrder {
    #[default]
    Default,
    AppDefaultBeforeGlobalSite,
    GlobalSiteBeforeAppSite,
}

impl RoutingPipelineOrder {
    pub const ALL: [Self; 3] = [
        Self::Default,
        Self::AppDefaultBeforeGlobalSite,
        Self::GlobalSiteBeforeAppSite,
    ];

    pub const fn blocks(&self) -> [PolicyBlock; 5] {
        match self {
            Self::Default => [
                PolicyBlock::Pinned,
                PolicyBlock::AppSite,
                PolicyBlock::GlobalSite,
                PolicyBlock::AppDefault,
                PolicyBlock::Subscription,
            ],
            Self::AppDefaultBeforeGlobalSite => [
                PolicyBlock::Pinned,
                PolicyBlock::AppSite,
                PolicyBlock::AppDefault,
                PolicyBlock::GlobalSite,
                PolicyBlock::Subscription,
            ],
            Self::GlobalSiteBeforeAppSite => [
                PolicyBlock::Pinned,
                PolicyBlock::GlobalSite,
                PolicyBlock::AppSite,
                PolicyBlock::AppDefault,
                PolicyBlock::Subscription,
            ],
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Default)
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::AppDefaultBeforeGlobalSite => "app_default_before_global_site",
            Self::GlobalSiteBeforeAppSite => "global_site_before_app_site",
        }
    }

    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "default" => Some(Self::Default),
            "app_default_before_global_site" => Some(Self::AppDefaultBeforeGlobalSite),
            "global_site_before_app_site" => Some(Self::GlobalSiteBeforeAppSite),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SiteRuleScope {
    Pinned,
    #[default]
    Global,
    App {
        app: String,
    },
}

impl SiteRuleScope {
    pub fn is_global(&self) -> bool {
        matches!(self, Self::Global)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppliedSiteRuleCounts {
    pub pinned: usize,
    pub global: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSiteRule {
    pub id: String,
    pub rule: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<crate::application_rules::Target>,
    #[serde(default, skip_serializing_if = "SiteRuleScope::is_global")]
    pub scope: SiteRuleScope,
}

/// Validate a slice of `BrowserSiteRule` entries (limit, unique UUIDs, syntax, optional target, and scope).
pub fn validate_browser_site_rule_list(rules: &[BrowserSiteRule]) -> Result<()> {
    if rules.len() > CUSTOM_RULE_LIMIT {
        bail!("自定义规则不能超过 {CUSTOM_RULE_LIMIT} 条");
    }
    let mut ids = BTreeSet::new();
    for rule in rules {
        uuid::Uuid::parse_str(&rule.id).context("自定义规则 ID 无效")?;
        if !ids.insert(&rule.id) {
            bail!("自定义规则 ID 重复");
        }
        parts(&rule.rule)?;
        if let Some(target) = &rule.target {
            crate::application_rules::validate_target(target)?;
        }
        if let SiteRuleScope::App { app } = &rule.scope {
            let trimmed = app.trim();
            ensure!(
                !trimmed.is_empty()
                    && trimmed.chars().count() <= 128
                    && app.len() <= 512
                    && !app.chars().any(char::is_control)
                    && !trimmed.contains(['/', '\\'])
                    && !matches!(trimmed, "." | ".."),
                "站点规则所属应用名称无效"
            );
        }
    }
    Ok(())
}

/// Collect secondary subscription IDs referenced by enabled browser site rules.
pub fn referenced_browser_site_profiles(
    rules: &[BrowserSiteRule],
    active_profile: Option<&str>,
) -> BTreeSet<String> {
    collect_referenced_site_profiles(rules.iter().filter(|r| r.enabled), active_profile)
}

fn collect_referenced_site_profiles<'a>(
    rules: impl Iterator<Item = &'a BrowserSiteRule>,
    active_profile: Option<&str>,
) -> BTreeSet<String> {
    use crate::application_rules::TargetKind;
    let mut ids = BTreeSet::new();
    for rule in rules {
        let Some(target) = &rule.target else {
            continue;
        };
        if matches!(
            target.kind,
            TargetKind::Profile | TargetKind::Group | TargetKind::Node
        ) && !target.profile_id.is_empty()
            && Some(target.profile_id.as_str()) != active_profile
        {
            ids.insert(target.profile_id.clone());
        }
    }
    ids
}

pub(crate) fn rewrite_site_rule_policy(raw: &str, new_policy: &str) -> Result<String> {
    let parsed = parts(raw)?;
    if parsed.policy == new_policy {
        return Ok(raw.to_owned());
    }
    if parsed.kind.eq_ignore_ascii_case("MATCH") {
        return Ok(format!("{},{new_policy}", parsed.kind));
    }
    if parsed.no_resolve {
        Ok(format!(
            "{},{},{new_policy},no-resolve",
            parsed.kind, parsed.payload
        ))
    } else {
        Ok(format!("{},{},{new_policy}", parsed.kind, parsed.payload))
    }
}
/// Stream a draft revision without allocating another copy of all rule text.
pub fn revision(rules: &ProfileRules) -> Result<String> {
    struct HashWriter(Sha256);
    impl std::io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, rules)?;
    Ok(crate::file_hash::hex(writer.0.finalize()))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    Custom,
    Shortcut,
    Subscription,
}
impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Custom => "自定义",
            Self::Shortcut => "快捷规则",
            Self::Subscription => "订阅",
        })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Row {
    pub id: String,
    pub raw: Arc<str>,
    pub source: Source,
    pub enabled: bool,
    pub duplicate: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Document {
    pub profile_id: String,
    pub builtin: bool,
    pub original: Vec<Row>,
    pub policies: Vec<String>,
    pub included: [bool; 5],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShortcutStatus {
    pub profile_id: String,
    pub builtin: bool,
    pub included: [bool; 5],
}

impl ShortcutStatus {
    pub fn from_raw(id: &str, builtin: bool, raw: &str) -> Result<Self> {
        let map = parse_profile(raw)?;
        let mut included = [false; 5];
        for rule in source_rules(&map)? {
            mark_shortcuts(&mut included, rule?);
        }
        Ok(Self {
            profile_id: id.to_owned(),
            builtin,
            included,
        })
    }
}

impl Document {
    pub fn from_raw(id: &str, builtin: bool, raw: &str) -> Result<Self> {
        let map = parse_profile(raw)?;
        let original = original_rows(&map)?;
        let mut included = [false; 5];
        for row in &original {
            mark_shortcuts(&mut included, &row.raw);
        }
        let mut policies: BTreeSet<String> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        for key in ["proxy-groups", "proxies"] {
            if let Some(Value::Sequence(items)) = map.get(Value::from(key)) {
                for item in items {
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        policies.insert(name.to_owned());
                    }
                }
            }
        }
        Ok(Self {
            profile_id: id.to_owned(),
            builtin,
            original,
            policies: policies.into_iter().collect(),
            included,
        })
    }

    pub fn from_raw_with_extra_policies(
        id: &str,
        builtin: bool,
        raw: &str,
        extra_policies: &[String],
    ) -> Result<Self> {
        let mut document = Self::from_raw(id, builtin, raw)?;
        if !extra_policies.is_empty() {
            let mut policies: BTreeSet<String> = document.policies.into_iter().collect();
            for policy in extra_policies {
                if !policy.trim().is_empty() {
                    policies.insert(policy.trim().to_owned());
                }
            }
            document.policies = policies.into_iter().collect();
        }
        Ok(document)
    }
    pub fn shortcut_status(&self) -> ShortcutStatus {
        ShortcutStatus {
            profile_id: self.profile_id.clone(),
            builtin: self.builtin,
            included: self.included,
        }
    }

    pub fn rows(&self, draft: &ProfileRules) -> (Vec<Row>, Vec<String>) {
        self.rows_for(draft, crate::geodata::GeoSource::MetaCubeX)
    }

    pub fn rows_for(
        &self,
        draft: &ProfileRules,
        geo_source: crate::geodata::GeoSource,
    ) -> (Vec<Row>, Vec<String>) {
        let (rows, mut warnings) = compose_for(&self.original, draft, self.builtin, geo_source);
        let mut missing = BTreeSet::new();
        for custom in draft.custom.iter().filter(|r| r.enabled) {
            if let Ok(parts) = parts(&custom.rule)
                && parts.kind != "SUB-RULE"
                && !self.policies.iter().any(|p| p == parts.policy)
            {
                missing.insert(parts.policy);
            }
        }
        for policy in missing {
            warnings.push(format!(
                "订阅中未找到策略“{policy}”，请确认名称或改选策略；应用时会再次校验。"
            ));
        }
        (rows, warnings)
    }
}

pub fn warning_in(warning: &str, language: Language) -> Cow<'_, str> {
    if language != Language::English {
        return warning.into();
    }
    for (prefix, suffix, english_prefix, english_suffix) in [
        (
            "有 ",
            " 条自定义规则已包含在订阅或其他规则中，保留原规则，不重复加入。",
            "Skipped duplicate custom rules already present in the subscription or other rules (",
            ").",
        ),
        (
            "订阅更新后有 ",
            " 条原规则已删除或更改；旧排序引用已跳过，可恢复订阅顺序重新整理。",
            "Skipped stale ordering references (",
            ") to subscription rules that were removed or changed. Restore the subscription order to reorder the rules.",
        ),
        (
            "MATCH 之后有 ",
            " 条规则不会被匹配，请检查顺序。",
            "Rules after MATCH will never be evaluated (",
            " affected). Check the rule order.",
        ),
    ] {
        if let Some(count) = warning
            .strip_prefix(prefix)
            .and_then(|value| value.strip_suffix(suffix))
            && !count.is_empty()
            && count.bytes().all(|byte| byte.is_ascii_digit())
        {
            return format!("{english_prefix}{count}{english_suffix}").into();
        }
    }
    if let Some(policy) = warning
        .strip_prefix("订阅中未找到策略“")
        .and_then(|value| value.strip_suffix("”，请确认名称或改选策略；应用时会再次校验。"))
    {
        return format!(
            "Policy “{policy}” was not found in the subscription. Check its name or choose another policy. It will be validated again when you apply the rules."
        )
        .into();
    }
    warning.into()
}

pub struct Parts<'a> {
    pub kind: &'a str,
    pub payload: &'a str,
    pub policy: &'a str,
    pub no_resolve: bool,
}
/// Split only top-level commas, so logical rules remain editable in text mode.
pub fn parts(raw: &str) -> Result<Parts<'_>> {
    parse_parts(raw, false)
}
/// Convert an unfinished editor draft without requiring its fields yet.
pub fn draft_parts(raw: &str) -> Result<Parts<'_>> {
    parse_parts(raw, true)
}
fn parse_parts(raw: &str, draft: bool) -> Result<Parts<'_>> {
    if raw.len() > 8192 || raw.contains(['\n', '\r', '\0']) {
        bail!("规则应为单行文本，且不超过 8192 字节");
    }
    let raw = raw.trim();
    let mut fields = Vec::new();
    let logical = ["AND,", "OR,", "NOT,", "SUB-RULE,"]
        .iter()
        .any(|prefix| raw.starts_with(prefix));
    let mut depth = 0usize;
    let mut begin = 0;
    for (index, ch) in raw.char_indices() {
        match ch {
            '(' if logical => depth += 1,
            ')' if logical => {
                depth = depth.checked_sub(1).context("规则括号不匹配")?;
            }
            ',' if depth == 0 => {
                fields.push((begin, index));
                begin = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        bail!("规则括号不匹配");
    }
    fields.push((begin, raw.len()));
    let field = |i: usize| raw[fields[i].0..fields[i].1].trim();
    let kind = field(0);
    if kind.is_empty()
        || !kind
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c == b'-' || c.is_ascii_digit())
    {
        bail!("规则类型无效，应使用 DOMAIN、GEOIP、MATCH 等大写类型");
    }
    let no_resolve = fields.len() > 2 && field(fields.len() - 1).eq_ignore_ascii_case("no-resolve");
    let count = fields.len() - usize::from(no_resolve);
    if (kind == "MATCH" && count != 2) || (kind != "MATCH" && count != 3) {
        bail!("规则格式应为 类型,内容,策略（MATCH 为 MATCH,策略）");
    }
    let policy = field(count - 1);
    if !draft && policy.is_empty() {
        bail!("请选择规则策略");
    }
    let payload = if count == 3 { field(1) } else { "" };
    if !draft && count == 3 && payload.is_empty() {
        bail!("规则内容不能为空");
    }
    Ok(Parts {
        kind,
        payload,
        policy,
        no_resolve,
    })
}
fn source_rules(map: &Mapping) -> Result<impl Iterator<Item = Result<&str>>> {
    let rules: &[Value] = match map.get(Value::from("rules")) {
        None | Some(Value::Null) => &[],
        Some(Value::Sequence(rules)) => rules,
        _ => bail!("订阅 rules 必须是规则列表"),
    };
    Ok(rules
        .iter()
        .map(|rule| rule.as_str().context("订阅规则必须是字符串")))
}

fn mark_shortcuts(included: &mut [bool; 5], rule: &str) {
    for (included, shortcut) in included.iter_mut().zip(SUBSCRIPTION_RULES) {
        *included = *included || same_shortcut(rule, shortcut);
    }
}

fn original_rows(map: &Mapping) -> Result<Vec<Row>> {
    let mut occurrences = BTreeMap::<String, usize>::new();
    source_rules(map)?
        .map(|rule| {
            let raw = rule?;
            let digest = Sha256::digest(raw.trim().as_bytes());
            let hash = crate::file_hash::hex(&digest[..16]);
            let occurrence = occurrences.entry(hash.clone()).or_default();
            let id = format!("s:{hash}:{occurrence}");
            *occurrence += 1;
            Ok(Row {
                id,
                raw: Arc::from(raw),
                source: Source::Subscription,
                enabled: true,
                duplicate: false,
            })
        })
        .collect()
}
fn raw_parts_match(a: &str, b: &str) -> bool {
    let mut a = a.split(',').map(str::trim);
    let mut b = b.split(',').map(str::trim);
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {}
            _ => return false,
        }
    }
}

pub fn same_shortcut(a: &str, b: &str) -> bool {
    if raw_parts_match(a, b) {
        return true;
    }
    let is_ads = |rule: &str| {
        raw_parts_match(rule, "GEOSITE,category-ads-all,REJECT")
            || raw_parts_match(rule, "GEOSITE,ads,REJECT")
    };
    is_ads(a) && is_ads(b)
}

pub fn ensure_unique_enabled(rows: &[Row], raw: &str, selected: Option<&str>) -> Result<()> {
    let shortcut = SUBSCRIPTION_RULES
        .iter()
        .find(|shortcut| same_shortcut(raw, shortcut));
    if rows.iter().any(|row| {
        row.enabled
            && Some(row.id.as_str()) != selected
            && (row.raw.trim() == raw.trim()
                || shortcut.is_some_and(|shortcut| same_shortcut(&row.raw, shortcut)))
    }) {
        bail!("已有相同的启用规则，请修改原规则或调整顺序");
    }
    Ok(())
}

fn compose_for(
    original: &[Row],
    draft: &ProfileRules,
    builtin: bool,
    geo_source: crate::geodata::GeoSource,
) -> (Vec<Row>, Vec<String>) {
    let mut rows: Vec<Row> = Vec::with_capacity(original.len() + draft.custom.len() + 5);
    let mut warnings = Vec::new();
    let mut duplicates = 0;
    for rule in &draft.custom {
        let shortcut = SUBSCRIPTION_RULES
            .iter()
            .find(|shortcut| same_shortcut(&rule.rule, shortcut));
        let duplicate = rule.enabled
            && original.iter().chain(rows.iter()).any(|row: &Row| {
                row.enabled
                    && (row.raw.trim() == rule.rule.trim()
                        || shortcut.is_some_and(|shortcut| same_shortcut(&row.raw, shortcut)))
            });
        duplicates += usize::from(duplicate);
        rows.push(Row {
            id: format!("c:{}", rule.id),
            raw: Arc::from(rule.rule.as_str()),
            source: Source::Custom,
            enabled: rule.enabled && !duplicate,
            duplicate,
        });
    }
    if duplicates > 0 {
        warnings.push(format!(
            "有 {duplicates} 条自定义规则已包含在订阅或其他规则中，保留原规则，不重复加入。"
        ));
    }
    let subscription_rules = crate::config::subscription_rules_for(geo_source);
    for (i, raw) in subscription_rules.iter().enumerate() {
        if !builtin
            && draft.enabled[i]
            && !original
                .iter()
                .chain(rows.iter().filter(|row| row.enabled))
                .any(|row| same_shortcut(&row.raw, raw))
        {
            rows.push(Row {
                id: format!("q:{i}"),
                raw: Arc::from(*raw),
                source: Source::Shortcut,
                enabled: true,
                duplicate: false,
            });
        }
    }
    rows.extend_from_slice(original);
    if !draft.order.is_empty() {
        let mut remaining: BTreeMap<String, Row> =
            rows.into_iter().map(|row| (row.id.clone(), row)).collect();
        rows = Vec::with_capacity(remaining.len());
        let mut missing = 0;
        for id in &draft.order {
            if let Some(row) = remaining.remove(id) {
                rows.push(row);
            } else if id.starts_with("s:") {
                missing += 1;
            }
        }
        if missing > 0 {
            warnings.push(format!("订阅更新后有 {missing} 条原规则已删除或更改；旧排序引用已跳过，可恢复订阅顺序重新整理。"));
        }
        // Bucket new rows before a surviving original neighbour. This is
        // O(n log n), including a completely replaced, very large subscription.
        let positions: BTreeMap<_, _> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.as_str(), i))
            .collect();
        let fallback = rows
            .iter()
            .position(|r| r.raw.trim_start().starts_with("MATCH,"))
            .unwrap_or(rows.len());
        let mut buckets: BTreeMap<usize, (Vec<Row>, Vec<Row>)> = BTreeMap::new();
        let mut next = fallback;
        for original in original.iter().rev() {
            if let Some(&at) = positions.get(original.id.as_str()) {
                next = at;
            } else if let Some(row) = remaining.remove(&original.id) {
                buckets.entry(next).or_default().1.push(row);
            }
        }
        for (_, upstream) in buckets.values_mut() {
            upstream.reverse();
        }
        let custom_at = rows
            .iter()
            .position(|r| r.source != Source::Custom)
            .unwrap_or(rows.len());
        for rule in &draft.custom {
            if let Some(row) = remaining.remove(&format!("c:{}", rule.id)) {
                buckets.entry(custom_at).or_default().0.push(row);
            }
        }
        let shortcut_at = rows
            .iter()
            .position(|r| r.source == Source::Subscription)
            .unwrap_or(rows.len());
        for i in 0..5 {
            if let Some(row) = remaining.remove(&format!("q:{i}")) {
                buckets.entry(shortcut_at).or_default().0.push(row);
            }
        }
        let mut merged = Vec::with_capacity(
            rows.len()
                + buckets
                    .values()
                    .map(|(a, b)| a.len() + b.len())
                    .sum::<usize>(),
        );
        for (at, row) in rows.into_iter().enumerate() {
            if let Some((extra, upstream)) = buckets.remove(&at) {
                merged.extend(extra);
                merged.extend(upstream);
            }
            merged.push(row);
        }
        for (extra, upstream) in buckets.into_values() {
            merged.extend(extra);
            merged.extend(upstream);
        }
        rows = merged;
    }
    if let Some(at) = rows
        .iter()
        .position(|r| r.enabled && r.raw.trim_start().starts_with("MATCH,"))
    {
        let hidden = rows[at + 1..].iter().filter(|r| r.enabled).count();
        if hidden > 0 {
            warnings.push(format!(
                "MATCH 之后有 {hidden} 条规则不会被匹配，请检查顺序。"
            ));
        }
    }
    (rows, warnings)
}
pub fn apply(map: &mut Mapping, draft: &ProfileRules, builtin: bool) -> Result<()> {
    apply_for(map, draft, builtin, crate::geodata::GeoSource::MetaCubeX)
}

pub fn apply_for(
    map: &mut Mapping,
    draft: &ProfileRules,
    builtin: bool,
    geo_source: crate::geodata::GeoSource,
) -> Result<()> {
    draft.validate()?;
    let original = original_rows(map)?;
    let (rows, _) = compose_for(&original, draft, builtin, geo_source);
    map.insert(
        Value::from("rules"),
        Value::Sequence(
            rows.into_iter()
                .filter(|r| r.enabled)
                .map(|r| Value::from(r.raw.as_ref()))
                .collect(),
        ),
    );
    Ok(())
}

/// Prepend highest-priority browser extension site rules at index `0` of `rules:`.
/// Rules whose target policy or rule-set is absent in this compiled profile are skipped
/// so switching subscriptions or using the built-in direct profile stays valid.
pub fn apply_browser_site_rules(map: &mut Mapping, rules: &[BrowserSiteRule]) -> Result<()> {
    apply_browser_site_rules_with_context(map, rules, None, &[])
}

/// Prepend browser extension site rules at index `0` of `rules:`, synthesizing any
/// referenced secondary subscriptions into isolated namespaces.
pub fn apply_browser_site_rules_with_context(
    map: &mut Mapping,
    rules: &[BrowserSiteRule],
    active_profile_id: Option<&str>,
    secondary_profiles: &[crate::config::multi_subscription::SecondaryProfile<'_>],
) -> Result<()> {
    apply_browser_site_rules_segmented(map, rules, active_profile_id, secondary_profiles)?;
    Ok(())
}

fn compile_global_browser_site_rule(
    rule: &BrowserSiteRule,
    map: &Mapping,
    active_profile_id: Option<&str>,
    synthesized: &BTreeMap<String, crate::config::multi_subscription::SynthesizedProfile>,
    targets: &BTreeSet<String>,
) -> Result<Option<Value>> {
    use crate::application_rules::TargetKind;
    let parsed = parts(&rule.rule)?;
    if parsed.kind == "RULE-SET" {
        let provider_ok = map
            .get("rule-providers")
            .and_then(Value::as_mapping)
            .is_some_and(|providers| providers.contains_key(Value::from(parsed.payload)));
        if !provider_ok {
            return Ok(None);
        }
    }
    if let Some(target) = &rule.target {
        let resolved_policy = match target.kind {
            TargetKind::Follow => None,
            TargetKind::Direct => Some("DIRECT".to_owned()),
            TargetKind::Reject => Some("REJECT".to_owned()),
            TargetKind::Profile => {
                if Some(target.profile_id.as_str()) == active_profile_id {
                    None
                } else {
                    synthesized
                        .get(&target.profile_id)
                        .map(|sub| sub.entry_proxy.clone())
                }
            }
            TargetKind::LoadBalanceGroup => {
                targets.contains(&target.name).then(|| target.name.clone())
            }
            TargetKind::Group | TargetKind::Node => {
                if target.profile_id.is_empty()
                    || Some(target.profile_id.as_str()) == active_profile_id
                {
                    targets.contains(&target.name).then(|| target.name.clone())
                } else {
                    synthesized
                        .get(&target.profile_id)
                        .and_then(|sub| sub.namespaced_target(target))
                }
            }
        };
        return Ok(match resolved_policy {
            Some(policy) => Some(Value::from(rewrite_site_rule_policy(&rule.rule, &policy)?)),
            None => None,
        });
    }

    let policy_ok = if parsed.kind == "SUB-RULE" {
        map.get("sub-rules")
            .and_then(|value| value.get(parsed.policy))
            .is_some()
    } else {
        targets.contains(parsed.policy)
    };
    Ok(policy_ok.then(|| Value::from(rule.rule.as_str())))
}

/// Prepend `Pinned` (index `0..pinned`) and `Global` (index `pinned..pinned+global`)
/// browser site rules into `rules:`. `App`-scoped rules never enter global `rules:`.
pub fn apply_browser_site_rules_segmented(
    map: &mut Mapping,
    rules: &[BrowserSiteRule],
    active_profile_id: Option<&str>,
    secondary_profiles: &[crate::config::multi_subscription::SecondaryProfile<'_>],
) -> Result<AppliedSiteRuleCounts> {
    validate_browser_site_rule_list(rules)?;
    let has_global_or_pinned = rules
        .iter()
        .any(|r| r.enabled && !matches!(r.scope, SiteRuleScope::App { .. }));
    if !has_global_or_pinned {
        return Ok(AppliedSiteRuleCounts::default());
    }
    let referenced = collect_referenced_site_profiles(
        rules
            .iter()
            .filter(|r| r.enabled && !matches!(r.scope, SiteRuleScope::App { .. })),
        active_profile_id,
    );
    let synthesized = if referenced.is_empty() {
        BTreeMap::new()
    } else {
        let mut occupied = BTreeSet::new();
        crate::config::multi_subscription::synthesize(
            map,
            &referenced,
            secondary_profiles,
            &mut occupied,
        )?
    };
    let targets: BTreeSet<String> = ["proxies", "proxy-groups"]
        .into_iter()
        .filter_map(|key| map.get(key).and_then(Value::as_sequence))
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .chain([
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "COMPATIBLE",
            "PASS",
            "PASS-RULE",
            "GLOBAL",
        ])
        .map(str::to_owned)
        .collect();
    let mut pinned_rules = Vec::new();
    let mut global_rules = Vec::new();
    for rule in rules
        .iter()
        .filter(|rule| rule.enabled && matches!(rule.scope, SiteRuleScope::Pinned))
    {
        if let Some(line) =
            compile_global_browser_site_rule(rule, map, active_profile_id, &synthesized, &targets)?
        {
            pinned_rules.push(line);
        }
    }
    for rule in rules
        .iter()
        .filter(|rule| rule.enabled && matches!(rule.scope, SiteRuleScope::Global))
    {
        if let Some(line) =
            compile_global_browser_site_rule(rule, map, active_profile_id, &synthesized, &targets)?
        {
            global_rules.push(line);
        }
    }
    let counts = AppliedSiteRuleCounts {
        pinned: pinned_rules.len(),
        global: global_rules.len(),
    };
    if counts.pinned == 0 && counts.global == 0 {
        return Ok(counts);
    }
    let existing = match map.remove("rules") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(existing)) => existing,
        _ => bail!("订阅 rules 必须是规则列表"),
    };
    let mut prepended = Vec::with_capacity(counts.pinned + counts.global + existing.len());
    prepended.extend(pinned_rules);
    prepended.extend(global_rules);
    prepended.extend(existing);
    map.insert(Value::from("rules"), Value::Sequence(prepended));
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_status_matches_full_document_and_checks_every_rule() {
        let raw =
            "proxies: []\nrules:\n  - ' geosite , CATEGORY-ADS-ALL , reject '\n  - MATCH,DIRECT\n";
        let full = Document::from_raw("fixture", false, raw).unwrap();
        let summary = ShortcutStatus::from_raw("fixture", false, raw).unwrap();
        assert_eq!(summary.profile_id, full.profile_id);
        assert_eq!(summary.builtin, full.builtin);
        assert_eq!(summary.included, full.included);
        assert!(summary.included[0]);
        let malformed = format!("{raw}  - 42\n");
        assert_eq!(
            ShortcutStatus::from_raw("fixture", false, &malformed)
                .unwrap_err()
                .to_string(),
            Document::from_raw("fixture", false, &malformed)
                .unwrap_err()
                .to_string()
        );
    }

    #[test]
    fn warnings_translate_at_presentation_and_preserve_unknown_text() {
        let cases = [
            (
                "有 12 条自定义规则已包含在订阅或其他规则中，保留原规则，不重复加入。",
                "Skipped duplicate custom rules already present in the subscription or other rules (12).",
            ),
            (
                "订阅更新后有 2 条原规则已删除或更改；旧排序引用已跳过，可恢复订阅顺序重新整理。",
                "Skipped stale ordering references (2) to subscription rules that were removed or changed. Restore the subscription order to reorder the rules.",
            ),
            (
                "MATCH 之后有 3 条规则不会被匹配，请检查顺序。",
                "Rules after MATCH will never be evaluated (3 affected). Check the rule order.",
            ),
            (
                "订阅中未找到策略“店铺“香港”；東京”，请确认名称或改选策略；应用时会再次校验。",
                "Policy “店铺“香港”；東京” was not found in the subscription. Check its name or choose another policy. It will be validated again when you apply the rules.",
            ),
        ];
        for (raw, english) in cases {
            assert_eq!(warning_in(raw, Language::SimplifiedChinese), raw);
            assert_eq!(warning_in(raw, Language::English), english);
        }
        for raw in [
            "订阅更新后有供应商提示；请保留原文",
            "MATCH 之后有 不明 条规则不会被匹配，请检查顺序。",
        ] {
            assert_eq!(warning_in(raw, Language::English), raw);
        }
    }

    fn document(rules: &[&str]) -> Document {
        let raw =
            yaml_serde::to_string(&serde_json::json!({"proxies": [], "rules": rules})).unwrap();
        Document::from_raw("test", false, &raw).unwrap()
    }
    fn custom(raw: &str, enabled: bool) -> CustomRule {
        CustomRule {
            id: uuid::Uuid::new_v4().to_string(),
            rule: raw.into(),
            enabled,
        }
    }
    #[test]
    fn defaults_and_existing_shortcuts_preserve_subscription() {
        let doc = document(&["GEOSITE, CN ,direct", "MATCH,DIRECT"]);
        assert!(doc.included[3]);
        let draft = ProfileRules {
            enabled: [true; 5],
            ..Default::default()
        };
        let (rows, _) = doc.rows(&draft);
        assert_eq!(rows.len(), 6);
        assert_eq!(&*rows[4].raw, "GEOSITE, CN ,direct");
        assert_eq!(doc.rows(&ProfileRules::default()).0.len(), 2);
    }
    #[test]
    fn disabled_custom_rules_do_not_reach_runtime() {
        let mut map = parse_profile("proxies: []\nrules: [\"MATCH,DIRECT\"]").unwrap();
        let draft = ProfileRules {
            custom: vec![custom("DOMAIN,example.com,REJECT", false)],
            ..Default::default()
        };
        apply(&mut map, &draft, false).unwrap();
        assert_eq!(map[Value::from("rules")].as_sequence().unwrap().len(), 1);
    }
    #[test]
    fn updates_rebase_and_new_rules_stay_before_fallback() {
        let doc = document(&[
            "DOMAIN,a.test,DIRECT",
            "DOMAIN,b.test,REJECT",
            "MATCH,DIRECT",
        ]);
        let draft = ProfileRules {
            order: [1, 0, 2].map(|i| doc.original[i].id.clone()).to_vec(),
            ..Default::default()
        };
        let updated = document(&[
            "DOMAIN,a.test,DIRECT",
            "DOMAIN,new.test,DIRECT",
            "MATCH,DIRECT",
        ]);
        let (rows, warnings) = updated.rows(&draft);
        assert_eq!(&*rows[1].raw, "DOMAIN,new.test,DIRECT");
        assert_eq!(&*rows[2].raw, "MATCH,DIRECT");
        assert_eq!(warnings.len(), 1);
    }
    #[test]
    fn duplicate_subscription_rules_have_distinct_stable_ids() {
        let a = document(&[
            "DOMAIN,a.test,DIRECT",
            "DOMAIN,a.test,DIRECT",
            "MATCH,DIRECT",
        ]);
        let b = document(&[
            "DOMAIN,new.test,DIRECT",
            "DOMAIN,a.test,DIRECT",
            "DOMAIN,a.test,DIRECT",
            "MATCH,DIRECT",
        ]);
        assert_ne!(a.original[0].id, a.original[1].id);
        assert_eq!(a.original[0].id, b.original[1].id);
        assert_eq!(a.original[1].id, b.original[2].id);
    }
    #[test]
    fn parser_preserves_logical_rules_and_rejects_multiline() {
        let p = parts("AND,((DOMAIN,a.test),(NETWORK,TCP)),DIRECT").unwrap();
        assert_eq!(p.policy, "DIRECT");
        assert_eq!(
            parts(r"DOMAIN-REGEX,[(]example[)],DIRECT").unwrap().payload,
            "[(]example[)]"
        );
        assert_eq!(p.payload, "((DOMAIN,a.test),(NETWORK,TCP))");
        assert!(parts("DOMAIN,a.test,DIRECT\nMATCH,REJECT").is_err());
        assert!(parts("MATCH,").is_err());
        assert!(parts("DOMAIN,a.test,DIRECT,wrong").is_err());
    }
    #[test]
    fn profile_preferences_are_isolated_and_upgrade_keeps_old_switches() {
        let mut settings = Settings::default();
        settings.rule_overrides.enabled[0] = true;
        assert!(ProfileRules::for_profile(&settings, "old", false).enabled[0]);
        settings
            .rule_profiles
            .insert("edited".into(), Arc::new(ProfileRules::default()));
        assert!(!ProfileRules::for_profile(&settings, "edited", false).enabled[0]);
        assert!(ProfileRules::for_profile(&settings, "other", false).enabled[0]);
        assert_eq!(
            ProfileRules::for_profile(&settings, "default", true).enabled,
            [false; 5]
        );
    }
    #[test]
    fn upstream_duplicates_are_not_reinserted_and_shortcuts_keep_case_compatibility() {
        let doc = document(&[
            "GEOSITE, CN ,DIRECT",
            "DOMAIN,a.test,DIRECT",
            "MATCH,DIRECT",
        ]);
        let draft = ProfileRules {
            enabled: [false, false, false, true, false],
            custom: vec![
                custom("GEOSITE,CN,DIRECT", true),
                custom("DOMAIN,a.test,DIRECT", true),
            ],
            ..Default::default()
        };
        let (rows, warnings) = doc.rows(&draft);
        assert_eq!(rows.iter().filter(|r| r.enabled).count(), 3);
        assert!(rows[..2].iter().all(|r| r.duplicate));
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn enabled_rule_validation_matches_existing_and_shortcut_rules() {
        let doc = document(&["GEOSITE,CN,DIRECT", "DOMAIN,a.test,DIRECT"]);
        let (rows, _) = doc.rows(&ProfileRules::default());
        assert!(ensure_unique_enabled(&rows, "GEOSITE, cn ,DIRECT", None).is_err());
        assert!(ensure_unique_enabled(&rows, " DOMAIN,a.test,DIRECT ", None).is_err());
        assert!(ensure_unique_enabled(&rows, "DOMAIN,b.test,DIRECT", None).is_ok());
        assert!(ensure_unique_enabled(&rows, "DOMAIN,a.test,DIRECT", Some(&rows[1].id)).is_ok());
    }

    #[test]
    fn pipeline_order_and_site_rule_scope_contracts_and_validation() {
        use PolicyBlock::*;
        assert_eq!(
            RoutingPipelineOrder::Default.blocks(),
            [Pinned, AppSite, GlobalSite, AppDefault, Subscription]
        );
        assert_eq!(
            RoutingPipelineOrder::AppDefaultBeforeGlobalSite.blocks(),
            [Pinned, AppSite, AppDefault, GlobalSite, Subscription]
        );
        assert_eq!(
            RoutingPipelineOrder::GlobalSiteBeforeAppSite.blocks(),
            [Pinned, GlobalSite, AppSite, AppDefault, Subscription]
        );
        assert!(RoutingPipelineOrder::Default.is_default());
        assert!(!RoutingPipelineOrder::AppDefaultBeforeGlobalSite.is_default());
        for order in RoutingPipelineOrder::ALL {
            assert_eq!(
                RoutingPipelineOrder::from_str_id(order.as_str()),
                Some(order)
            );
            let encoded = serde_json::to_string(&order).unwrap();
            let decoded: RoutingPipelineOrder = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, order);
        }
        assert_eq!(
            RoutingPipelineOrder::from_str_id("app-default-before-global-site"),
            Some(RoutingPipelineOrder::AppDefaultBeforeGlobalSite)
        );
        assert_eq!(RoutingPipelineOrder::from_str_id("unknown"), None);

        // Legacy JSON without `scope` defaults to Global; Global omits `scope` on serialization.
        let legacy: BrowserSiteRule = serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::from_u128(1).to_string(),
            "rule": "DOMAIN,example.test,DIRECT",
            "enabled": true
        }))
        .unwrap();
        assert_eq!(legacy.scope, SiteRuleScope::Global);
        let serialized_legacy = serde_json::to_value(&legacy).unwrap();
        assert!(serialized_legacy.get("scope").is_none());

        let app_rule = BrowserSiteRule {
            id: uuid::Uuid::from_u128(2).to_string(),
            rule: "DOMAIN,app.test,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::App {
                app: "Google Chrome".into(),
            },
        };
        let app_json = serde_json::to_value(&app_rule).unwrap();
        assert_eq!(app_json["scope"]["kind"], "app");
        assert_eq!(app_json["scope"]["app"], "Google Chrome");
        assert_eq!(
            serde_json::from_value::<BrowserSiteRule>(app_json).unwrap(),
            app_rule
        );

        let max_len_rule = BrowserSiteRule {
            scope: SiteRuleScope::App {
                app: "网".repeat(128),
            },
            ..app_rule.clone()
        };
        validate_browser_site_rule_list(&[max_len_rule]).unwrap();

        for bad_app in [
            "",
            "   ",
            "\t\n",
            "bad/path",
            r"bad\path",
            ".",
            "..",
            "bad\x07app",
            &"a".repeat(129),
        ] {
            let bad = BrowserSiteRule {
                scope: SiteRuleScope::App {
                    app: bad_app.into(),
                },
                ..app_rule.clone()
            };
            assert!(
                validate_browser_site_rule_list(&[bad]).is_err(),
                "{bad_app:?}"
            );
        }
    }

    #[test]
    fn segmented_browser_site_rules_order_pinned_before_global_and_exclude_app_scope() {
        let sec_id = "22345678-1234-4234-8234-123456789abc";
        let sec_raw = "proxies:\n  - {name: SecNode, type: socks5, server: 10.0.0.2, port: 1080}\nrules:\n  - MATCH,SecNode\n";
        let primary_raw = "proxies:\n  - {name: NodeA, type: socks5, server: 10.0.0.1, port: 1080}\nrules:\n  - DOMAIN,sub.test,DIRECT\n  - MATCH,NodeA\n";
        let mut map = parse_profile(primary_raw).unwrap();
        let rules = vec![
            BrowserSiteRule {
                id: uuid::Uuid::from_u128(1).to_string(),
                rule: "DOMAIN,global-first.test,DIRECT".into(),
                enabled: true,
                target: None,
                scope: SiteRuleScope::Global,
            },
            BrowserSiteRule {
                id: uuid::Uuid::from_u128(2).to_string(),
                rule: "DOMAIN,app-only.test,SecSub".into(),
                enabled: true,
                target: Some(crate::application_rules::Target {
                    kind: crate::application_rules::TargetKind::Profile,
                    name: "SecSub".into(),
                    profile_id: sec_id.into(),
                    ..Default::default()
                }),
                scope: SiteRuleScope::App {
                    app: "chrome.exe".into(),
                },
            },
            BrowserSiteRule {
                id: uuid::Uuid::from_u128(3).to_string(),
                rule: "DOMAIN,pinned.test,REJECT".into(),
                enabled: true,
                target: None,
                scope: SiteRuleScope::Pinned,
            },
            BrowserSiteRule {
                id: uuid::Uuid::from_u128(4).to_string(),
                rule: "DOMAIN,missing-policy.test,Missing".into(),
                enabled: true,
                target: None,
                scope: SiteRuleScope::Pinned,
            },
        ];

        let counts = apply_browser_site_rules_segmented(
            &mut map,
            &rules,
            None,
            &[crate::config::multi_subscription::SecondaryProfile {
                id: sec_id,
                name: "SecSub",
                raw: sec_raw,
            }],
        )
        .unwrap();
        assert_eq!(
            counts,
            AppliedSiteRuleCounts {
                pinned: 1,
                global: 1
            }
        );
        let emitted: Vec<&str> = map["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            emitted,
            vec![
                "DOMAIN,pinned.test,REJECT",
                "DOMAIN,global-first.test,DIRECT",
                "DOMAIN,sub.test,DIRECT",
                "MATCH,NodeA",
            ]
        );
        // App-scoped secondary profile must NOT be synthesized into the global config.
        assert_eq!(map["proxies"].as_sequence().unwrap().len(), 1);
    }

    #[test]
    fn site_routing_upsert_and_eval_respect_scopes() {
        let mut browser_rules = vec![
            BrowserSiteRule {
                id: uuid::Uuid::from_u128(10).to_string(),
                rule: "DOMAIN,shared.test,REJECT".into(),
                enabled: true,
                target: None,
                scope: SiteRuleScope::Pinned,
            },
            BrowserSiteRule {
                id: uuid::Uuid::from_u128(11).to_string(),
                rule: "DOMAIN,app-only.test,REJECT".into(),
                enabled: true,
                target: None,
                scope: SiteRuleScope::App {
                    app: "chrome.exe".into(),
                },
            },
        ];

        // Global upsert must not overwrite Pinned or App entries for the same host.
        let outcome = crate::site_routing::upsert_browser_site_rule(
            &mut browser_rules,
            "DOMAIN,shared.test,DIRECT".into(),
            None,
        )
        .unwrap();
        assert!(!outcome.updated);
        assert_eq!(browser_rules.len(), 3);
        assert_eq!(browser_rules[0].scope, SiteRuleScope::Global);
        assert_eq!(browser_rules[1].scope, SiteRuleScope::Pinned);

        // Evaluating shared.test prefers Pinned over Global; app-only.test is ignored.
        let doc = document(&["MATCH,DIRECT"]);
        let (rows, _) = doc.rows(&ProfileRules::default());
        let shared_eval = crate::site_routing::evaluate_site_rules(
            "rule",
            &browser_rules,
            &rows,
            &[],
            &[],
            "shared.test",
            None,
        );
        assert_eq!(
            shared_eval.verdict,
            crate::site_routing::RouteVerdict::Reject
        );

        let app_eval = crate::site_routing::evaluate_site_rules(
            "rule",
            &browser_rules,
            &rows,
            &[],
            &[],
            "app-only.test",
            None,
        );
        assert_eq!(app_eval.verdict, crate::site_routing::RouteVerdict::Direct);
    }
}
