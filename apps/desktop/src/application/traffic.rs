//! Desktop application state, query orchestration, and presentation for the Traffic Statistics page.
use super::*;
use peko::control::{
    DesktopApplicationRulesChange as Change, DesktopApplicationRulesDocument as Document,
    DesktopApplicationRulesStatus as Status,
};
use peko_client_core::api::{
    TrafficDateRange, TrafficGroupBy, TrafficLedgerQuery, TrafficLedgerReport, TrafficScope,
    display_group_name, display_policy_name,
};
use peko_client_core::config::multi_subscription::strip_any_secondary_prefix;
use peko_client_core::{
    application_rules::{LIMIT, RouteMode, Target, TargetKind},
    desktop_application_rules::{
        APP_CUSTOM_RULE_LIMIT, AppCustomRule, GLOBAL_PROFILE_ID, MatchMode, Rule,
        supports_route_mode, validate,
    },
};
use peko_client_runtime::control::{Command, TrafficLedgerEnvelope, desktop_traffic_request};
use peko_desktop_protocol::{TrafficChipItem, TrafficDetailItem, TrafficTableRow, UiData};
use std::collections::{BTreeMap, BTreeSet};

const TABLE_QUERY_LIMIT: usize = 500;
const DETAIL_QUERY_LIMIT: usize = 15;
const DETAIL_ROUTE_QUERY_LIMIT: usize = 500;
const TABLE_PAGE_SIZE: usize = 25;
const LEDGER_RETENTION_DAYS: u32 = 62;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum SortColumn {
    #[default]
    Total = 0,
    Download = 1,
    Upload = 2,
    Connections = 3,
}

impl SortColumn {
    pub(crate) const fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Download,
            2 => Self::Upload,
            3 => Self::Connections,
            _ => Self::Total,
        }
    }

    pub(crate) const fn to_index(self) -> i32 {
        self as i32
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DetailBreakdown {
    pub(crate) primary_dim: Option<TrafficGroupBy>,
    pub(crate) primary_report: Option<TrafficLedgerReport>,
    pub(crate) secondary_dim: Option<TrafficGroupBy>,
    pub(crate) secondary_report: Option<TrafficLedgerReport>,
    pub(crate) profile_labels: BTreeMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct TrafficDetailState {
    pub(crate) row_id: String,
    pub(crate) app_raw: Option<String>,
    pub(crate) group_raw: Option<String>,
    pub(crate) policy_raw: Option<String>,
    pub(crate) source_raw: Option<String>,
    pub(crate) host_raw: Option<String>,
    pub(crate) app_label: String,
    pub(crate) group_label: String,
    pub(crate) policy_label: String,
    pub(crate) source_label: String,
    pub(crate) host_label: String,
    pub(crate) download: u64,
    pub(crate) upload: u64,
    pub(crate) requests: u64,
    pub(crate) share_text: String,
    pub(crate) busy: bool,
    pub(crate) generation: u64,
    pub(crate) task: Option<AbortHandle>,
    pub(crate) breakdown: Option<DetailBreakdown>,
    pub(crate) error: Option<String>,
    pub(crate) rule_profile: String,
    pub(crate) rule_doc: Option<Document>,
    pub(crate) rule_selected_target: Option<Target>,
    pub(crate) rule_selected_route_mode: RouteMode,
    pub(crate) rule_context: u64,
    pub(crate) rule_loading: bool,
    pub(crate) rule_saving: bool,
    pub(crate) rule_saved: bool,
    pub(crate) rule_error: Option<String>,
    pub(crate) rule_task: Option<AbortHandle>,
}

impl Drop for TrafficDetailState {
    fn drop(&mut self) {
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        if let Some(handle) = self.rule_task.take() {
            handle.abort();
        }
    }
}

pub(crate) struct State {
    pub(crate) dimensions: Vec<TrafficGroupBy>,
    pub(crate) range: TrafficDateRange,
    pub(crate) scope: TrafficScope,
    pub(crate) sort: SortColumn,
    pub(crate) search: String,
    pub(crate) page: usize,
    pub(crate) settings_open: bool,
    pub(crate) filter_app: Option<String>,
    pub(crate) filter_group: Option<String>,
    pub(crate) filter_policy: Option<String>,
    pub(crate) filter_source: Option<String>,
    pub(crate) filter_host: Option<String>,
    pub(crate) envelope: Option<TrafficLedgerEnvelope>,
    pub(crate) busy: bool,
    pub(crate) error: Option<String>,
    pub(crate) generation: u64,
    pub(crate) task: Option<AbortHandle>,
    pub(crate) detail: Option<TrafficDetailState>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            dimensions: vec![
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
            ],
            range: TrafficDateRange::Last7Days,
            scope: TrafficScope::All,
            sort: SortColumn::Total,
            search: String::new(),
            page: 0,
            settings_open: false,
            filter_app: None,
            filter_group: None,
            filter_policy: None,
            filter_source: None,
            filter_host: None,
            envelope: None,
            busy: false,
            error: None,
            generation: 0,
            task: None,
            detail: None,
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl State {
    pub(crate) fn has_dim(&self, dim: TrafficGroupBy) -> bool {
        self.dimensions.contains(&dim)
    }

    pub(crate) fn preset_index(&self) -> i32 {
        match self.dimensions.as_slice() {
            [
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
            ] => 0,
            [TrafficGroupBy::App] => 1,
            [TrafficGroupBy::Policy, TrafficGroupBy::Source] => 2,
            [
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
                TrafficGroupBy::Host,
            ] => 3,
            _ => -1,
        }
    }

    pub(crate) fn has_active_filters(&self) -> bool {
        self.filter_app.is_some()
            || self.filter_group.is_some()
            || self.filter_policy.is_some()
            || self.filter_source.is_some()
            || self.filter_host.is_some()
    }

    fn resolved_query(&self) -> TrafficLedgerQuery {
        let today = chrono::Local::now().date_naive();
        let (from, to) = self.range.resolve_dates(today);
        TrafficLedgerQuery {
            group_by: self.dimensions.clone(),
            from: Some(from),
            to: Some(to),
            app: self.filter_app.clone(),
            group: self.filter_group.clone(),
            policy: self.filter_policy.clone(),
            source: self.filter_source.clone(),
            host: self.filter_host.clone(),
            interface: None,
            traffic_scope: self.scope,
            limit: Some(TABLE_QUERY_LIMIT),
        }
    }
}

#[derive(Clone, Debug)]
struct PreparedRow {
    row_id: String,
    raw_app: String,
    raw_group: String,
    raw_policy: String,
    raw_source: String,
    raw_host: String,
    app: String,
    group: String,
    group_tone: i32,
    policy: String,
    source: String,
    host: String,
    download: u64,
    upload: u64,
    total: u64,
    requests: u64,
}

fn canonical_sort_dims(selected: impl Fn(TrafficGroupBy) -> bool) -> Vec<TrafficGroupBy> {
    TrafficGroupBy::ALL_TABLE_DIMS
        .into_iter()
        .filter(|dim| selected(*dim))
        .collect()
}

fn format_share(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "0%".to_owned();
    }
    let pct = (part as f64) * 100.0 / (whole as f64);
    if part > 0 && pct < 0.1 {
        "<0.1%".to_owned()
    } else if pct >= 99.95 {
        "100%".to_owned()
    } else {
        format!("{pct:.1}%")
    }
}

fn share_fraction(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        return 0.0;
    }
    ((part as f64) / (whole as f64)).clamp(0.0, 1.0) as f32
}

fn dim_label(dim: TrafficGroupBy, language: Language) -> &'static str {
    match dim {
        TrafficGroupBy::App => messages::traffic_dim_app(language),
        TrafficGroupBy::Group => messages::traffic_dim_group(language),
        TrafficGroupBy::Policy => messages::traffic_dim_policy(language),
        TrafficGroupBy::Source => messages::traffic_dim_source(language),
        TrafficGroupBy::Host => messages::traffic_dim_host(language),
        TrafficGroupBy::Interface | TrafficGroupBy::Day => "",
    }
}

fn parse_dim_key(key: &str) -> Option<TrafficGroupBy> {
    match key.trim() {
        "app" => Some(TrafficGroupBy::App),
        "group" => Some(TrafficGroupBy::Group),
        "policy" => Some(TrafficGroupBy::Policy),
        "source" => Some(TrafficGroupBy::Source),
        "host" => Some(TrafficGroupBy::Host),
        _ => None,
    }
}

fn resolve_source_label(
    source_id: &str,
    profiles: &[Profile],
    profile_labels: Option<&BTreeMap<String, String>>,
    language: Language,
) -> String {
    if source_id.is_empty() {
        return messages::traffic_direct_source(language).to_owned();
    }
    if let Some(profile) = profiles.iter().find(|profile| profile.id == source_id) {
        return profile.display_name(language).to_owned();
    }
    if let Some(label) = profile_labels.and_then(|labels| labels.get(source_id))
        && !label.is_empty()
    {
        return messages::traffic_deleted_profile_suffix(language, label);
    }
    source_id.to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrafficVerdict {
    None,
    Proxy,
    Direct,
    Reject,
    ProxyDirect,
    Mixed,
}

impl TrafficVerdict {
    fn badge(self, language: Language) -> (&'static str, i32) {
        match self {
            Self::Proxy => (messages::traffic_verdict_proxy(language), 0),
            Self::Direct => (messages::traffic_verdict_direct(language), 1),
            Self::Reject => (messages::traffic_verdict_reject(language), 3),
            Self::ProxyDirect => (messages::traffic_verdict_proxy_direct(language), 2),
            Self::Mixed => (messages::traffic_verdict_mixed(language), 2),
            Self::None => ("", 4),
        }
    }

    fn from_flags(has_proxy: bool, has_direct: bool, has_reject: bool) -> Self {
        match (has_proxy, has_direct, has_reject) {
            (true, true, false) => Self::ProxyDirect,
            (true, false, false) => Self::Proxy,
            (false, true, false) => Self::Direct,
            (false, false, true) => Self::Reject,
            (false, false, false) => Self::None,
            _ => Self::Mixed,
        }
    }
}

fn classify_policy_verdict(raw_policy: &str) -> Option<TrafficVerdict> {
    let leaf = strip_any_secondary_prefix(raw_policy).trim();
    if leaf.is_empty() {
        return None;
    }
    if leaf.eq_ignore_ascii_case("DIRECT")
        || leaf.eq_ignore_ascii_case("COMPATIBLE")
        || leaf.eq_ignore_ascii_case("PASS")
        || leaf.eq_ignore_ascii_case("DNS")
    {
        return Some(TrafficVerdict::Direct);
    }
    if leaf.eq_ignore_ascii_case("REJECT") || leaf.eq_ignore_ascii_case("REJECT-DROP") {
        return Some(TrafficVerdict::Reject);
    }
    Some(TrafficVerdict::Proxy)
}

fn classify_route_verdict(raw_group: &str, raw_policy: &str) -> TrafficVerdict {
    if let Some(verdict) = classify_policy_verdict(raw_policy) {
        return verdict;
    }
    let group = raw_group.trim();
    if group.is_empty() {
        TrafficVerdict::None
    } else if group.eq_ignore_ascii_case("DIRECT")
        || group.eq_ignore_ascii_case("COMPATIBLE")
        || group.eq_ignore_ascii_case("PASS")
        || group.eq_ignore_ascii_case("DNS")
    {
        TrafficVerdict::Direct
    } else if group.eq_ignore_ascii_case("REJECT") || group.eq_ignore_ascii_case("REJECT-DROP") {
        TrafficVerdict::Reject
    } else {
        TrafficVerdict::Proxy
    }
}

fn strip_policy_display(raw_policy: &str, source: &str) -> String {
    let stripped = if source.is_empty() {
        strip_any_secondary_prefix(raw_policy)
    } else {
        display_policy_name(raw_policy, source)
    };
    stripped.trim().to_owned()
}

fn resolve_group_label_with_policy(
    raw_group: &str,
    raw_policy: &str,
    language: Language,
) -> (String, i32) {
    let policy_verdict = classify_policy_verdict(raw_policy);
    if raw_group.is_empty() {
        return match policy_verdict {
            Some(TrafficVerdict::Proxy) => {
                (messages::traffic_direct_node_group(language).to_owned(), 1)
            }
            Some(TrafficVerdict::Direct) => {
                (messages::traffic_direct_group(language).to_owned(), 2)
            }
            Some(TrafficVerdict::Reject) => {
                (messages::traffic_direct_group(language).to_owned(), 3)
            }
            _ => (messages::traffic_direct_group(language).to_owned(), 0),
        };
    }
    if raw_group.eq_ignore_ascii_case("DIRECT") {
        return (raw_group.to_owned(), 2);
    }
    if raw_group.eq_ignore_ascii_case("REJECT") || raw_group.eq_ignore_ascii_case("REJECT-DROP") {
        return (raw_group.to_owned(), 3);
    }
    let tone = match policy_verdict {
        Some(TrafficVerdict::Direct) => 2,
        Some(TrafficVerdict::Reject) => 3,
        _ => 1,
    };
    (display_group_name(raw_group), tone)
}

fn resolve_group_label(raw: &str, language: Language) -> (String, i32) {
    resolve_group_label_with_policy(raw, "", language)
}

fn resolve_dim_display(
    dim: TrafficGroupBy,
    raw: &str,
    source_raw: &str,
    profiles: &[Profile],
    profile_labels: Option<&BTreeMap<String, String>>,
    language: Language,
) -> String {
    match dim {
        TrafficGroupBy::App => {
            if raw.is_empty() {
                messages::traffic_unknown_app(language).to_owned()
            } else {
                raw.to_owned()
            }
        }
        TrafficGroupBy::Group => resolve_group_label(raw, language).0,
        TrafficGroupBy::Policy => {
            let stripped = if source_raw.is_empty() {
                strip_any_secondary_prefix(raw)
            } else {
                display_policy_name(raw, source_raw)
            };
            if stripped.is_empty() {
                "—".to_owned()
            } else {
                stripped.to_owned()
            }
        }
        TrafficGroupBy::Source => resolve_source_label(raw, profiles, profile_labels, language),
        TrafficGroupBy::Host => {
            if raw.is_empty() {
                messages::traffic_unknown_host(language).to_owned()
            } else {
                raw.to_owned()
            }
        }
        TrafficGroupBy::Interface | TrafficGroupBy::Day => raw.to_owned(),
    }
}

fn encode_row_id(app: &str, group: &str, policy: &str, source: &str, host: &str) -> String {
    serde_json::to_string(&[app, group, policy, source, host]).unwrap_or_default()
}

fn prepare_rows(
    state: &State,
    report: &TrafficLedgerReport,
    profiles: &[Profile],
    profile_labels: Option<&BTreeMap<String, String>>,
    language: Language,
) -> Vec<PreparedRow> {
    let primary = state.dimensions.first().copied();
    let needle = state.search.trim().to_lowercase();
    let has_app = state.has_dim(TrafficGroupBy::App);
    let has_group = state.has_dim(TrafficGroupBy::Group);
    let has_policy = state.has_dim(TrafficGroupBy::Policy);
    let has_source = state.has_dim(TrafficGroupBy::Source);
    let has_host = state.has_dim(TrafficGroupBy::Host);

    let mut rows: Vec<PreparedRow> = report
        .rows
        .iter()
        .filter_map(|row| {
            let raw_app = if has_app {
                row.effective_dim(TrafficGroupBy::App, primary).to_owned()
            } else {
                String::new()
            };
            let raw_group = if has_group {
                row.effective_dim(TrafficGroupBy::Group, primary).to_owned()
            } else {
                String::new()
            };
            let raw_policy = if has_policy {
                row.effective_dim(TrafficGroupBy::Policy, primary)
                    .to_owned()
            } else {
                String::new()
            };
            // Core fills `row.source` via MAX(source) for Policy-only queries so
            // secondary namespace prefixes still strip accurately.
            let raw_source = row
                .effective_dim(TrafficGroupBy::Source, primary)
                .to_owned();
            let raw_host = if has_host {
                row.effective_dim(TrafficGroupBy::Host, primary).to_owned()
            } else {
                String::new()
            };

            let app = if has_app {
                resolve_dim_display(
                    TrafficGroupBy::App,
                    &raw_app,
                    &raw_source,
                    profiles,
                    profile_labels,
                    language,
                )
            } else {
                String::new()
            };
            let (group, group_tone) = if has_group {
                resolve_group_label_with_policy(
                    &raw_group,
                    if has_policy { &raw_policy } else { "" },
                    language,
                )
            } else {
                (String::new(), 0)
            };
            let policy = if has_policy {
                resolve_dim_display(
                    TrafficGroupBy::Policy,
                    &raw_policy,
                    &raw_source,
                    profiles,
                    profile_labels,
                    language,
                )
            } else {
                String::new()
            };
            let source = if has_source {
                resolve_source_label(&raw_source, profiles, profile_labels, language)
            } else {
                String::new()
            };
            let host = if has_host {
                resolve_dim_display(
                    TrafficGroupBy::Host,
                    &raw_host,
                    &raw_source,
                    profiles,
                    profile_labels,
                    language,
                )
            } else {
                String::new()
            };

            if !needle.is_empty() {
                let matches = [
                    &app,
                    &raw_app,
                    &group,
                    &raw_group,
                    &policy,
                    &raw_policy,
                    &source,
                    &raw_source,
                    &host,
                    &raw_host,
                ]
                .into_iter()
                .any(|candidate| {
                    !candidate.is_empty() && candidate.to_lowercase().contains(&needle)
                });
                if !matches {
                    return None;
                }
            }

            let row_source_key = if has_source { raw_source.as_str() } else { "" };
            Some(PreparedRow {
                row_id: encode_row_id(&raw_app, &raw_group, &raw_policy, row_source_key, &raw_host),
                raw_app,
                raw_group,
                raw_policy,
                raw_source,
                raw_host,
                app,
                group,
                group_tone,
                policy,
                source,
                host,
                download: row.download,
                upload: row.upload,
                total: row.total(),
                requests: row.requests,
            })
        })
        .collect();

    rows.sort_by(|left, right| {
        let primary_ord = match state.sort {
            SortColumn::Total => right.total.cmp(&left.total),
            SortColumn::Download => right.download.cmp(&left.download),
            SortColumn::Upload => right.upload.cmp(&left.upload),
            SortColumn::Connections => right.requests.cmp(&left.requests),
        };
        primary_ord
            .then_with(|| right.total.cmp(&left.total))
            .then_with(|| left.app.cmp(&right.app))
            .then_with(|| left.policy.cmp(&right.policy))
            .then_with(|| left.host.cmp(&right.host))
    });

    rows
}

fn filter_chips(
    state: &State,
    envelope: Option<&TrafficLedgerEnvelope>,
    profiles: &[Profile],
    language: Language,
) -> Vec<TrafficChipItem> {
    let labels = envelope.map(|env| &env.profile_labels);
    let mut chips = Vec::new();
    for (dim, raw) in [
        (TrafficGroupBy::App, state.filter_app.as_deref()),
        (TrafficGroupBy::Group, state.filter_group.as_deref()),
        (TrafficGroupBy::Policy, state.filter_policy.as_deref()),
        (TrafficGroupBy::Source, state.filter_source.as_deref()),
        (TrafficGroupBy::Host, state.filter_host.as_deref()),
    ] {
        let Some(raw) = raw else {
            continue;
        };
        let value = resolve_dim_display(dim, raw, "", profiles, labels, language);
        chips.push(TrafficChipItem {
            dimension: dim.as_param().into(),
            label: dim_label(dim, language).into(),
            value: value.into(),
        });
    }
    chips
}

#[allow(clippy::too_many_arguments)]
fn build_detail_breakdown_query(
    dim: TrafficGroupBy,
    core_v2: bool,
    from: String,
    to: String,
    scope: TrafficScope,
    app: Option<String>,
    group: Option<String>,
    policy: Option<String>,
    source: Option<String>,
    host: Option<String>,
) -> TrafficLedgerQuery {
    let enrich_route = core_v2 && policy.is_none();
    let (group_by, limit) = match dim {
        TrafficGroupBy::Host | TrafficGroupBy::App if enrich_route => {
            let mut dims = vec![dim];
            if group.is_none() {
                dims.push(TrafficGroupBy::Group);
            }
            dims.push(TrafficGroupBy::Policy);
            (dims, DETAIL_ROUTE_QUERY_LIMIT)
        }
        TrafficGroupBy::Group if enrich_route => (
            vec![TrafficGroupBy::Group, TrafficGroupBy::Policy],
            DETAIL_ROUTE_QUERY_LIMIT,
        ),
        _ => (vec![dim], DETAIL_QUERY_LIMIT),
    };
    TrafficLedgerQuery {
        group_by,
        from: Some(from),
        to: Some(to),
        app,
        group,
        policy,
        source,
        host,
        interface: None,
        traffic_scope: scope,
        limit: Some(limit),
    }
}

#[derive(Default)]
struct BreakdownAccumulator {
    key: String,
    source: String,
    total: u64,
    requests: u64,
    proxy_bytes: u64,
    proxy_reqs: u64,
    direct_bytes: u64,
    direct_reqs: u64,
    reject_bytes: u64,
    reject_reqs: u64,
    top_proxy_route: Option<(String, String, u64, u64)>,
    top_direct_route: Option<(String, String, u64, u64)>,
    top_reject_route: Option<(String, String, u64, u64)>,
    proxy_nodes: BTreeSet<String>,
}

fn replace_if_higher(
    slot: &mut Option<(String, String, u64, u64)>,
    group: String,
    policy: String,
    bytes: u64,
    reqs: u64,
) {
    let replace = match slot {
        None => true,
        Some((_, _, best_bytes, best_reqs)) => (bytes, reqs) > (*best_bytes, *best_reqs),
    };
    if replace {
        *slot = Some((group, policy, bytes, reqs));
    }
}

fn breakdown_items(
    dim: TrafficGroupBy,
    report: Option<&TrafficLedgerReport>,
    fixed_group: Option<&str>,
    fixed_policy: Option<&str>,
    profiles: &[Profile],
    profile_labels: &BTreeMap<String, String>,
    language: Language,
) -> Vec<TrafficDetailItem> {
    let Some(report) = report else {
        return Vec::new();
    };
    let grand_total = report.upload.saturating_add(report.download);
    let mut grouped: BTreeMap<String, BreakdownAccumulator> = BTreeMap::new();

    for row in &report.rows {
        let key = row.effective_dim(dim, Some(dim)).to_owned();
        let eff_group = if dim == TrafficGroupBy::Group {
            key.as_str()
        } else if !row.group.is_empty() {
            row.group.as_str()
        } else {
            fixed_group.unwrap_or("")
        };
        let eff_policy = if dim == TrafficGroupBy::Policy {
            key.as_str()
        } else if !row.policy.is_empty() {
            row.policy.as_str()
        } else {
            fixed_policy.unwrap_or("")
        };
        let row_verdict = if dim == TrafficGroupBy::Source {
            if key.is_empty() {
                match classify_policy_verdict(eff_policy) {
                    Some(TrafficVerdict::Reject) => TrafficVerdict::Reject,
                    _ => TrafficVerdict::Direct,
                }
            } else {
                TrafficVerdict::Proxy
            }
        } else {
            classify_route_verdict(eff_group, eff_policy)
        };
        let row_total = row.total();
        let acc = grouped
            .entry(key.clone())
            .or_insert_with(|| BreakdownAccumulator {
                key: key.clone(),
                ..Default::default()
            });
        if acc.source.is_empty() && !row.source.is_empty() {
            acc.source = row.source.clone();
        }
        acc.total = acc.total.saturating_add(row_total);
        acc.requests = acc.requests.saturating_add(row.requests);

        match row_verdict {
            TrafficVerdict::Proxy => {
                acc.proxy_bytes = acc.proxy_bytes.saturating_add(row_total);
                acc.proxy_reqs = acc.proxy_reqs.saturating_add(row.requests);
                let group_disp = if eff_group.is_empty() {
                    String::new()
                } else {
                    display_group_name(eff_group)
                };
                let policy_disp = if eff_policy.is_empty() {
                    String::new()
                } else {
                    strip_policy_display(eff_policy, &row.source)
                };
                if !policy_disp.is_empty() {
                    acc.proxy_nodes.insert(policy_disp.clone());
                }
                replace_if_higher(
                    &mut acc.top_proxy_route,
                    group_disp,
                    policy_disp,
                    row_total,
                    row.requests,
                );
            }
            TrafficVerdict::Direct => {
                acc.direct_bytes = acc.direct_bytes.saturating_add(row_total);
                acc.direct_reqs = acc.direct_reqs.saturating_add(row.requests);
                let leaf = strip_policy_display(eff_policy, &row.source);
                let direct_leaf = if leaf.is_empty() {
                    if eff_group.eq_ignore_ascii_case("PASS")
                        || eff_group.eq_ignore_ascii_case("COMPATIBLE")
                        || eff_group.eq_ignore_ascii_case("DNS")
                    {
                        eff_group.trim().to_ascii_uppercase()
                    } else {
                        "DIRECT".to_owned()
                    }
                } else {
                    leaf
                };
                let direct_group = if !eff_group.is_empty()
                    && !eff_group.eq_ignore_ascii_case("DIRECT")
                    && !eff_group.eq_ignore_ascii_case(&direct_leaf)
                {
                    display_group_name(eff_group)
                } else {
                    String::new()
                };
                replace_if_higher(
                    &mut acc.top_direct_route,
                    direct_group,
                    direct_leaf,
                    row_total,
                    row.requests,
                );
            }
            TrafficVerdict::Reject => {
                acc.reject_bytes = acc.reject_bytes.saturating_add(row_total);
                acc.reject_reqs = acc.reject_reqs.saturating_add(row.requests);
                let leaf = strip_policy_display(eff_policy, &row.source);
                let reject_leaf = if leaf.is_empty() {
                    if eff_group.eq_ignore_ascii_case("REJECT-DROP") {
                        "REJECT-DROP".to_owned()
                    } else {
                        "REJECT".to_owned()
                    }
                } else {
                    leaf
                };
                let reject_group = if !eff_group.is_empty()
                    && !eff_group.eq_ignore_ascii_case("REJECT")
                    && !eff_group.eq_ignore_ascii_case("REJECT-DROP")
                {
                    display_group_name(eff_group)
                } else {
                    String::new()
                };
                replace_if_higher(
                    &mut acc.top_reject_route,
                    reject_group,
                    reject_leaf,
                    row_total,
                    row.requests,
                );
            }
            TrafficVerdict::ProxyDirect | TrafficVerdict::Mixed | TrafficVerdict::None => {}
        }
    }

    let mut items: Vec<BreakdownAccumulator> = grouped.into_values().collect();
    items.sort_by(|left, right| {
        right
            .total
            .cmp(&left.total)
            .then_with(|| right.requests.cmp(&left.requests))
            .then_with(|| left.key.cmp(&right.key))
    });
    items.truncate(DETAIL_QUERY_LIMIT);

    items
        .into_iter()
        .map(|acc| {
            let has_proxy = acc.proxy_bytes > 0 || acc.proxy_reqs > 0;
            let has_direct = acc.direct_bytes > 0 || acc.direct_reqs > 0;
            let has_reject = acc.reject_bytes > 0 || acc.reject_reqs > 0;
            let verdict = TrafficVerdict::from_flags(has_proxy, has_direct, has_reject);
            let (verdict_label, verdict_tone) = verdict.badge(language);

            let label = if dim == TrafficGroupBy::Group {
                if acc.key.is_empty() && verdict == TrafficVerdict::Proxy {
                    messages::traffic_direct_node_group(language).to_owned()
                } else {
                    resolve_group_label(&acc.key, language).0
                }
            } else {
                resolve_dim_display(
                    dim,
                    &acc.key,
                    &acc.source,
                    profiles,
                    Some(profile_labels),
                    language,
                )
            };

            let subtitle = match dim {
                TrafficGroupBy::Policy => {
                    if !acc.source.is_empty() {
                        resolve_source_label(&acc.source, profiles, Some(profile_labels), language)
                    } else if verdict == TrafficVerdict::Direct {
                        messages::traffic_direct_source(language).to_owned()
                    } else {
                        String::new()
                    }
                }
                TrafficGroupBy::Source => String::new(),
                TrafficGroupBy::Host | TrafficGroupBy::App | TrafficGroupBy::Group => match verdict
                {
                    TrafficVerdict::Proxy => {
                        let base =
                            if let Some((group_disp, policy_disp, _, _)) = &acc.top_proxy_route {
                                if dim == TrafficGroupBy::Group {
                                    policy_disp.clone()
                                } else if !group_disp.is_empty()
                                    && !policy_disp.is_empty()
                                    && group_disp != policy_disp
                                {
                                    format!("{group_disp} · {policy_disp}")
                                } else if !policy_disp.is_empty() {
                                    policy_disp.clone()
                                } else {
                                    group_disp.clone()
                                }
                            } else {
                                String::new()
                            };
                        if acc.proxy_nodes.len() > 1 && !base.is_empty() {
                            messages::traffic_detail_route_more_nodes(
                                language,
                                acc.proxy_nodes.len(),
                                &base,
                            )
                        } else {
                            base
                        }
                    }
                    TrafficVerdict::Direct => {
                        if let Some((direct_group, direct_leaf, _, _)) = &acc.top_direct_route {
                            if dim != TrafficGroupBy::Group && !direct_group.is_empty() {
                                format!("{direct_group} · {direct_leaf}")
                            } else {
                                direct_leaf.clone()
                            }
                        } else {
                            "DIRECT".to_owned()
                        }
                    }
                    TrafficVerdict::Reject => {
                        if let Some((reject_group, reject_leaf, _, _)) = &acc.top_reject_route {
                            if dim != TrafficGroupBy::Group && !reject_group.is_empty() {
                                format!("{reject_group} · {reject_leaf}")
                            } else {
                                reject_leaf.clone()
                            }
                        } else {
                            "REJECT".to_owned()
                        }
                    }
                    TrafficVerdict::ProxyDirect | TrafficVerdict::Mixed => {
                        let mut parts = Vec::new();
                        if has_proxy {
                            let top_node = acc
                                .top_proxy_route
                                .as_ref()
                                .map(|(_, policy_disp, _, _)| policy_disp.as_str())
                                .filter(|s| !s.is_empty());
                            if let Some(node) = top_node {
                                let node_label = if acc.proxy_nodes.len() > 1 {
                                    messages::traffic_detail_route_more_nodes(
                                        language,
                                        acc.proxy_nodes.len(),
                                        node,
                                    )
                                } else {
                                    node.to_owned()
                                };
                                parts.push(messages::traffic_detail_mixed_proxy_node(
                                    language,
                                    bytes(acc.proxy_bytes),
                                    &node_label,
                                ));
                            } else {
                                parts.push(messages::traffic_detail_mixed_proxy(
                                    language,
                                    bytes(acc.proxy_bytes),
                                ));
                            }
                        }
                        if has_direct {
                            parts.push(messages::traffic_detail_mixed_direct(
                                language,
                                bytes(acc.direct_bytes),
                            ));
                        }
                        if has_reject {
                            parts.push(messages::traffic_detail_mixed_reject(
                                language,
                                acc.reject_reqs,
                            ));
                        }
                        parts.join(" · ")
                    }
                    TrafficVerdict::None => String::new(),
                },
                TrafficGroupBy::Interface | TrafficGroupBy::Day => String::new(),
            };

            TrafficDetailItem {
                dimension: dim.as_param().into(),
                key: acc.key.into(),
                label: label.into(),
                subtitle: subtitle.into(),
                verdict_label: verdict_label.into(),
                verdict_tone,
                total_text: bytes(acc.total).into(),
                share_text: format_share(acc.total, grand_total).into(),
                share_fraction: share_fraction(acc.total, grand_total),
                connections_text: messages::traffic_connections_count(language, acc.requests)
                    .into(),
            }
        })
        .collect()
}

fn summarize_detail_routing(
    detail: &TrafficDetailState,
    scope: TrafficScope,
) -> (TrafficVerdict, Option<(u64, u64)>) {
    let detail_total = detail.download.saturating_add(detail.upload);
    if let Some(policy_raw) = detail.policy_raw.as_deref().filter(|s| !s.is_empty()) {
        let verdict = classify_route_verdict(detail.group_raw.as_deref().unwrap_or(""), policy_raw);
        let split = match verdict {
            TrafficVerdict::Proxy => Some((detail_total, 0)),
            TrafficVerdict::Direct => Some((0, detail_total)),
            _ => None,
        };
        return (verdict, split);
    }

    if let Some(breakdown) = &detail.breakdown
        && let Some((dim_opt, report)) = breakdown
            .primary_report
            .as_ref()
            .map(|r| (breakdown.primary_dim, r))
            .or_else(|| {
                breakdown
                    .secondary_report
                    .as_ref()
                    .map(|r| (breakdown.secondary_dim, r))
            })
    {
        let proxy_bytes = report.proxy_download.saturating_add(report.proxy_upload);
        let direct_bytes = report.direct_download.saturating_add(report.direct_upload);
        let mut row_proxy = false;
        let mut row_direct = false;
        let mut row_reject = false;
        for row in &report.rows {
            let eff_group = if !row.group.is_empty() {
                row.group.as_str()
            } else if dim_opt == Some(TrafficGroupBy::Group) {
                row.effective_dim(TrafficGroupBy::Group, dim_opt)
            } else {
                detail.group_raw.as_deref().unwrap_or("")
            };
            let eff_policy = if !row.policy.is_empty() {
                row.policy.as_str()
            } else if dim_opt == Some(TrafficGroupBy::Policy) {
                row.effective_dim(TrafficGroupBy::Policy, dim_opt)
            } else {
                detail.policy_raw.as_deref().unwrap_or("")
            };
            let v = if dim_opt == Some(TrafficGroupBy::Source)
                && eff_group.is_empty()
                && eff_policy.is_empty()
            {
                let src = row.effective_dim(TrafficGroupBy::Source, dim_opt);
                if src.is_empty() {
                    TrafficVerdict::Direct
                } else {
                    TrafficVerdict::Proxy
                }
            } else {
                classify_route_verdict(eff_group, eff_policy)
            };
            match v {
                TrafficVerdict::Proxy => row_proxy = true,
                TrafficVerdict::Direct => row_direct = true,
                TrafficVerdict::Reject => row_reject = true,
                TrafficVerdict::ProxyDirect => {
                    row_proxy = true;
                    row_direct = true;
                }
                TrafficVerdict::Mixed => {
                    row_proxy = true;
                    row_direct = true;
                    row_reject = true;
                }
                TrafficVerdict::None => {}
            }
        }
        let has_proxy = proxy_bytes > 0 || row_proxy;
        let has_reject = row_reject;
        let has_direct = row_direct || (direct_bytes > 0 && !row_reject);
        let verdict = match TrafficVerdict::from_flags(has_proxy, has_direct, has_reject) {
            TrafficVerdict::None => {
                let fallback =
                    classify_route_verdict(detail.group_raw.as_deref().unwrap_or(""), "");
                if fallback != TrafficVerdict::None {
                    fallback
                } else {
                    match scope {
                        TrafficScope::Proxy => TrafficVerdict::Proxy,
                        TrafficScope::Direct => TrafficVerdict::Direct,
                        TrafficScope::All => TrafficVerdict::None,
                    }
                }
            }
            v => v,
        };
        let split =
            (proxy_bytes.saturating_add(direct_bytes) > 0).then_some((proxy_bytes, direct_bytes));
        return (verdict, split);
    }

    let fallback = classify_route_verdict(detail.group_raw.as_deref().unwrap_or(""), "");
    let verdict = if fallback != TrafficVerdict::None {
        fallback
    } else {
        match scope {
            TrafficScope::Proxy => TrafficVerdict::Proxy,
            TrafficScope::Direct => TrafficVerdict::Direct,
            TrafficScope::All => TrafficVerdict::None,
        }
    };
    (verdict, None)
}

fn format_detail_copy(
    detail: &TrafficDetailState,
    scope: TrafficScope,
    language: Language,
) -> String {
    let mut lines = Vec::new();
    for (dim, value) in [
        (TrafficGroupBy::App, detail.app_label.as_str()),
        (TrafficGroupBy::Group, detail.group_label.as_str()),
        (TrafficGroupBy::Policy, detail.policy_label.as_str()),
        (TrafficGroupBy::Source, detail.source_label.as_str()),
        (TrafficGroupBy::Host, detail.host_label.as_str()),
    ] {
        if !value.is_empty() {
            lines.push(format!("{}: {value}", dim_label(dim, language)));
        }
    }
    let (verdict, split) = summarize_detail_routing(detail, scope);
    let (verdict_label, _) = verdict.badge(language);
    if !verdict_label.is_empty() {
        lines.push(format!("Route: {verdict_label}"));
    }
    if let Some((proxy_bytes, direct_bytes)) = split
        && proxy_bytes.saturating_add(direct_bytes) > 0
    {
        lines.push(format!(
            "Proxy: {} | Direct: {}",
            bytes(proxy_bytes),
            bytes(direct_bytes)
        ));
    }
    let total = detail.download.saturating_add(detail.upload);
    lines.push(format!("Total: {} ({})", bytes(total), detail.share_text));
    lines.push(format!(
        "Download: {} | Upload: {}",
        bytes(detail.download),
        bytes(detail.upload)
    ));
    lines.push(format!("Connections: {}", detail.requests));
    lines.join("\n")
}

impl App {
    pub(super) fn refresh_traffic(&mut self) -> Task<Message> {
        if self.exiting {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            self.traffic.busy = false;
            self.traffic.error =
                Some(messages::traffic_engine_unavailable(self.presentation_language).to_owned());
            return Task::none();
        };
        if let Some(handle) = self.traffic.task.take() {
            handle.abort();
        }
        self.traffic.generation = self.traffic.generation.wrapping_add(1);
        let generation = self.traffic.generation;
        self.traffic.busy = true;
        self.traffic.error = None;
        let query = self.traffic.resolved_query();
        let (task, handle) = Task::perform(
            async move {
                desktop_traffic_request::<TrafficLedgerEnvelope>(
                    &engine,
                    Command::TrafficLedgerQuery { query },
                )
                .await
                .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::TrafficLoaded(generation, result),
        )
        .abortable();
        self.traffic.task = Some(handle);
        task
    }

    pub(super) fn accept_traffic_reply(
        &mut self,
        generation: u64,
        result: Result<TrafficLedgerEnvelope, String>,
    ) {
        if generation != self.traffic.generation || self.exiting {
            return;
        }
        self.traffic.busy = false;
        self.traffic.task = None;
        match result {
            Ok(envelope) => {
                self.traffic.error = None;
                self.traffic.envelope = Some(envelope);
                self.clamp_traffic_page();
            }
            Err(error) => {
                self.traffic.error = Some(error);
            }
        }
    }

    fn clamp_traffic_page(&mut self) {
        let Some(envelope) = &self.traffic.envelope else {
            self.traffic.page = 0;
            return;
        };
        let Some(report) = &envelope.report else {
            self.traffic.page = 0;
            return;
        };
        let rows = prepare_rows(
            &self.traffic,
            report,
            &self.profiles,
            Some(&envelope.profile_labels),
            self.presentation_language,
        );
        let total_pages = rows.len().div_ceil(TABLE_PAGE_SIZE).max(1);
        if self.traffic.page >= total_pages {
            self.traffic.page = total_pages - 1;
        }
    }

    pub(super) fn toggle_traffic_dim(&mut self, dim: TrafficGroupBy) -> Task<Message> {
        let currently_selected = self.traffic.has_dim(dim);
        if currently_selected && self.traffic.dimensions.len() <= 1 {
            return Task::none();
        }
        self.traffic.dimensions =
            canonical_sort_dims(|candidate| (candidate == dim) != self.traffic.has_dim(candidate));
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn apply_traffic_preset(&mut self, preset: i32) -> Task<Message> {
        let next = match preset {
            0 => vec![
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
            ],
            1 => vec![TrafficGroupBy::App],
            2 => vec![TrafficGroupBy::Policy, TrafficGroupBy::Source],
            3 => vec![
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
                TrafficGroupBy::Host,
            ],
            _ => return Task::none(),
        };
        self.traffic.dimensions = canonical_sort_dims(|candidate| next.contains(&candidate));
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn set_traffic_range(&mut self, index: i32) -> Task<Message> {
        let next = TrafficDateRange::from_index(index);
        if self.traffic.range == next {
            return Task::none();
        }
        self.traffic.range = next;
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn set_traffic_scope(&mut self, index: i32) -> Task<Message> {
        let next = TrafficScope::from_index(index);
        if self.traffic.scope == next {
            return Task::none();
        }
        self.traffic.scope = next;
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn set_traffic_search(&mut self, value: String) {
        self.traffic.search = value;
        self.traffic.page = 0;
        self.clamp_traffic_page();
    }

    pub(super) fn set_traffic_sort(&mut self, index: i32) {
        self.traffic.sort = SortColumn::from_index(index);
        self.traffic.page = 0;
    }

    pub(super) fn set_traffic_page(&mut self, action: &str) {
        let total_rows = self
            .traffic
            .envelope
            .as_ref()
            .and_then(|env| env.report.as_ref().map(|report| (env, report)))
            .map(|(env, report)| {
                prepare_rows(
                    &self.traffic,
                    report,
                    &self.profiles,
                    Some(&env.profile_labels),
                    self.presentation_language,
                )
                .len()
            })
            .unwrap_or(0);
        let total_pages = total_rows.div_ceil(TABLE_PAGE_SIZE).max(1);
        match action {
            "prev" => self.traffic.page = self.traffic.page.saturating_sub(1),
            "next" => {
                if self.traffic.page + 1 < total_pages {
                    self.traffic.page += 1;
                }
            }
            other => {
                if let Ok(page_one_based) = other.parse::<usize>() {
                    self.traffic.page = page_one_based.saturating_sub(1).min(total_pages - 1);
                }
            }
        }
    }

    pub(super) fn add_traffic_filter(&mut self, dim: &str, raw: &str) -> Task<Message> {
        let Some(dim) = parse_dim_key(dim) else {
            return Task::none();
        };
        let slot = match dim {
            TrafficGroupBy::App => &mut self.traffic.filter_app,
            TrafficGroupBy::Group => &mut self.traffic.filter_group,
            TrafficGroupBy::Policy => &mut self.traffic.filter_policy,
            TrafficGroupBy::Source => &mut self.traffic.filter_source,
            TrafficGroupBy::Host => &mut self.traffic.filter_host,
            TrafficGroupBy::Interface | TrafficGroupBy::Day => return Task::none(),
        };
        *slot = Some(raw.to_owned());
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn remove_traffic_filter(&mut self, dim: &str) -> Task<Message> {
        let Some(dim) = parse_dim_key(dim) else {
            return Task::none();
        };
        let slot = match dim {
            TrafficGroupBy::App => &mut self.traffic.filter_app,
            TrafficGroupBy::Group => &mut self.traffic.filter_group,
            TrafficGroupBy::Policy => &mut self.traffic.filter_policy,
            TrafficGroupBy::Source => &mut self.traffic.filter_source,
            TrafficGroupBy::Host => &mut self.traffic.filter_host,
            TrafficGroupBy::Interface | TrafficGroupBy::Day => return Task::none(),
        };
        if slot.take().is_none() {
            return Task::none();
        }
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn clear_traffic_filters(&mut self) -> Task<Message> {
        if !self.traffic.has_active_filters() && self.traffic.search.is_empty() {
            return Task::none();
        }
        self.traffic.filter_app = None;
        self.traffic.filter_group = None;
        self.traffic.filter_policy = None;
        self.traffic.filter_source = None;
        self.traffic.filter_host = None;
        self.traffic.search.clear();
        self.traffic.page = 0;
        self.traffic.detail = None;
        if self.settings.traffic_stats_enabled {
            self.refresh_traffic()
        } else {
            Task::none()
        }
    }

    pub(super) fn open_traffic_detail(&mut self, row_id: &str) -> Task<Message> {
        let language = self.presentation_language;
        let Some(envelope) = &self.traffic.envelope else {
            return Task::none();
        };
        let Some(report) = &envelope.report else {
            return Task::none();
        };
        let rows = prepare_rows(
            &self.traffic,
            report,
            &self.profiles,
            Some(&envelope.profile_labels),
            language,
        );
        let Some(row) = rows
            .into_iter()
            .find(|candidate| candidate.row_id == row_id)
        else {
            return Task::none();
        };
        let grand_total = report.upload.saturating_add(report.download);
        let has_app = self.traffic.has_dim(TrafficGroupBy::App);
        let has_group = self.traffic.has_dim(TrafficGroupBy::Group);
        let has_policy = self.traffic.has_dim(TrafficGroupBy::Policy);
        let has_source = self.traffic.has_dim(TrafficGroupBy::Source);
        let has_host = self.traffic.has_dim(TrafficGroupBy::Host);

        let app_raw = has_app
            .then_some(row.raw_app)
            .or_else(|| self.traffic.filter_app.clone());
        let group_raw = has_group
            .then_some(row.raw_group)
            .or_else(|| self.traffic.filter_group.clone());
        let policy_raw = has_policy
            .then_some(row.raw_policy)
            .or_else(|| self.traffic.filter_policy.clone());
        let source_raw = has_source
            .then_some(row.raw_source)
            .or_else(|| self.traffic.filter_source.clone());
        let host_raw = has_host
            .then_some(row.raw_host)
            .or_else(|| self.traffic.filter_host.clone());

        let core_v2 = envelope.core_v2;
        let labels = &envelope.profile_labels;
        let app_label = if has_app {
            row.app
        } else {
            app_raw
                .as_deref()
                .map(|raw| {
                    resolve_dim_display(
                        TrafficGroupBy::App,
                        raw,
                        "",
                        &self.profiles,
                        Some(labels),
                        language,
                    )
                })
                .unwrap_or_default()
        };
        let group_label = if has_group {
            row.group
        } else {
            group_raw
                .as_deref()
                .map(|raw| {
                    resolve_group_label_with_policy(
                        raw,
                        policy_raw.as_deref().unwrap_or(""),
                        language,
                    )
                    .0
                })
                .unwrap_or_default()
        };
        let policy_label = if has_policy {
            row.policy
        } else {
            policy_raw
                .as_deref()
                .map(|raw| {
                    resolve_dim_display(
                        TrafficGroupBy::Policy,
                        raw,
                        source_raw.as_deref().unwrap_or(""),
                        &self.profiles,
                        Some(labels),
                        language,
                    )
                })
                .unwrap_or_default()
        };
        let source_label = if has_source {
            row.source
        } else {
            source_raw
                .as_deref()
                .map(|raw| resolve_source_label(raw, &self.profiles, Some(labels), language))
                .unwrap_or_default()
        };
        let host_label = if has_host {
            row.host
        } else {
            host_raw
                .as_deref()
                .map(|raw| {
                    resolve_dim_display(
                        TrafficGroupBy::Host,
                        raw,
                        "",
                        &self.profiles,
                        Some(labels),
                        language,
                    )
                })
                .unwrap_or_default()
        };

        let mut candidates = [
            TrafficGroupBy::Host,
            TrafficGroupBy::App,
            TrafficGroupBy::Policy,
            TrafficGroupBy::Group,
            TrafficGroupBy::Source,
        ]
        .into_iter()
        .filter(|dim| !self.traffic.has_dim(*dim))
        .filter(|dim| match dim {
            TrafficGroupBy::Host => self.settings.traffic_stats_record_hosts || host_raw.is_some(),
            TrafficGroupBy::App => self.settings.traffic_stats_record_apps || app_raw.is_some(),
            _ => true,
        });
        let primary_dim = candidates.next();
        let secondary_dim = candidates.next();

        let generation = self
            .traffic
            .detail
            .as_ref()
            .map_or(1, |detail| detail.generation.wrapping_add(1));

        let rule_app = app_raw.as_deref().filter(|s| !s.is_empty());
        let rule_profile = rule_app
            .map(|app| self.traffic_detail_rule_profile(app))
            .unwrap_or_default();
        let rule_loading = rule_app.is_some() && self.engine.is_some();

        self.traffic.detail = Some(TrafficDetailState {
            row_id: row.row_id,
            app_raw: app_raw.clone(),
            group_raw: group_raw.clone(),
            policy_raw: policy_raw.clone(),
            source_raw: source_raw.clone(),
            host_raw: host_raw.clone(),
            app_label,
            group_label,
            policy_label,
            source_label,
            host_label,
            download: row.download,
            upload: row.upload,
            requests: row.requests,
            share_text: format_share(row.total, grand_total),
            busy: primary_dim.is_some() && self.engine.is_some(),
            generation,
            task: None,
            breakdown: None,
            error: None,
            rule_profile: rule_profile.clone(),
            rule_doc: None,
            rule_selected_target: None,
            rule_selected_route_mode: RouteMode::default(),
            rule_context: 1,
            rule_loading,
            rule_saving: false,
            rule_saved: false,
            rule_error: None,
            rule_task: None,
        });

        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };

        let mut tasks = Vec::new();
        if rule_loading && !rule_profile.is_empty() {
            tasks.push(self.start_traffic_detail_rule_load(
                generation,
                rule_profile,
                engine.clone(),
            ));
        }

        if let Some(first_dim) = primary_dim {
            let today = chrono::Local::now().date_naive();
            let (from, to) = self.traffic.range.resolve_dates(today);
            let scope = self.traffic.scope;

            let build_query = |dim: TrafficGroupBy| {
                build_detail_breakdown_query(
                    dim,
                    core_v2,
                    from.clone(),
                    to.clone(),
                    scope,
                    app_raw.clone(),
                    group_raw.clone(),
                    policy_raw.clone(),
                    source_raw.clone(),
                    host_raw.clone(),
                )
            };
            let first_query = build_query(first_dim);
            let second_query = secondary_dim.map(build_query);

            let (task, handle) = Task::perform(
                async move {
                    let first_env = desktop_traffic_request::<TrafficLedgerEnvelope>(
                        &engine,
                        Command::TrafficLedgerQuery { query: first_query },
                    )
                    .await
                    .map_err(|error| format!("{error:#}"))?;
                    let mut profile_labels = first_env.profile_labels;
                    let secondary_report = if let Some(query) = second_query {
                        let second_env = desktop_traffic_request::<TrafficLedgerEnvelope>(
                            &engine,
                            Command::TrafficLedgerQuery { query },
                        )
                        .await
                        .map_err(|error| format!("{error:#}"))?;
                        profile_labels.extend(second_env.profile_labels);
                        second_env.report
                    } else {
                        None
                    };
                    Ok(DetailBreakdown {
                        primary_dim: Some(first_dim),
                        primary_report: first_env.report,
                        secondary_dim,
                        secondary_report,
                        profile_labels,
                    })
                },
                move |result| Message::TrafficDetailLoaded(generation, result),
            )
            .abortable();
            if let Some(detail) = &mut self.traffic.detail {
                detail.task = Some(handle);
            }
            tasks.push(task);
        }

        Task::batch(tasks)
    }

    fn traffic_detail_rule_profile(&self, app_raw: &str) -> String {
        let global_has_match = self
            .settings
            .desktop_application_rules
            .get(GLOBAL_PROFILE_ID)
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| application_rules_view::rule_matches_app(rule, app_raw))
            });
        if global_has_match {
            return GLOBAL_PROFILE_ID.to_owned();
        }
        self.default_application_rules_profile()
    }

    fn start_traffic_detail_rule_load(
        &mut self,
        generation: u64,
        profile: String,
        engine: Arc<Mutex<Engine>>,
    ) -> Task<Message> {
        let (task, handle) = Task::perform(
            async move {
                let engine = engine.lock().await;
                if !engine.supports_desktop_application_rules_document() {
                    return Ok(None);
                }
                engine
                    .desktop_application_rules_document(&profile)
                    .await
                    .map(Some)
                    .map_err(|error| error.to_string())
            },
            move |result| Message::TrafficDetailRuleLoaded(generation, result),
        )
        .abortable();
        if let Some(detail) = &mut self.traffic.detail
            && let Some(prev) = detail.rule_task.replace(handle)
        {
            prev.abort();
        }
        task
    }

    pub(super) fn accept_traffic_detail_rule(
        &mut self,
        generation: u64,
        result: application_rules_view::ReadResult,
    ) {
        let language = self.presentation_language;
        let Some(detail) = &mut self.traffic.detail else {
            return;
        };
        if detail.generation != generation || self.exiting {
            return;
        }
        detail.rule_loading = false;
        detail.rule_task = None;
        match result {
            Ok(Some(doc)) if doc.profile == detail.rule_profile => {
                let (selected, selected_route_mode) =
                    matched_rule_target_and_route_mode(&doc, detail.app_raw.as_deref());
                if detail
                    .rule_doc
                    .as_ref()
                    .is_none_or(|prev| prev.targets != doc.targets)
                {
                    detail.rule_context = detail.rule_context.wrapping_add(1);
                }
                detail.rule_selected_target = Some(selected);
                detail.rule_selected_route_mode = selected_route_mode;
                detail.rule_doc = Some(doc);
                detail.rule_error = None;
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                detail.rule_doc = None;
                detail.rule_selected_target = None;
                detail.rule_selected_route_mode = RouteMode::default();
                detail.rule_error = Some(messages::application_rules_legacy(language).to_owned());
            }
            Err(error) => {
                detail.rule_doc = None;
                detail.rule_selected_target = None;
                detail.rule_selected_route_mode = RouteMode::default();
                detail.rule_error = Some(error);
            }
        }
    }

    fn detail_rule_writable(&self, detail: &TrafficDetailState) -> bool {
        !self.exiting
            && !self.working
            && !self.updates.busy()
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
            && !detail.rule_loading
            && !detail.rule_saving
            && detail
                .rule_doc
                .as_ref()
                .is_some_and(|doc| !matches!(doc.status, Status::Unqualified | Status::Protected))
    }

    fn can_save_detail_rule(&self, detail: &TrafficDetailState) -> bool {
        if !self.detail_rule_writable(detail) {
            return false;
        }
        let Some(doc) = &detail.rule_doc else {
            return false;
        };
        let Some(selected) = &detail.rule_selected_target else {
            return false;
        };
        let Some(app_raw) = detail.app_raw.as_deref().filter(|s| !s.is_empty()) else {
            return false;
        };
        let existing = application_rules_view::find_matching_app_rule_index(&doc.rules, app_raw);
        let (baseline_target, baseline_route_mode) = baseline_target_and_route_mode(doc, existing);
        let effective_route_mode =
            effective_route_mode(&selected.kind, detail.rule_selected_route_mode);
        if selected == baseline_target && effective_route_mode == baseline_route_mode {
            return false;
        }
        if existing.is_none() && doc.rules.len() >= LIMIT {
            return false;
        }
        true
    }

    pub(super) fn select_traffic_detail_rule_target(&mut self, context: u64, index: usize) {
        let Some(detail) = &self.traffic.detail else {
            return;
        };
        if !self.detail_rule_writable(detail) || detail.rule_context != context {
            return;
        }
        let Some(target) = detail
            .rule_doc
            .as_ref()
            .and_then(|doc| doc.targets.get(index))
            .cloned()
        else {
            return;
        };
        if let Some(detail) = &mut self.traffic.detail {
            detail.rule_selected_route_mode =
                effective_route_mode(&target.kind, detail.rule_selected_route_mode);
            detail.rule_selected_target = Some(target);
            detail.rule_saved = false;
            detail.rule_error = None;
        }
    }

    pub(super) fn select_traffic_detail_rule_route_mode(&mut self, mode: RouteMode) {
        let Some(detail) = &self.traffic.detail else {
            return;
        };
        if !self.detail_rule_writable(detail) {
            return;
        }
        let supported = detail
            .rule_selected_target
            .as_ref()
            .is_some_and(|t| supports_route_mode(&t.kind));
        if let Some(detail) = &mut self.traffic.detail {
            detail.rule_selected_route_mode = if supported {
                mode
            } else {
                RouteMode::FollowRules
            };
            detail.rule_saved = false;
            detail.rule_error = None;
        }
    }

    pub(super) fn save_traffic_detail_rule(&mut self) -> Task<Message> {
        let lang = self.presentation_language;
        let Some(detail) = &self.traffic.detail else {
            return Task::none();
        };
        if !self.can_save_detail_rule(detail) {
            return Task::none();
        }
        let Some(doc) = detail.rule_doc.clone() else {
            return Task::none();
        };
        let Some(selected) = detail.rule_selected_target.clone() else {
            return Task::none();
        };
        let selected_route_mode = detail.rule_selected_route_mode;
        let Some(app_raw) = detail.app_raw.clone().filter(|s| !s.is_empty()) else {
            return Task::none();
        };
        let generation = detail.generation;
        let change = match build_detail_rule_save_change(
            &doc,
            &app_raw,
            selected,
            selected_route_mode,
            lang,
        ) {
            Ok(change) => change,
            Err(error) => {
                if let Some(detail) = &mut self.traffic.detail {
                    detail.rule_error = Some(error);
                }
                return Task::none();
            }
        };
        self.commit_traffic_detail_change(generation, change)
    }

    pub(super) fn apply_traffic_detail_host_rule(
        &mut self,
        host: String,
        action: &str,
    ) -> Task<Message> {
        let lang = self.presentation_language;
        let Some(detail) = &self.traffic.detail else {
            return Task::none();
        };
        if !self.detail_rule_writable(detail) {
            return Task::none();
        }
        let Some(doc) = detail.rule_doc.clone() else {
            return Task::none();
        };
        let Some(app_raw) = detail.app_raw.clone().filter(|s| !s.is_empty()) else {
            return Task::none();
        };
        let Some(target) = quick_host_rule_target(action) else {
            return Task::none();
        };
        let generation = detail.generation;
        let change = match build_detail_host_rule_change(&doc, &app_raw, &host, target, lang) {
            Ok(change) => change,
            Err(error) => {
                if let Some(detail) = &mut self.traffic.detail {
                    detail.rule_error = Some(error);
                }
                return Task::none();
            }
        };
        self.commit_traffic_detail_change(generation, change)
    }

    fn commit_traffic_detail_change(&mut self, generation: u64, change: Change) -> Task<Message> {
        let lang = self.presentation_language;
        let Some(engine) = self.engine.clone() else {
            if let Some(detail) = &mut self.traffic.detail {
                detail.rule_error = Some(messages::traffic_engine_unavailable(lang).to_owned());
            }
            return Task::none();
        };
        if let Some(detail) = &mut self.traffic.detail {
            detail.rule_saving = true;
            detail.rule_saved = false;
            detail.rule_error = None;
        }
        let (task, handle) = Task::perform(
            async move {
                let mut engine = engine.lock().await;
                let profile = change.profile.clone();
                let receipt = engine
                    .save_desktop_application_rules(change)
                    .await
                    .map_err(|error| error.to_string())?;
                let document = engine
                    .desktop_application_rules_document(&profile)
                    .await
                    .ok();
                Ok((receipt, document))
            },
            move |result| Message::TrafficDetailRuleSaved(generation, result),
        )
        .abortable();
        if let Some(detail) = &mut self.traffic.detail
            && let Some(prev) = detail.rule_task.replace(handle)
        {
            prev.abort();
        }
        task
    }

    pub(super) fn accept_traffic_detail_rule_saved(
        &mut self,
        generation: u64,
        result: application_rules_view::SaveResult,
    ) -> Task<Message> {
        let lang = self.presentation_language;
        let Some(detail) = &mut self.traffic.detail else {
            return Task::none();
        };
        if detail.generation != generation || !detail.rule_saving || self.exiting {
            return Task::none();
        }
        detail.rule_saving = false;
        detail.rule_task = None;
        match result {
            Ok((Some(receipt), Some(doc)))
                if detail.rule_doc.as_ref().is_some_and(|base| {
                    receipt.profile == base.profile && receipt.source_digest == base.source_digest
                }) && receipt.profile == doc.profile
                    && receipt.source_digest == doc.source_digest
                    && receipt.rules_revision == doc.rules_revision
                    && receipt.rules == doc.rules
                    && receipt.default_target == doc.default_target
                    && receipt.default_reject_missing == doc.default_reject_missing
                    && receipt.default_route_mode == doc.default_route_mode =>
            {
                if detail
                    .rule_doc
                    .as_ref()
                    .is_some_and(|prev| prev.targets != doc.targets)
                {
                    detail.rule_context = detail.rule_context.wrapping_add(1);
                }
                let (selected, selected_route_mode) =
                    matched_rule_target_and_route_mode(&doc, detail.app_raw.as_deref());
                detail.rule_selected_target = Some(selected);
                detail.rule_selected_route_mode = selected_route_mode;
                detail.rule_doc = Some(doc);
                detail.rule_saved = true;
                detail.rule_error = None;
                if receipt.rules.is_empty() {
                    self.settings
                        .desktop_application_rules
                        .remove(&receipt.profile);
                } else {
                    self.settings
                        .desktop_application_rules
                        .insert(receipt.profile, Arc::new(receipt.rules));
                }
            }
            Ok((_, observed)) => {
                if let Some(doc) = observed.filter(|doc| doc.profile == detail.rule_profile) {
                    if detail
                        .rule_doc
                        .as_ref()
                        .is_some_and(|prev| prev.targets != doc.targets)
                    {
                        detail.rule_context = detail.rule_context.wrapping_add(1);
                    }
                    detail.rule_doc = Some(doc);
                }
                detail.rule_saved = false;
                detail.rule_error =
                    Some(messages::application_rules_save_unconfirmed(lang).to_owned());
            }
            Err(error) => {
                let conflict = error.contains("已被另一客户端修改") || error.contains("订阅已刷新");
                detail.rule_saved = false;
                detail.rule_error = Some(error);
                if conflict && let Some(engine) = self.engine.clone() {
                    let profile = detail.rule_profile.clone();
                    detail.rule_loading = true;
                    return self.start_traffic_detail_rule_load(generation, profile, engine);
                }
            }
        }
        Task::none()
    }

    pub(super) fn route_traffic_detail_app(&mut self) -> Task<Message> {
        let Some(app_raw) = self
            .traffic
            .detail
            .as_ref()
            .and_then(|detail| detail.app_raw.clone())
            .filter(|s| !s.is_empty())
        else {
            return Task::none();
        };
        self.traffic.detail = None;
        self.route_connection_app(app_raw)
    }

    pub(super) fn accept_traffic_detail(
        &mut self,
        generation: u64,
        result: Result<DetailBreakdown, String>,
    ) {
        let Some(detail) = &mut self.traffic.detail else {
            return;
        };
        if detail.generation != generation || self.exiting {
            return;
        }
        detail.busy = false;
        detail.task = None;
        match result {
            Ok(breakdown) => {
                detail.error = None;
                detail.breakdown = Some(breakdown);
            }
            Err(error) => {
                detail.error = Some(error);
            }
        }
    }

    pub(super) fn request_clear_traffic(&mut self) -> Task<Message> {
        let language = self.presentation_language;
        if self.exiting || self.working {
            return Task::none();
        }
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            self.show_notice(messages::traffic_protected_blocked(language).into(), true);
            return Task::none();
        }
        let db_bytes = self
            .traffic
            .envelope
            .as_ref()
            .map_or(0, |env| env.db_size_bytes);
        let size = bytes(db_bytes);
        self.ask(
            messages::traffic_clear_confirm_title(language),
            messages::traffic_clear_confirm_detail(language, size),
            messages::traffic_clear_confirm_accept(language),
            desktop_view::Pending::ClearTrafficLedger,
        )
    }

    pub(super) fn clear_traffic_confirmed(&mut self) -> Task<Message> {
        let language = self.presentation_language;
        if self.exiting || self.working {
            return Task::none();
        }
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            self.show_notice(messages::traffic_protected_blocked(language).into(), true);
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            self.show_notice(messages::traffic_engine_unavailable(language).into(), true);
            return Task::none();
        };
        self.traffic.busy = true;
        Task::perform(
            async move {
                desktop_traffic_request::<serde_json::Value>(&engine, Command::TrafficLedgerClear)
                    .await
                    .map(|_| ())
                    .map_err(|error| format!("{error:#}"))
            },
            Message::TrafficCleared,
        )
    }

    pub(super) fn accept_traffic_cleared(&mut self, result: Result<(), String>) -> Task<Message> {
        let language = self.presentation_language;
        self.traffic.busy = false;
        match result {
            Ok(()) => {
                self.traffic.detail = None;
                self.traffic.error = None;
                self.show_notice(messages::action_traffic_cleared(language).into(), false);
                self.refresh_traffic()
            }
            Err(error) => {
                self.traffic.error = Some(error.clone());
                self.show_notice(error, true);
                Task::none()
            }
        }
    }

    pub(super) fn present_traffic(&self, data: &UiData) {
        let language = self.presentation_language;
        let enabled = self.settings.traffic_stats_enabled;
        data.set_traffic_enabled(enabled);
        data.set_traffic_record_apps(self.settings.traffic_stats_record_apps);
        data.set_traffic_record_hosts(self.settings.traffic_stats_record_hosts);
        data.set_traffic_busy(self.traffic.busy);
        data.set_traffic_settings_open(enabled && self.traffic.settings_open);
        data.set_traffic_error(self.traffic.error.as_deref().unwrap_or("").into());
        data.set_traffic_core_v2(
            self.traffic
                .envelope
                .as_ref()
                .is_none_or(|env| env.core_v2 || !env.running),
        );
        let db_size = self
            .traffic
            .envelope
            .as_ref()
            .map_or(0, |env| env.db_size_bytes);
        data.set_traffic_db_size(bytes(db_size).into());
        data.set_traffic_retention_label(
            messages::traffic_retention_days(language, LEDGER_RETENTION_DAYS).into(),
        );

        data.set_traffic_dim_app(self.traffic.has_dim(TrafficGroupBy::App));
        data.set_traffic_dim_group(self.traffic.has_dim(TrafficGroupBy::Group));
        data.set_traffic_dim_policy(self.traffic.has_dim(TrafficGroupBy::Policy));
        data.set_traffic_dim_source(self.traffic.has_dim(TrafficGroupBy::Source));
        data.set_traffic_dim_host(self.traffic.has_dim(TrafficGroupBy::Host));
        data.set_traffic_preset(self.traffic.preset_index());
        data.set_traffic_range(self.traffic.range.to_index());
        data.set_traffic_scope(self.traffic.scope.to_index());
        data.set_traffic_sort(self.traffic.sort.to_index());
        data.set_traffic_search(self.traffic.search.as_str().into());

        let (live_down, live_up) = if self.snapshot.running {
            (
                format!("{}/s", bytes(self.snapshot.download_rate)),
                format!("{}/s", bytes(self.snapshot.upload_rate)),
            )
        } else {
            ("—".to_owned(), "—".to_owned())
        };
        data.set_traffic_live_down_text(live_down.into());
        data.set_traffic_live_up_text(live_up.into());

        let chips = filter_chips(
            &self.traffic,
            self.traffic.envelope.as_ref(),
            &self.profiles,
            language,
        );
        data.set_traffic_chips(presentation::model(data.get_traffic_chips(), chips));

        let report = enabled
            .then_some(self.traffic.envelope.as_ref())
            .flatten()
            .and_then(|env| env.report.as_ref());

        let Some(report) = report else {
            data.set_traffic_total_text(bytes(0).into());
            data.set_traffic_download_text(bytes(0).into());
            data.set_traffic_upload_text(bytes(0).into());
            data.set_traffic_proxy_text(bytes(0).into());
            data.set_traffic_direct_text(bytes(0).into());
            data.set_traffic_proxy_fraction(-1.0);
            data.set_traffic_connections_text("0".into());
            data.set_traffic_others_text("".into());
            data.set_traffic_page_label("".into());
            data.set_traffic_page_prev(false);
            data.set_traffic_page_next(false);
            data.set_traffic_empty_hint(if !enabled {
                "".into()
            } else if !self.snapshot.running {
                messages::traffic_empty_not_running(language).into()
            } else if self.traffic.has_active_filters() || !self.traffic.search.trim().is_empty() {
                messages::traffic_empty_filtered(language).into()
            } else {
                messages::traffic_empty_no_data(language).into()
            });
            data.set_traffic_rows(presentation::model(data.get_traffic_rows(), Vec::new()));
            return;
        };

        let profile_labels = self
            .traffic
            .envelope
            .as_ref()
            .map(|env| &env.profile_labels);
        let prepared = prepare_rows(
            &self.traffic,
            report,
            &self.profiles,
            profile_labels,
            language,
        );

        let search_active = !self.traffic.search.trim().is_empty();
        let (summary_down, summary_up, summary_reqs, proxy_text, direct_text, split_bytes) =
            if search_active {
                let down: u64 = prepared.iter().map(|row| row.download).sum();
                let up: u64 = prepared.iter().map(|row| row.upload).sum();
                let reqs: u64 = prepared.iter().map(|row| row.requests).sum();
                let has_group = self.traffic.has_dim(TrafficGroupBy::Group);
                let has_policy = self.traffic.has_dim(TrafficGroupBy::Policy);
                let (proxy_str, direct_str, split) = if has_group || has_policy {
                    let direct_bytes: u64 = prepared
                        .iter()
                        .filter(|row| {
                            let verdict = classify_route_verdict(
                                if has_group { &row.raw_group } else { "" },
                                if has_policy { &row.raw_policy } else { "" },
                            );
                            matches!(verdict, TrafficVerdict::Direct | TrafficVerdict::Reject)
                                || (verdict == TrafficVerdict::None && row.raw_group.is_empty())
                        })
                        .map(|row| row.total)
                        .sum();
                    let proxy_bytes = down.saturating_add(up).saturating_sub(direct_bytes);
                    (
                        bytes(proxy_bytes),
                        bytes(direct_bytes),
                        Some((proxy_bytes, direct_bytes)),
                    )
                } else if self.traffic.scope == TrafficScope::Proxy {
                    let total = down.saturating_add(up);
                    (bytes(total), bytes(0), Some((total, 0)))
                } else if self.traffic.scope == TrafficScope::Direct {
                    let total = down.saturating_add(up);
                    (bytes(0), bytes(total), Some((0, total)))
                } else {
                    ("—".to_owned(), "—".to_owned(), None)
                };
                (down, up, reqs, proxy_str, direct_str, split)
            } else {
                let proxy_bytes = report.proxy_download.saturating_add(report.proxy_upload);
                let direct_bytes = report.direct_download.saturating_add(report.direct_upload);
                (
                    report.download,
                    report.upload,
                    report.requests,
                    bytes(proxy_bytes),
                    bytes(direct_bytes),
                    Some((proxy_bytes, direct_bytes)),
                )
            };
        let summary_total = summary_down.saturating_add(summary_up);
        let proxy_fraction = match split_bytes {
            Some((proxy_bytes, direct_bytes)) => {
                let split_total = proxy_bytes.saturating_add(direct_bytes);
                if split_total > 0 {
                    share_fraction(proxy_bytes, split_total)
                } else {
                    -1.0
                }
            }
            None => -1.0,
        };
        data.set_traffic_total_text(bytes(summary_total).into());
        data.set_traffic_download_text(bytes(summary_down).into());
        data.set_traffic_upload_text(bytes(summary_up).into());
        data.set_traffic_proxy_text(proxy_text.into());
        data.set_traffic_direct_text(direct_text.into());
        data.set_traffic_proxy_fraction(proxy_fraction);
        data.set_traffic_connections_text(summary_reqs.to_string().into());

        let others_text = report
            .others
            .as_ref()
            .filter(|others| others.count > 0 && !search_active)
            .map(|others| {
                messages::traffic_others_summary(
                    language,
                    others.count,
                    bytes(others.upload.saturating_add(others.download)),
                )
            })
            .unwrap_or_default();
        data.set_traffic_others_text(others_text.into());

        if prepared.is_empty() {
            data.set_traffic_page_label("".into());
            data.set_traffic_page_prev(false);
            data.set_traffic_page_next(false);
            data.set_traffic_empty_hint(if self.traffic.has_active_filters() || search_active {
                messages::traffic_empty_filtered(language).into()
            } else if !self.snapshot.running && summary_total == 0 {
                messages::traffic_empty_not_running(language).into()
            } else {
                messages::traffic_empty_no_data(language).into()
            });
            data.set_traffic_rows(presentation::model(data.get_traffic_rows(), Vec::new()));
            return;
        }

        let total_pages = prepared.len().div_ceil(TABLE_PAGE_SIZE).max(1);
        let page = self.traffic.page.min(total_pages - 1);
        let start = page * TABLE_PAGE_SIZE;
        let end = (start + TABLE_PAGE_SIZE).min(prepared.len());
        let selected_row_id = self
            .traffic
            .detail
            .as_ref()
            .map(|detail| detail.row_id.as_str());
        let rows: Vec<TrafficTableRow> = prepared[start..end]
            .iter()
            .map(|row| TrafficTableRow {
                row_id: row.row_id.as_str().into(),
                app: row.app.as_str().into(),
                group: row.group.as_str().into(),
                group_tone: row.group_tone,
                policy: row.policy.as_str().into(),
                source: row.source.as_str().into(),
                host: row.host.as_str().into(),
                total_text: bytes(row.total).into(),
                share_text: format_share(row.total, summary_total).into(),
                share_fraction: share_fraction(row.total, summary_total),
                download_text: bytes(row.download).into(),
                upload_text: bytes(row.upload).into(),
                connections_text: row.requests.to_string().into(),
                selected: selected_row_id == Some(row.row_id.as_str()),
            })
            .collect();

        data.set_traffic_empty_hint("".into());
        data.set_traffic_page_label(
            messages::traffic_page_summary(language, page + 1, total_pages, prepared.len()).into(),
        );
        data.set_traffic_page_prev(page > 0);
        data.set_traffic_page_next(page + 1 < total_pages);
        data.set_traffic_rows(presentation::model(data.get_traffic_rows(), rows));
    }

    pub(super) fn present_traffic_detail(&self, data: &UiData, language: Language) {
        let Some(detail) = &self.traffic.detail else {
            return;
        };
        data.set_modal_title(messages::traffic_detail_title(language).into());
        data.set_modal_description("".into());
        data.set_modal_accept("".into());
        data.set_modal_can_accept(false);
        data.set_modal_danger(false);
        data.set_modal_error(detail.error.as_deref().unwrap_or("").into());
        data.set_modal_copy(format_detail_copy(detail, self.traffic.scope, language).into());

        data.set_traffic_detail_app(detail.app_label.as_str().into());
        data.set_traffic_detail_app_raw(detail.app_raw.as_deref().unwrap_or("").into());
        data.set_traffic_detail_group(detail.group_label.as_str().into());
        data.set_traffic_detail_group_raw(detail.group_raw.as_deref().unwrap_or("").into());
        data.set_traffic_detail_policy(detail.policy_label.as_str().into());
        data.set_traffic_detail_policy_raw(detail.policy_raw.as_deref().unwrap_or("").into());
        data.set_traffic_detail_source(detail.source_label.as_str().into());
        data.set_traffic_detail_source_raw(detail.source_raw.as_deref().unwrap_or("").into());
        data.set_traffic_detail_host(detail.host_label.as_str().into());
        data.set_traffic_detail_host_raw(detail.host_raw.as_deref().unwrap_or("").into());

        let detail_total = detail.download.saturating_add(detail.upload);
        let (verdict, split) = summarize_detail_routing(detail, self.traffic.scope);
        let (verdict_label, verdict_tone) = verdict.badge(language);
        data.set_traffic_detail_verdict(verdict_label.into());
        data.set_traffic_detail_verdict_tone(verdict_tone);
        if let Some((proxy_bytes, direct_bytes)) = split
            && proxy_bytes.saturating_add(direct_bytes) > 0
        {
            data.set_traffic_detail_proxy(bytes(proxy_bytes).into());
            data.set_traffic_detail_direct(bytes(direct_bytes).into());
            data.set_traffic_detail_proxy_fraction(share_fraction(
                proxy_bytes,
                proxy_bytes.saturating_add(direct_bytes),
            ));
        } else {
            data.set_traffic_detail_proxy("".into());
            data.set_traffic_detail_direct("".into());
            data.set_traffic_detail_proxy_fraction(-1.0);
        }
        data.set_traffic_detail_total(bytes(detail_total).into());
        data.set_traffic_detail_download(bytes(detail.download).into());
        data.set_traffic_detail_upload(bytes(detail.upload).into());
        data.set_traffic_detail_share(detail.share_text.as_str().into());
        data.set_traffic_detail_down_fraction(if detail_total > 0 {
            share_fraction(detail.download, detail_total)
        } else {
            -1.0
        });
        data.set_traffic_detail_connections(
            messages::traffic_connections_count(language, detail.requests).into(),
        );
        data.set_traffic_detail_busy(detail.busy);

        let (primary_title, primary_items, secondary_title, secondary_items) =
            if let Some(breakdown) = &detail.breakdown {
                let p_title = breakdown
                    .primary_dim
                    .map(|dim| {
                        messages::traffic_detail_breakdown_title(language, dim_label(dim, language))
                    })
                    .unwrap_or_default();
                let p_items = breakdown
                    .primary_dim
                    .map(|dim| {
                        breakdown_items(
                            dim,
                            breakdown.primary_report.as_ref(),
                            detail.group_raw.as_deref(),
                            detail.policy_raw.as_deref(),
                            &self.profiles,
                            &breakdown.profile_labels,
                            language,
                        )
                    })
                    .unwrap_or_default();
                let s_title = breakdown
                    .secondary_dim
                    .map(|dim| {
                        messages::traffic_detail_breakdown_title(language, dim_label(dim, language))
                    })
                    .unwrap_or_default();
                let s_items = breakdown
                    .secondary_dim
                    .map(|dim| {
                        breakdown_items(
                            dim,
                            breakdown.secondary_report.as_ref(),
                            detail.group_raw.as_deref(),
                            detail.policy_raw.as_deref(),
                            &self.profiles,
                            &breakdown.profile_labels,
                            language,
                        )
                    })
                    .unwrap_or_default();
                (p_title, p_items, s_title, s_items)
            } else {
                (String::new(), Vec::new(), String::new(), Vec::new())
            };

        data.set_traffic_detail_primary_title(primary_title.into());
        data.set_traffic_detail_primary(presentation::model(
            data.get_traffic_detail_primary(),
            primary_items,
        ));
        data.set_traffic_detail_secondary_title(secondary_title.into());
        data.set_traffic_detail_secondary(presentation::model(
            data.get_traffic_detail_secondary(),
            secondary_items,
        ));

        let app_raw = detail.app_raw.as_deref().filter(|s| !s.is_empty());
        data.set_traffic_detail_rule_visible(app_raw.is_some());
        if let Some(app_raw) = app_raw {
            let scope_label = if detail.rule_profile == GLOBAL_PROFILE_ID {
                messages::application_rules_global_scope(language).to_owned()
            } else {
                self.profiles
                    .iter()
                    .find(|profile| profile.id == detail.rule_profile)
                    .map(|profile| profile.display_name(language).to_owned())
                    .unwrap_or_default()
            };
            let existing = detail.rule_doc.as_ref().and_then(|doc| {
                application_rules_view::find_matching_app_rule_index(&doc.rules, app_raw)
                    .map(|idx| &doc.rules[idx])
            });
            let targets = detail
                .rule_doc
                .as_ref()
                .map_or(&[][..], |doc| doc.targets.as_slice());
            let target_options: Vec<peko_desktop_protocol::Text> = targets
                .iter()
                .map(|target| {
                    application_rules_view::target_label(target, &self.profiles, language).into()
                })
                .collect();
            let selected_index = detail
                .rule_selected_target
                .as_ref()
                .and_then(|sel| targets.iter().position(|cand| sel.matches(cand)))
                .map_or(-1, |idx| idx as i32);
            let selected_label = if let Some(sel) = &detail.rule_selected_target {
                let label = application_rules_view::target_label(sel, &self.profiles, language);
                if targets.is_empty() || targets.iter().any(|cand| sel.matches(cand)) {
                    label
                } else {
                    messages::application_rules_target_missing(language, &label)
                }
            } else {
                String::new()
            };
            let current_text = if detail.rule_loading {
                messages::traffic_detail_rule_loading(language).to_owned()
            } else if let Some(rule) = existing {
                messages::traffic_detail_rule_matched(
                    language,
                    application_rules_view::match_mode_label(rule.match_mode, language),
                    application_rules_view::target_label(&rule.target, &self.profiles, language),
                )
            } else if let Some(doc) = &detail.rule_doc {
                if doc.default_target.kind == TargetKind::Follow {
                    messages::traffic_detail_rule_unconfigured_follow(language).to_owned()
                } else {
                    messages::traffic_detail_rule_unconfigured_default(
                        language,
                        application_rules_view::target_label(
                            &doc.default_target,
                            &self.profiles,
                            language,
                        ),
                    )
                }
            } else {
                String::new()
            };
            let group_name = existing
                .and_then(|rule| rule.group.as_ref())
                .map_or("", |group| group.name.as_str());
            let (hint_text, hint_tone) = if detail.rule_doc.is_some() {
                let (status, _, tone, _) = self.desktop_application_rules_status_summary(
                    &detail.rule_profile,
                    detail.rule_doc.as_ref(),
                    detail.rule_loading,
                    detail.rule_saving,
                    true,
                    false,
                );
                if tone == 2 {
                    (status, 2)
                } else if self.snapshot.running && (self.snapshot.system_proxy || self.snapshot.pac)
                {
                    if detail
                        .rule_doc
                        .as_ref()
                        .is_some_and(|doc| doc.loopback_ingress_supported)
                    {
                        (
                            messages::application_rules_unified_ingress_hint(language),
                            1,
                        )
                    } else if self.snapshot.tun {
                        (messages::application_rules_combined_proxy_hint(language), 2)
                    } else {
                        ("", 4)
                    }
                } else {
                    ("", 4)
                }
            } else if !detail.rule_loading && detail.rule_error.is_none() && self.engine.is_none() {
                (messages::traffic_engine_unavailable(language), 4)
            } else {
                ("", 4)
            };

            let scope_profile = detail.rule_doc.as_ref().map_or("", |d| d.profile.as_str());
            let current_scope_id = detail
                .rule_doc
                .as_ref()
                .map(|d| d.profile.as_str())
                .filter(|id| *id != GLOBAL_PROFILE_ID)
                .unwrap_or("");
            let target_groups = self.build_target_categories(
                targets,
                current_scope_id,
                scope_profile,
                None,
                language,
            );
            let selected_category =
                application_rules_view::target_category_index(&target_groups, selected_index);

            data.set_traffic_detail_rule_busy(detail.rule_loading || detail.rule_saving);
            data.set_traffic_detail_rule_writable(self.detail_rule_writable(detail));
            data.set_traffic_detail_rule_can_save(self.can_save_detail_rule(detail));
            data.set_traffic_detail_rule_saved(detail.rule_saved);
            data.set_traffic_detail_rule_scope(scope_label.into());
            data.set_traffic_detail_rule_current(current_text.into());
            data.set_traffic_detail_rule_group(group_name.into());
            data.set_traffic_detail_rule_context(detail.rule_context.to_string().into());
            data.set_traffic_detail_rule_targets(presentation::model(
                data.get_traffic_detail_rule_targets(),
                target_options,
            ));
            data.set_traffic_detail_rule_target_groups(presentation::model(
                data.get_traffic_detail_rule_target_groups(),
                target_groups,
            ));
            let show_route_mode = detail
                .rule_selected_target
                .as_ref()
                .is_some_and(|target| supports_route_mode(&target.kind));
            let selected_route_mode = if show_route_mode {
                detail.rule_selected_route_mode
            } else {
                RouteMode::FollowRules
            };
            data.set_application_rules_route_modes(presentation::model(
                data.get_application_rules_route_modes(),
                RouteMode::ALL
                    .into_iter()
                    .map(|mode| application_rules_view::route_mode_label(mode, language).into())
                    .collect(),
            ));
            data.set_traffic_detail_rule_selected_index(selected_index);
            data.set_traffic_detail_rule_selected_category(selected_category);
            data.set_traffic_detail_rule_target_label(selected_label.into());
            data.set_traffic_detail_rule_route_mode(selected_route_mode.index() as i32);
            data.set_traffic_detail_rule_route_mode_label(
                application_rules_view::route_mode_label(selected_route_mode, language).into(),
            );
            data.set_traffic_detail_rule_show_route_mode(show_route_mode);
            data.set_traffic_detail_rule_hint(hint_text.into());
            data.set_traffic_detail_rule_hint_tone(hint_tone);
            data.set_traffic_detail_rule_error(detail.rule_error.as_deref().unwrap_or("").into());
        } else {
            data.set_traffic_detail_rule_busy(false);
            data.set_traffic_detail_rule_writable(false);
            data.set_traffic_detail_rule_can_save(false);
            data.set_traffic_detail_rule_saved(false);
            data.set_traffic_detail_rule_scope("".into());
            data.set_traffic_detail_rule_current("".into());
            data.set_traffic_detail_rule_group("".into());
            data.set_traffic_detail_rule_context("".into());
            data.set_traffic_detail_rule_targets(presentation::model(
                data.get_traffic_detail_rule_targets(),
                Vec::new(),
            ));
            data.set_traffic_detail_rule_target_groups(presentation::model(
                data.get_traffic_detail_rule_target_groups(),
                Vec::new(),
            ));
            data.set_traffic_detail_rule_selected_index(-1);
            data.set_traffic_detail_rule_selected_category(-1);
            data.set_traffic_detail_rule_target_label("".into());
            data.set_traffic_detail_rule_route_mode(0);
            data.set_traffic_detail_rule_route_mode_label("".into());
            data.set_traffic_detail_rule_show_route_mode(false);
            data.set_traffic_detail_rule_hint("".into());
            data.set_traffic_detail_rule_hint_tone(4);
            data.set_traffic_detail_rule_error("".into());
        }
    }
}

fn effective_route_mode(kind: &TargetKind, mode: RouteMode) -> RouteMode {
    if supports_route_mode(kind) {
        mode
    } else {
        RouteMode::FollowRules
    }
}

fn baseline_target_and_route_mode(doc: &Document, existing: Option<usize>) -> (&Target, RouteMode) {
    existing.map_or_else(
        || {
            (
                &doc.default_target,
                effective_route_mode(&doc.default_target.kind, doc.default_route_mode),
            )
        },
        |idx| {
            let rule = &doc.rules[idx];
            (
                &rule.target,
                effective_route_mode(&rule.target.kind, rule.route_mode),
            )
        },
    )
}

fn matched_rule_target_and_route_mode(
    doc: &Document,
    app_raw: Option<&str>,
) -> (Target, RouteMode) {
    let idx = app_raw.filter(|s| !s.is_empty()).and_then(|app_raw| {
        application_rules_view::find_matching_app_rule_index(&doc.rules, app_raw)
    });
    let (target, route_mode) = baseline_target_and_route_mode(doc, idx);
    (target.clone(), route_mode)
}

fn quick_host_rule_target(action: &str) -> Option<Target> {
    let kind = match action {
        "direct" => TargetKind::Direct,
        "reject" => TargetKind::Reject,
        _ => return None,
    };
    Some(Target {
        kind,
        ..Default::default()
    })
}

fn host_rule_kind_and_value(host: &str) -> (&'static str, String) {
    let trimmed = host.trim();
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ("IP-CIDR", format!("{ip}/32")),
        Ok(std::net::IpAddr::V6(ip)) => ("IP-CIDR6", format!("{ip}/128")),
        Err(_) => ("DOMAIN", trimmed.to_owned()),
    }
}

pub(super) fn build_detail_rule_save_change(
    doc: &Document,
    app_raw: &str,
    selected: Target,
    selected_route_mode: RouteMode,
    lang: Language,
) -> Result<Change, String> {
    let next_route_mode = effective_route_mode(&selected.kind, selected_route_mode);
    let mut next_rules = doc.rules.clone();
    if let Some(idx) = application_rules_view::find_matching_app_rule_index(&next_rules, app_raw) {
        if selected.kind == TargetKind::Follow
            && doc.default_target.kind == TargetKind::Follow
            && next_rules[idx].match_mode == MatchMode::ProcessName
            && next_rules[idx].group.is_none()
            && next_rules[idx].custom_rules.is_empty()
            && next_route_mode.is_default()
        {
            next_rules.remove(idx);
        } else if let Some(group_id) = next_rules[idx].group.as_ref().map(|g| g.id.clone()) {
            for rule in &mut next_rules {
                if rule.group.as_ref().is_some_and(|g| g.id == group_id) {
                    rule.target = selected.clone();
                    rule.route_mode = next_route_mode;
                }
            }
        } else {
            next_rules[idx].target = selected;
            next_rules[idx].route_mode = next_route_mode;
        }
    } else {
        if next_rules.len() >= LIMIT {
            return Err(messages::traffic_detail_rule_limit(lang).to_owned());
        }
        next_rules.push(Rule {
            image_path: app_raw.to_owned(),
            match_mode: MatchMode::ProcessName,
            match_directory: None,
            target: selected,
            reject_missing: true,
            group: None,
            route_mode: next_route_mode,
            custom_rules: Vec::new(),
        });
    }
    validate(&next_rules).map_err(|error| error.to_string())?;
    Ok(Change {
        profile: doc.profile.clone(),
        expected_source_digest: doc.source_digest.clone(),
        expected_rules_revision: doc.rules_revision.clone(),
        rules: next_rules,
        default_target: doc.default_target.clone(),
        default_reject_missing: doc.default_reject_missing,
        default_route_mode: doc.default_route_mode,
        close_connections: true,
    })
}

pub(super) fn build_detail_host_rule_change(
    doc: &Document,
    app_raw: &str,
    host: &str,
    target: Target,
    lang: Language,
) -> Result<Change, String> {
    let mut next_rules = doc.rules.clone();
    let idx = if let Some(idx) =
        application_rules_view::find_matching_app_rule_index(&next_rules, app_raw)
    {
        idx
    } else {
        if next_rules.len() >= LIMIT {
            return Err(messages::traffic_detail_rule_limit(lang).to_owned());
        }
        next_rules.push(Rule {
            image_path: app_raw.to_owned(),
            match_mode: MatchMode::ProcessName,
            match_directory: None,
            target: doc.default_target.clone(),
            reject_missing: doc.default_reject_missing,
            group: None,
            route_mode: effective_route_mode(&doc.default_target.kind, doc.default_route_mode),
            custom_rules: Vec::new(),
        });
        next_rules.len() - 1
    };
    let (kind, value) = host_rule_kind_and_value(host);
    if let Some(existing) = next_rules[idx].custom_rules.iter_mut().find(|cr| {
        cr.normalized_kind().eq_ignore_ascii_case(kind)
            && cr.normalized_value().eq_ignore_ascii_case(&value)
    }) {
        existing.target = target;
        existing.reject_missing = true;
    } else {
        if next_rules[idx].custom_rules.len() >= APP_CUSTOM_RULE_LIMIT {
            return Err(messages::application_rules_custom_rule_limit(
                lang,
                APP_CUSTOM_RULE_LIMIT,
            ));
        }
        next_rules[idx].custom_rules.push(AppCustomRule {
            kind: kind.to_owned(),
            value,
            target,
            reject_missing: true,
        });
    }
    validate(&next_rules).map_err(|error| error.to_string())?;
    Ok(Change {
        profile: doc.profile.clone(),
        expected_source_digest: doc.source_digest.clone(),
        expected_rules_revision: doc.rules_revision.clone(),
        rules: next_rules,
        default_target: doc.default_target.clone(),
        default_reject_missing: doc.default_reject_missing,
        default_route_mode: doc.default_route_mode,
        close_connections: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_core::api::TrafficLedgerRow;
    use sha2::Digest;

    fn sample_envelope() -> TrafficLedgerEnvelope {
        let mut profile_labels = BTreeMap::new();
        profile_labels.insert("sec1".to_owned(), "BackupSub".to_owned());
        let sec_hash = peko_client_core::file_hash::hex(sha2::Sha256::digest(b"sec1"));
        TrafficLedgerEnvelope {
            enabled: true,
            record_hosts: true,
            record_apps: true,
            running: true,
            core_v2: true,
            db_size_bytes: 2 * 1024 * 1024,
            profile_labels,
            report: Some(TrafficLedgerReport {
                enabled: true,
                from: "2026-12-07".into(),
                to: "2026-12-13".into(),
                by: Some(TrafficGroupBy::App),
                group_by: vec![
                    TrafficGroupBy::App,
                    TrafficGroupBy::Group,
                    TrafficGroupBy::Policy,
                ],
                upload: 512 * 1024,
                download: 2 * 1024 * 1024,
                requests: 18,
                proxy_upload: 400 * 1024,
                proxy_download: 1800 * 1024,
                direct_upload: 112 * 1024,
                direct_download: 248 * 1024,
                db_size_bytes: 2 * 1024 * 1024,
                others: None,
                rows: vec![
                    TrafficLedgerRow {
                        app: "chrome.exe".into(),
                        group: "Proxy → Auto".into(),
                        policy: format!("peko-sub-{}-Tokyo 01", &sec_hash[..8]),
                        source: "sec1".into(),
                        download: 1800 * 1024,
                        upload: 400 * 1024,
                        requests: 12,
                        ..Default::default()
                    },
                    TrafficLedgerRow {
                        app: "".into(),
                        group: "DIRECT".into(),
                        policy: "DIRECT".into(),
                        source: "".into(),
                        download: 248 * 1024,
                        upload: 112 * 1024,
                        requests: 6,
                        ..Default::default()
                    },
                ],
            }),
        }
    }

    #[test]
    fn dimension_toggle_preserves_canonical_order_and_guards_last_dim() {
        let mut app = ui_tests::fixture(Page::Traffic);
        assert_eq!(app.traffic.preset_index(), 0);
        let _ = app.toggle_traffic_dim(TrafficGroupBy::Host);
        assert_eq!(
            app.traffic.dimensions,
            vec![
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
                TrafficGroupBy::Host
            ]
        );
        let _ = app.apply_traffic_preset(1);
        assert_eq!(app.traffic.dimensions, vec![TrafficGroupBy::App]);
        // Cannot deselect the only active dimension.
        let _ = app.toggle_traffic_dim(TrafficGroupBy::App);
        assert_eq!(app.traffic.dimensions, vec![TrafficGroupBy::App]);
    }

    #[test]
    fn secondary_prefix_strips_and_deleted_profile_source_formats() {
        let state = State::default();
        let envelope = sample_envelope();
        let report = envelope.report.as_ref().unwrap();
        let rows = prepare_rows(
            &state,
            report,
            &[],
            Some(&envelope.profile_labels),
            Language::SimplifiedChinese,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].policy, "Tokyo 01");
        assert_eq!(rows[0].group, "Proxy → Auto");
        assert_eq!(rows[0].group_tone, 1);
        assert_eq!(rows[1].app, "未记录应用");
        assert_eq!(rows[1].group_tone, 2);

        let resolved_deleted = resolve_source_label(
            "sec1",
            &[],
            Some(&envelope.profile_labels),
            Language::SimplifiedChinese,
        );
        assert_eq!(resolved_deleted, "BackupSub（已删）");
    }

    #[test]
    fn default_off_and_enabled_table_presentation_match_contract() {
        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = false;
        let data = UiData::default();
        app.present_traffic(&data);
        assert!(!data.get_traffic_enabled());
        assert_eq!(data.get_traffic_rows().row_count(), 0);

        app.settings.traffic_stats_enabled = true;
        app.traffic.envelope = Some(sample_envelope());
        app.present_traffic(&data);
        assert!(data.get_traffic_enabled());
        assert_eq!(data.get_traffic_rows().row_count(), 2);
        assert_eq!(data.get_traffic_preset(), 0);
        let first = data.get_traffic_rows().row_data(0).unwrap();
        assert_eq!(first.app, "chrome.exe");
        assert_eq!(first.policy, "Tokyo 01");
    }

    #[test]
    fn traffic_detail_rule_adjustment_loads_selects_and_updates_presentation() {
        use peko::control::{
            DesktopApplicationRulesDocument as Document, DesktopApplicationRulesReceipt as Receipt,
            DesktopApplicationRulesStatus as Status,
        };

        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = true;
        app.traffic.envelope = Some(sample_envelope());
        let data = UiData::default();
        app.present_traffic(&data);

        let chrome_row_id = data
            .get_traffic_rows()
            .row_data(0)
            .unwrap()
            .row_id
            .to_string();
        let _ = app.open_traffic_detail(&chrome_row_id);
        let detail = app.traffic.detail.as_ref().expect("detail opened");
        assert_eq!(detail.rule_profile, "fixture");
        let generation = detail.generation;

        let targets = peko_client_core::desktop_application_rules::targets(
            "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\nrules: ['MATCH,Proxy']\n",
        )
        .unwrap();
        let doc = Document {
            profile: "fixture".into(),
            source_digest: "src-1".into(),
            rules_revision: "r1".into(),
            applied_rules_revision: Some("r1".into()),
            rules: Vec::new(),
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            targets: targets.clone(),
            status: Status::NoRules,
            loopback_ingress_supported: false,
            routing_pipeline_order: Default::default(),
            pinned_site_rules_count: 0,
            global_site_rules_count: 0,
            app_site_rules_count: 0,
            proxy_mode: Default::default(),
        };
        app.accept_traffic_detail_rule(generation, Ok(Some(doc)));
        app.present_traffic_detail(&data, Language::SimplifiedChinese);

        assert!(data.get_traffic_detail_rule_visible());
        assert!(data.get_traffic_detail_rule_writable());
        assert!(!data.get_traffic_detail_rule_can_save());
        assert_eq!(
            data.get_traffic_detail_rule_targets().row_count(),
            targets.len()
        );
        assert_eq!(data.get_traffic_detail_rule_selected_index(), 0);

        // Stale context is ignored.
        let ctx = data.get_traffic_detail_rule_context().to_string();
        let stale_ctx: u64 = ctx.parse::<u64>().unwrap() + 10;
        app.select_traffic_detail_rule_target(stale_ctx, 1);
        app.present_traffic_detail(&data, Language::SimplifiedChinese);
        assert!(!data.get_traffic_detail_rule_can_save());

        // Valid selection enables save; saving updates state on matching receipt.
        let valid_ctx: u64 = ctx.parse().unwrap();
        let proxy_idx = targets
            .iter()
            .position(|t| t.kind == TargetKind::Group && t.name == "Proxy")
            .expect("Proxy target");
        app.select_traffic_detail_rule_target(valid_ctx, proxy_idx);
        app.present_traffic_detail(&data, Language::SimplifiedChinese);
        assert!(data.get_traffic_detail_rule_can_save());
        assert_eq!(
            data.get_traffic_detail_rule_selected_index(),
            proxy_idx as i32
        );

        let saved_rule = Rule {
            image_path: "chrome.exe".into(),
            match_mode: MatchMode::ProcessName,
            match_directory: None,
            target: targets[proxy_idx].clone(),
            reject_missing: true,
            group: None,
            route_mode: RouteMode::default(),
            custom_rules: Vec::new(),
        };
        let saved_doc = Document {
            profile: "fixture".into(),
            source_digest: "src-1".into(),
            rules_revision: "r2".into(),
            applied_rules_revision: Some("r2".into()),
            rules: vec![saved_rule.clone()],
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            targets: targets.clone(),
            status: Status::Applied,
            loopback_ingress_supported: false,
            routing_pipeline_order: Default::default(),
            pinned_site_rules_count: 0,
            global_site_rules_count: 0,
            app_site_rules_count: 0,
            proxy_mode: Default::default(),
        };
        let receipt = Receipt {
            profile: "fixture".into(),
            source_digest: "src-1".into(),
            rules_revision: "r2".into(),
            rules: vec![saved_rule],
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
        };
        app.traffic.detail.as_mut().unwrap().rule_saving = true;
        let _ =
            app.accept_traffic_detail_rule_saved(generation, Ok((Some(receipt), Some(saved_doc))));
        app.present_traffic_detail(&data, Language::SimplifiedChinese);

        assert!(data.get_traffic_detail_rule_saved());
        assert!(!data.get_traffic_detail_rule_can_save());
        assert!(data.get_traffic_detail_rule_current().contains("Proxy"));

        // Unknown app hides the adjustment panel.
        let unknown_row_id = data
            .get_traffic_rows()
            .row_data(1)
            .unwrap()
            .row_id
            .to_string();
        let _ = app.open_traffic_detail(&unknown_row_id);
        app.present_traffic_detail(&data, Language::SimplifiedChinese);
        assert!(!data.get_traffic_detail_rule_visible());
    }

    #[test]
    fn traffic_detail_route_app_closes_drawer_and_navigates_to_application_proxy() {
        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = true;
        app.traffic.envelope = Some(sample_envelope());
        let data = UiData::default();
        app.present_traffic(&data);

        let chrome_row_id = data
            .get_traffic_rows()
            .row_data(0)
            .unwrap()
            .row_id
            .to_string();
        let _ = app.open_traffic_detail(&chrome_row_id);
        assert!(app.traffic.detail.is_some());

        let _ = app.intent(peko_desktop_protocol::Intent::TrafficDetailRouteApp, "", "");
        assert!(app.traffic.detail.is_none());
        assert_eq!(app.page, Page::ApplicationProxy);
    }

    #[test]
    fn traffic_detail_rule_adjustment_respects_claude_protection() {
        use peko::control::{
            DesktopApplicationRulesDocument as Document, DesktopApplicationRulesStatus as Status,
        };

        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = true;
        app.traffic.envelope = Some(sample_envelope());
        let data = UiData::default();
        app.present_traffic(&data);

        let chrome_row_id = data
            .get_traffic_rows()
            .row_data(0)
            .unwrap()
            .row_id
            .to_string();
        let _ = app.open_traffic_detail(&chrome_row_id);
        let generation = app.traffic.detail.as_ref().unwrap().generation;

        let targets = peko_client_core::desktop_application_rules::targets(
            "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\nrules: ['MATCH,Proxy']\n",
        )
        .unwrap();
        let doc = Document {
            profile: "fixture".into(),
            source_digest: "src-1".into(),
            rules_revision: "r1".into(),
            applied_rules_revision: Some("r1".into()),
            rules: Vec::new(),
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            targets,
            status: Status::NoRules,
            loopback_ingress_supported: false,
            routing_pipeline_order: Default::default(),
            pinned_site_rules_count: 0,
            global_site_rules_count: 0,
            app_site_rules_count: 0,
            proxy_mode: Default::default(),
        };
        app.accept_traffic_detail_rule(generation, Ok(Some(doc)));

        app.settings.claude_protection =
            Some(Arc::new(peko_client_core::protection::Protection::new(
                "fixture".into(),
                "node".into(),
                peko_client_core::protection::Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: vec![],
                },
            )));
        let ctx = app.traffic.detail.as_ref().unwrap().rule_context;
        let _ = app.intent(
            peko_desktop_protocol::Intent::TrafficDetailRuleTarget,
            &format!("{ctx}:1"),
            "",
        );
        app.present_traffic_detail(&data, Language::SimplifiedChinese);

        assert!(!data.get_traffic_detail_rule_writable());
        assert!(!data.get_traffic_detail_rule_can_save());
        assert_eq!(data.get_traffic_detail_rule_selected_index(), 0);
        assert_eq!(data.get_traffic_detail_rule_hint_tone(), 2);
    }

    #[test]
    fn traffic_group_chain_and_policy_chip_strip_secondary_prefixes_and_show_combined_hint() {
        use peko::control::{
            DesktopApplicationRulesDocument as Document, DesktopApplicationRulesStatus as Status,
        };

        let sec_hash = peko_client_core::file_hash::hex(sha2::Sha256::digest(b"sec1"));
        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = true;
        app.snapshot.running = true;
        app.snapshot.tun = true;
        app.snapshot.system_proxy = true;
        app.snapshot.mode = "rule".into();
        app.traffic.filter_policy = Some(format!("peko-sub-{}-HK-Edge-01", &sec_hash[..8]));

        let mut env = sample_envelope();
        if let Some(report) = env.report.as_mut() {
            report.rows[0].group = format!(
                "peko-sub-{}-Proxy → peko-sub-{}-1-Auto",
                &sec_hash[..8],
                &sec_hash[..8]
            );
        }
        app.traffic.envelope = Some(env);
        let data = UiData::default();
        app.present_traffic(&data);

        let row0 = data.get_traffic_rows().row_data(0).unwrap();
        assert_eq!(row0.group.as_str(), "Proxy → Auto");
        let policy_chip = data.get_traffic_chips().row_data(0).unwrap();
        assert_eq!(policy_chip.value.as_str(), "HK-Edge-01");

        let row_id = row0.row_id.to_string();
        let _ = app.open_traffic_detail(&row_id);
        let generation = app.traffic.detail.as_ref().unwrap().generation;
        let targets = peko_client_core::desktop_application_rules::targets(
            "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\nrules: ['MATCH,Proxy']\n",
        )
        .unwrap();
        let doc = Document {
            profile: "fixture".into(),
            source_digest: "src-1".into(),
            rules_revision: "r1".into(),
            applied_rules_revision: Some("r1".into()),
            rules: Vec::new(),
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            targets,
            status: Status::Applied,
            loopback_ingress_supported: false,
            routing_pipeline_order: Default::default(),
            pinned_site_rules_count: 0,
            global_site_rules_count: 0,
            app_site_rules_count: 0,
            proxy_mode: Default::default(),
        };
        app.accept_traffic_detail_rule(generation, Ok(Some(doc)));
        app.present_traffic_detail(&data, Language::SimplifiedChinese);

        assert_eq!(data.get_traffic_detail_rule_hint_tone(), 2);
        assert!(data.get_traffic_detail_rule_hint().contains("系统代理/PAC"));
        assert!(data.get_traffic_detail_rule_target_groups().row_count() >= 2);
    }

    #[test]
    fn detail_breakdown_query_enriches_route_dimensions_only_when_v2_and_policy_unfixed() {
        let q_host = build_detail_breakdown_query(
            TrafficGroupBy::Host,
            true,
            "2026-12-10".into(),
            "2026-12-17".into(),
            TrafficScope::All,
            Some("Antigravity.app".into()),
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            q_host.group_by,
            vec![
                TrafficGroupBy::Host,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy
            ]
        );
        assert_eq!(q_host.limit, Some(DETAIL_ROUTE_QUERY_LIMIT));

        let q_fixed_group = build_detail_breakdown_query(
            TrafficGroupBy::Host,
            true,
            "2026-12-10".into(),
            "2026-12-17".into(),
            TrafficScope::All,
            Some("Antigravity.app".into()),
            Some("Proxy".into()),
            None,
            None,
            None,
        );
        assert_eq!(
            q_fixed_group.group_by,
            vec![TrafficGroupBy::Host, TrafficGroupBy::Policy]
        );
        assert_eq!(q_fixed_group.limit, Some(DETAIL_ROUTE_QUERY_LIMIT));

        let q_v1 = build_detail_breakdown_query(
            TrafficGroupBy::Host,
            false,
            "2026-12-10".into(),
            "2026-12-17".into(),
            TrafficScope::All,
            Some("Antigravity.app".into()),
            None,
            None,
            None,
            None,
        );
        assert_eq!(q_v1.group_by, vec![TrafficGroupBy::Host]);
        assert_eq!(q_v1.limit, Some(DETAIL_QUERY_LIMIT));

        let q_fixed_policy = build_detail_breakdown_query(
            TrafficGroupBy::Host,
            true,
            "2026-12-10".into(),
            "2026-12-17".into(),
            TrafficScope::All,
            Some("Antigravity.app".into()),
            Some("DIRECT".into()),
            Some("DIRECT".into()),
            None,
            None,
        );
        assert_eq!(q_fixed_policy.group_by, vec![TrafficGroupBy::Host]);
        assert_eq!(q_fixed_policy.limit, Some(DETAIL_QUERY_LIMIT));
    }

    #[test]
    fn app_only_detail_shows_mixed_verdict_and_per_host_proxy_direct_reject_badges() {
        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = true;
        let _ = app.apply_traffic_preset(1); // [App]
        assert_eq!(app.traffic.dimensions, vec![TrafficGroupBy::App]);

        let envelope = TrafficLedgerEnvelope {
            enabled: true,
            record_hosts: true,
            record_apps: true,
            running: true,
            core_v2: true,
            db_size_bytes: 1024,
            profile_labels: BTreeMap::new(),
            report: Some(TrafficLedgerReport {
                enabled: true,
                from: "2026-12-10".into(),
                to: "2026-12-17".into(),
                by: Some(TrafficGroupBy::App),
                group_by: vec![TrafficGroupBy::App],
                upload: 1024,
                download: 9 * 1024,
                requests: 12,
                proxy_upload: 512,
                proxy_download: 6 * 1024,
                direct_upload: 512,
                direct_download: 3 * 1024,
                db_size_bytes: 1024,
                others: None,
                rows: vec![TrafficLedgerRow {
                    app: "agy".into(),
                    upload: 1024,
                    download: 9 * 1024,
                    requests: 12,
                    ..Default::default()
                }],
            }),
        };
        app.traffic.envelope = Some(envelope);
        let data = UiData::default();
        app.present_traffic(&data);

        let row_id = data
            .get_traffic_rows()
            .row_data(0)
            .unwrap()
            .row_id
            .to_string();
        let _ = app.open_traffic_detail(&row_id);
        let generation = app.traffic.detail.as_ref().unwrap().generation;

        let host_report = TrafficLedgerReport {
            enabled: true,
            from: "2026-12-10".into(),
            to: "2026-12-17".into(),
            by: Some(TrafficGroupBy::Host),
            group_by: vec![
                TrafficGroupBy::Host,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
            ],
            upload: 1024,
            download: 9 * 1024,
            requests: 12,
            proxy_upload: 512,
            proxy_download: 6 * 1024,
            direct_upload: 512,
            direct_download: 3 * 1024,
            db_size_bytes: 1024,
            others: None,
            rows: vec![
                TrafficLedgerRow {
                    host: "googleapis.com".into(),
                    group: "Proxy".into(),
                    policy: "🇺🇸 US-01".into(),
                    source: "sub-us".into(),
                    download: 4 * 1024,
                    upload: 256,
                    requests: 4,
                    ..Default::default()
                },
                TrafficLedgerRow {
                    host: "142.250.190.78".into(),
                    group: "DIRECT".into(),
                    policy: "DIRECT".into(),
                    source: "".into(),
                    download: 2 * 1024,
                    upload: 256,
                    requests: 3,
                    ..Default::default()
                },
                TrafficLedgerRow {
                    host: "antigravity.dev".into(),
                    group: "Proxy".into(),
                    policy: "🇺🇸 US-01".into(),
                    source: "sub-us".into(),
                    download: 2 * 1024,
                    upload: 256,
                    requests: 1,
                    ..Default::default()
                },
                TrafficLedgerRow {
                    host: "antigravity.dev".into(),
                    group: "DIRECT".into(),
                    policy: "DIRECT".into(),
                    source: "".into(),
                    download: 1024,
                    upload: 256,
                    requests: 1,
                    ..Default::default()
                },
                TrafficLedgerRow {
                    host: "ads.example.com".into(),
                    group: "REJECT".into(),
                    policy: "REJECT".into(),
                    source: "".into(),
                    download: 0,
                    upload: 0,
                    requests: 3,
                    ..Default::default()
                },
            ],
        };

        let mut host_report_proxy_direct = host_report.clone();
        host_report_proxy_direct.rows.pop();

        app.accept_traffic_detail(
            generation,
            Ok(DetailBreakdown {
                primary_dim: Some(TrafficGroupBy::Host),
                primary_report: Some(host_report),
                secondary_dim: Some(TrafficGroupBy::Policy),
                secondary_report: None,
                profile_labels: BTreeMap::new(),
            }),
        );
        app.present_traffic_detail(&data, Language::SimplifiedChinese);

        assert_eq!(data.get_traffic_detail_verdict(), "混合路由");
        assert_eq!(data.get_traffic_detail_verdict_tone(), 2);
        assert_eq!(
            data.get_traffic_detail_proxy(),
            bytes(6 * 1024 + 512).as_str()
        );
        assert_eq!(
            data.get_traffic_detail_direct(),
            bytes(3 * 1024 + 512).as_str()
        );
        assert!(data.get_traffic_detail_proxy_fraction() > 0.6);

        let items = data.get_traffic_detail_primary();
        assert_eq!(items.row_count(), 4);

        let item0 = items.row_data(0).unwrap();
        assert_eq!(item0.label, "googleapis.com");
        assert_eq!(item0.verdict_label, "代理");
        assert_eq!(item0.verdict_tone, 0);
        assert_eq!(item0.subtitle, "Proxy · 🇺🇸 US-01");

        let item1 = items.row_data(1).unwrap();
        assert_eq!(item1.label, "antigravity.dev");
        assert_eq!(item1.verdict_label, "代理 / 直连");
        assert_eq!(item1.verdict_tone, 2);
        assert!(item1.subtitle.contains("🇺🇸 US-01"));
        assert!(item1.subtitle.contains("直连"));

        let item2 = items.row_data(2).unwrap();
        assert_eq!(item2.label, "142.250.190.78");
        assert_eq!(item2.verdict_label, "直连");
        assert_eq!(item2.verdict_tone, 1);
        assert_eq!(item2.subtitle, "DIRECT");

        let item3 = items.row_data(3).unwrap();
        assert_eq!(item3.label, "ads.example.com");
        assert_eq!(item3.verdict_label, "拦截");
        assert_eq!(item3.verdict_tone, 3);
        assert_eq!(item3.subtitle, "REJECT");

        app.present_traffic_detail(&data, Language::English);
        assert_eq!(data.get_traffic_detail_verdict(), "Mixed");
        let items_en = data.get_traffic_detail_primary();
        assert_eq!(items_en.row_data(0).unwrap().verdict_label, "Proxy");
        assert_eq!(
            items_en.row_data(1).unwrap().verdict_label,
            "Proxy / Direct"
        );
        assert_eq!(items_en.row_data(2).unwrap().verdict_label, "Direct");
        assert_eq!(items_en.row_data(3).unwrap().verdict_label, "Blocked");

        // Without REJECT traffic, summary verdict is ProxyDirect ("代理 / 直连" / "Proxy / Direct").
        app.accept_traffic_detail(
            generation,
            Ok(DetailBreakdown {
                primary_dim: Some(TrafficGroupBy::Host),
                primary_report: Some(host_report_proxy_direct),
                secondary_dim: Some(TrafficGroupBy::Policy),
                secondary_report: None,
                profile_labels: BTreeMap::new(),
            }),
        );
        app.present_traffic_detail(&data, Language::SimplifiedChinese);
        assert_eq!(data.get_traffic_detail_verdict(), "代理 / 直连");
        assert_eq!(data.get_traffic_detail_verdict_tone(), 2);
        app.present_traffic_detail(&data, Language::English);
        assert_eq!(data.get_traffic_detail_verdict(), "Proxy / Direct");
    }

    #[test]
    fn fixed_policy_detail_and_direct_node_group_label_classify_routes_accurately() {
        let mut app = ui_tests::fixture(Page::Traffic);
        app.settings.traffic_stats_enabled = true;
        // Preset 0: [App, Group, Policy]
        let envelope = TrafficLedgerEnvelope {
            enabled: true,
            record_hosts: true,
            record_apps: true,
            running: true,
            core_v2: true,
            db_size_bytes: 2048,
            profile_labels: BTreeMap::new(),
            report: Some(TrafficLedgerReport {
                enabled: true,
                from: "2026-12-10".into(),
                to: "2026-12-17".into(),
                by: Some(TrafficGroupBy::App),
                group_by: vec![
                    TrafficGroupBy::App,
                    TrafficGroupBy::Group,
                    TrafficGroupBy::Policy,
                ],
                upload: 1024,
                download: 7 * 1024,
                requests: 10,
                proxy_upload: 512,
                proxy_download: 4 * 1024,
                direct_upload: 512,
                direct_download: 3 * 1024,
                db_size_bytes: 2048,
                others: None,
                rows: vec![
                    TrafficLedgerRow {
                        app: "agy".into(),
                        group: "".into(),
                        policy: "🇺🇸 US-01".into(),
                        source: "sub-us".into(),
                        download: 4 * 1024,
                        upload: 512,
                        requests: 5,
                        ..Default::default()
                    },
                    TrafficLedgerRow {
                        app: "agy".into(),
                        group: "Proxy".into(),
                        policy: "DIRECT".into(),
                        source: "".into(),
                        download: 3 * 1024,
                        upload: 512,
                        requests: 5,
                        ..Default::default()
                    },
                ],
            }),
        };
        app.traffic.envelope = Some(envelope);
        let data = UiData::default();
        app.present_traffic(&data);

        // Direct-node proxy rule shows "直选节点" (not "直连 / 内置") with proxy tone 1.
        let row0 = data.get_traffic_rows().row_data(0).unwrap();
        assert_eq!(row0.group.as_str(), "直选节点");
        assert_eq!(row0.group_tone, 1);

        // Named group resolving to DIRECT gets green direct tone 2.
        let row1 = data.get_traffic_rows().row_data(1).unwrap();
        assert_eq!(row1.group.as_str(), "Proxy");
        assert_eq!(row1.group_tone, 2);

        // English table label for direct-node rule.
        app.presentation_language = Language::English;
        app.present_traffic(&data);
        assert_eq!(
            data.get_traffic_rows().row_data(0).unwrap().group.as_str(),
            "Direct node"
        );
        app.presentation_language = Language::SimplifiedChinese;
        app.present_traffic(&data);

        // Open detail on row1 (fixed policy DIRECT inside Proxy group); single-dim [Host] inherits verdict.
        let row1_id = data
            .get_traffic_rows()
            .row_data(1)
            .unwrap()
            .row_id
            .to_string();
        let _ = app.open_traffic_detail(&row1_id);
        let generation = app.traffic.detail.as_ref().unwrap().generation;
        app.accept_traffic_detail(
            generation,
            Ok(DetailBreakdown {
                primary_dim: Some(TrafficGroupBy::Host),
                primary_report: Some(TrafficLedgerReport {
                    enabled: true,
                    from: "2026-12-10".into(),
                    to: "2026-12-17".into(),
                    by: Some(TrafficGroupBy::Host),
                    group_by: vec![TrafficGroupBy::Host],
                    upload: 512,
                    download: 3 * 1024,
                    requests: 5,
                    direct_upload: 512,
                    direct_download: 3 * 1024,
                    rows: vec![TrafficLedgerRow {
                        host: "1.1.1.1".into(),
                        download: 3 * 1024,
                        upload: 512,
                        requests: 5,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                secondary_dim: None,
                secondary_report: None,
                profile_labels: BTreeMap::new(),
            }),
        );
        app.present_traffic_detail(&data, Language::SimplifiedChinese);

        assert_eq!(data.get_traffic_detail_verdict(), "直连");
        assert_eq!(data.get_traffic_detail_verdict_tone(), 1);
        let item = data.get_traffic_detail_primary().row_data(0).unwrap();
        assert_eq!(item.label, "1.1.1.1");
        assert_eq!(item.verdict_label, "直连");
        assert_eq!(item.verdict_tone, 1);
        assert_eq!(item.subtitle, "Proxy · DIRECT");
    }
}
