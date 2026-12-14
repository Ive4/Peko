//! Desktop application state, query orchestration, and presentation for the Traffic Statistics page.
use super::*;
use peko_client_core::api::{
    TrafficDateRange, TrafficGroupBy, TrafficLedgerQuery, TrafficLedgerReport, TrafficScope,
    display_policy_name,
};
use peko_client_runtime::control::{Command, TrafficLedgerEnvelope, desktop_traffic_request};
use peko_desktop_protocol::{TrafficChipItem, TrafficDetailItem, TrafficTableRow, UiData};
use std::collections::BTreeMap;

const TABLE_QUERY_LIMIT: usize = 500;
const DETAIL_QUERY_LIMIT: usize = 15;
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
}

impl Drop for TrafficDetailState {
    fn drop(&mut self) {
        if let Some(handle) = self.task.take() {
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

fn resolve_group_label(raw: &str, language: Language) -> (String, i32) {
    if raw.is_empty() {
        return (messages::traffic_direct_group(language).to_owned(), 0);
    }
    if raw.eq_ignore_ascii_case("DIRECT") {
        return (raw.to_owned(), 2);
    }
    if raw.eq_ignore_ascii_case("REJECT") || raw.eq_ignore_ascii_case("REJECT-DROP") {
        return (raw.to_owned(), 3);
    }
    (raw.to_owned(), 1)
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
            let stripped = display_policy_name(raw, source_raw);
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
                resolve_group_label(&raw_group, language)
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

fn breakdown_items(
    dim: TrafficGroupBy,
    report: Option<&TrafficLedgerReport>,
    profiles: &[Profile],
    profile_labels: &BTreeMap<String, String>,
    language: Language,
) -> Vec<TrafficDetailItem> {
    let Some(report) = report else {
        return Vec::new();
    };
    let grand_total = report.upload.saturating_add(report.download);
    report
        .rows
        .iter()
        .map(|row| {
            let key = row.effective_dim(dim, Some(dim));
            let label = resolve_dim_display(
                dim,
                key,
                &row.source,
                profiles,
                Some(profile_labels),
                language,
            );
            let subtitle = match dim {
                TrafficGroupBy::Policy if !row.source.is_empty() => {
                    resolve_source_label(&row.source, profiles, Some(profile_labels), language)
                }
                _ => String::new(),
            };
            TrafficDetailItem {
                dimension: dim.as_param().into(),
                key: key.into(),
                label: label.into(),
                subtitle: subtitle.into(),
                total_text: bytes(row.total()).into(),
                share_text: format_share(row.total(), grand_total).into(),
                share_fraction: share_fraction(row.total(), grand_total),
                connections_text: messages::traffic_connections_count(language, row.requests)
                    .into(),
            }
        })
        .collect()
}

fn format_detail_copy(detail: &TrafficDetailState, language: Language) -> String {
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
                .map(|raw| resolve_group_label(raw, language).0)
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
        });

        let Some(first_dim) = primary_dim else {
            return Task::none();
        };
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let today = chrono::Local::now().date_naive();
        let (from, to) = self.traffic.range.resolve_dates(today);
        let scope = self.traffic.scope;

        let build_query = |dim: TrafficGroupBy| TrafficLedgerQuery {
            group_by: vec![dim],
            from: Some(from.clone()),
            to: Some(to.clone()),
            app: app_raw.clone(),
            group: group_raw.clone(),
            policy: policy_raw.clone(),
            source: source_raw.clone(),
            host: host_raw.clone(),
            interface: None,
            traffic_scope: scope,
            limit: Some(DETAIL_QUERY_LIMIT),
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
        task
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
                let (proxy_str, direct_str, split) = if self.traffic.has_dim(TrafficGroupBy::Group)
                {
                    let direct_bytes: u64 = prepared
                        .iter()
                        .filter(|row| {
                            row.raw_group.is_empty() || row.raw_group.eq_ignore_ascii_case("DIRECT")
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
        data.set_modal_copy(format_detail_copy(detail, language).into());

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
    }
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
}
