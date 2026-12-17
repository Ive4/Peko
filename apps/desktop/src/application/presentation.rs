//! Bounded projections from application state to the declarative UI contract.
use super::*;
use peko::api::{
    Connection, ConnectionDiagnostic, ConnectionDns, ConnectionOutcome, RecordedConnection,
};
use peko_desktop_protocol::List as ModelRc;
use peko_desktop_protocol::Text as SharedString;
use peko_desktop_protocol::{
    models::{ViewModels, reconcile},
    *,
};
use std::borrow::Cow;

pub(super) fn model<T: Clone + PartialEq>(old: ModelRc<T>, values: Vec<T>) -> ModelRc<T> {
    if old.with_rows(|rows| rows == values.as_slice()) {
        old
    } else {
        values.into()
    }
}

pub(super) fn strings(
    old: ModelRc<SharedString>,
    values: impl IntoIterator<Item = impl AsRef<str>>,
) -> ModelRc<SharedString> {
    model(
        old,
        values
            .into_iter()
            .map(|value| SharedString::from(value.as_ref()))
            .collect(),
    )
}
fn tone(status: Status) -> i32 {
    match status {
        Status::Available | Status::Identified => 1,
        Status::Partial | Status::Reachable | Status::Unknown => 2,
        Status::Restricted | Status::Failed => 3,
        Status::Untested => 4,
    }
}

fn claude_report_item(entry: claude_view::Entry<'_>, tone: i32, language: Language) -> ReportItem {
    let section = entry.section();
    let (title, value) = entry.title_value(language);
    let country = match &entry {
        claude_view::Entry::Signal(_, signal)
            if signal.group == peko::claude_check::Group::Dns && !signal.ip.is_empty() =>
        {
            match language {
                Language::SimplifiedChinese => {
                    peko::probe::country_name(&signal.country).unwrap_or_default()
                }
                _ => peko_client_core::countries::english_name(&signal.country)
                    .unwrap_or_default()
                    .to_owned(),
            }
        }
        _ => String::new(),
    };
    let (_, flag) = peko::flags::label(&country);
    let (detail, source) = match entry {
        claude_view::Entry::Config(finding) => (
            finding.explanation_in(language),
            finding.source_in(language).into(),
        ),
        claude_view::Entry::Clean(path) => (String::new(), path.into()),
        claude_view::Entry::Signal(_, signal) => {
            (signal.explanation_in(language), signal.source_in(language))
        }
        claude_view::Entry::Route(route) => (
            route.explanation_in(language),
            messages::claude_core_connection_records(language).into(),
        ),
        claude_view::Entry::GuardRoute(route) => (
            route.explanation_in(language),
            messages::claude_live_blocking_source(language).into(),
        ),
        claude_view::Entry::Routes(routes) => (
            peko::claude_check::route_group_detail_in(&routes, language),
            messages::claude_core_connection_records(language).into(),
        ),
    };
    ReportItem {
        country: country.into(),
        flagged: flag.is_some(),
        flag: flag.unwrap_or_default().into(),
        id: section.into(),
        title: title.into(),
        value: value.into(),
        detail: detail.into(),
        source: source.into(),
        status_label: "".into(),
        tone,
        delay: "".into(),
        delay_tone: 4,
        block_items: 0,
    }
}

fn connection_details(
    connection: &Connection,
    resolved: &str,
    language: Language,
    missing: &str,
) -> Vec<DetailItem> {
    connection::detail_values_in(connection, resolved, language)
        .into_iter()
        .map(|(label, value)| DetailItem {
            label: label.into(),
            value: if value.is_empty() {
                missing.into()
            } else {
                value.into()
            },
        })
        .collect()
}

fn outcome_label(outcome: ConnectionOutcome, language: Language) -> &'static str {
    match outcome {
        ConnectionOutcome::Routing => messages::connection_outcome_routing(language),
        ConnectionOutcome::Dialing => messages::connection_outcome_dialing(language),
        ConnectionOutcome::Connected => messages::connection_outcome_connected(language),
        ConnectionOutcome::Rejected => messages::connection_outcome_rejected(language),
        ConnectionOutcome::RouteFailed => messages::connection_outcome_route_failed(language),
        ConnectionOutcome::DialFailed => messages::connection_outcome_dial_failed(language),
        ConnectionOutcome::RelayFailed => messages::connection_outcome_relay_failed(language),
        ConnectionOutcome::Cancelled => messages::connection_outcome_cancelled(language),
    }
}

fn diagnostic_details(
    diagnostic: Option<&ConnectionDiagnostic>,
    elapsed: Option<Duration>,
    language: Language,
) -> Vec<DetailItem> {
    let unknown = messages::connection_diagnostic_unknown(language);
    let known = |value: Option<&str>| {
        value
            .filter(|item| !item.is_empty())
            .unwrap_or(unknown)
            .into()
    };
    let dns = match diagnostic.and_then(|value| value.dns.as_ref()) {
        Some(ConnectionDns::Resolved { answers }) if !answers.is_empty() => answers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            .into(),
        Some(ConnectionDns::NoAnswer) => messages::connection_dns_no_answer(language).into(),
        Some(ConnectionDns::Failed) => messages::connection_dns_failed(language).into(),
        _ => unknown.into(),
    };
    [
        (
            messages::connection_diagnostic_outcome(language),
            diagnostic
                .map_or(unknown, |value| outcome_label(value.outcome, language))
                .into(),
        ),
        (
            messages::connection_diagnostic_policy(language),
            known(diagnostic.and_then(|value| value.policy.as_deref())),
        ),
        (
            messages::connection_diagnostic_outbound(language),
            known(diagnostic.and_then(|value| value.outbound.as_deref())),
        ),
        (messages::connection_diagnostic_dns(language), dns),
        (
            messages::connection_diagnostic_elapsed(language),
            elapsed.map_or_else(
                || unknown.into(),
                |elapsed| format!("{} ms", elapsed.as_millis()).into(),
            ),
        ),
    ]
    .into_iter()
    .map(|(label, value)| DetailItem {
        label: label.into(),
        value,
    })
    .collect()
}

fn connection_record_item(record: &RecordedConnection, language: Language) -> ConnectionRecordItem {
    let connection = &record.connection;
    let unknown = messages::connection_diagnostic_unknown(language);
    let diagnostic = record.diagnostic.as_ref();
    let rule = format!("{} {}", connection.rule, connection.rule_payload);
    let host = connection::name(connection);
    let network = connection.metadata.network.as_str();
    let started = format::date_text(&connection.start);
    ConnectionRecordItem {
        id: connection.id.as_ref().into(),
        host: if host.is_empty() { unknown } else { host }.into(),
        detail: format!(
            "{} · {}",
            if network.is_empty() { unknown } else { network },
            if started.is_empty() {
                unknown
            } else {
                &started
            },
        )
        .into(),
        outcome: diagnostic
            .map_or(unknown, |value| outcome_label(value.outcome, language))
            .into(),
        rule: if rule.trim().is_empty() {
            unknown
        } else {
            rule.trim()
        }
        .into(),
        policy: diagnostic
            .and_then(|value| value.policy.as_deref())
            .filter(|item| !item.is_empty())
            .unwrap_or(unknown)
            .into(),
        outbound: diagnostic
            .and_then(|value| value.outbound.as_deref())
            .filter(|item| !item.is_empty())
            .unwrap_or(unknown)
            .into(),
    }
}

impl App {
    fn proxy_group_meta(&self, group_name: &str, language: Language) -> (Option<String>, String) {
        if let Some(rest) = group_name
            .strip_prefix("peko-sub-")
            .or_else(|| group_name.strip_prefix("cor-sub-"))
        {
            use sha2::{Digest, Sha256};
            for profile in &self.profiles {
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
                    let title = format!("[{}] {}", profile.display_name(language), inner);
                    return (Some(title), profile.id.clone());
                }
            }
        }
        if let Some(active) = self.settings.active_profile.as_deref()
            && self
                .settings
                .load_balance_groups
                .get(active)
                .is_some_and(|groups| groups.iter().any(|g| g.name.trim() == group_name))
        {
            return (None, "__lb__".into());
        }
        (None, "__default__".into())
    }

    pub(super) fn present_proxy_sub_filter(&self, data: &UiData) {
        let language = self.presentation_language;
        let mut has_secondary = false;
        let mut has_lb = false;
        let mut seen_subs = std::collections::BTreeSet::new();
        for (group, proxy) in &self.snapshot.proxies.proxies {
            if proxy.all.is_empty() {
                continue;
            }
            let (_, bucket) = self.proxy_group_meta(group, language);
            if bucket == "__lb__" {
                has_lb = true;
            } else if bucket != "__default__" {
                has_secondary = true;
                seen_subs.insert(bucket);
            }
        }
        let mut ids: Vec<peko_desktop_protocol::Text> = Vec::new();
        let mut options: Vec<peko_desktop_protocol::Text> = Vec::new();
        if has_secondary || has_lb {
            ids.push("".into());
            options.push(messages::proxy_sub_filter_all(language).into());
            ids.push("__default__".into());
            options.push(messages::proxy_sub_filter_default(language).into());
            for profile in &self.profiles {
                if seen_subs.contains(&profile.id) {
                    ids.push(profile.id.as_str().into());
                    options.push(profile.display_name(language).into());
                }
            }
            if has_lb {
                ids.push("__lb__".into());
                options.push(messages::proxy_sub_filter_lb(language).into());
            }
        }
        let active_id = if ids.iter().any(|id| id.as_str() == self.proxy_sub_filter) {
            self.proxy_sub_filter.as_str()
        } else {
            ""
        };
        let active_label = ids
            .iter()
            .position(|id| id.as_str() == active_id)
            .and_then(|i| options.get(i))
            .map_or("", |t| t.as_str());
        data.set_proxy_sub_filter(active_id.into());
        data.set_proxy_sub_filter_label(active_label.into());
        data.set_proxy_sub_filter_ids(presentation::model(data.get_proxy_sub_filter_ids(), ids));
        data.set_proxy_sub_filter_options(presentation::model(
            data.get_proxy_sub_filter_options(),
            options,
        ));
    }

    fn filtered_proxy_groups(
        &self,
        query: &str,
        language: Language,
    ) -> Vec<(&peko::api::Text, &peko::api::Proxy)> {
        let sub_filter = self.proxy_sub_filter.as_str();
        let mut groups: Vec<_> = self
            .snapshot
            .proxies
            .proxies
            .iter()
            .filter(|(group, proxy)| {
                if proxy.all.is_empty() {
                    return false;
                }
                let (title, bucket) = self.proxy_group_meta(group, language);
                if !sub_filter.is_empty() && bucket != sub_filter {
                    return false;
                }
                contains_query(group, query)
                    || title.as_deref().is_some_and(|t| contains_query(t, query))
                    || proxy.all.iter().any(|node| contains_query(node, query))
            })
            .collect();
        peko_client_core::active_route::arrange_groups(
            &mut groups,
            |(name, _)| name.as_str(),
            &self.snapshot.mode,
            self.snapshot.active_group.as_deref(),
            self.snapshot.route_group.as_deref(),
            &self.snapshot.proxies,
        );
        groups
    }

    pub(super) fn proxy_group_expanded(&self, group_name: &str) -> bool {
        let language = self.presentation_language;
        let query = self.query.to_lowercase();
        let active_chain = peko_client_core::active_route::active_chain_groups(
            self.snapshot.active_group.as_deref(),
            &self.snapshot.proxies,
        );
        let index = if query.is_empty() {
            usize::MAX
        } else {
            let groups = self.filtered_proxy_groups(&query, language);
            let total = groups.len();
            let offset = if self.settings.proxy_groups_paginated {
                self.list_offset
                    .min(total.saturating_sub(1) / GROUP_PAGE_SIZE * GROUP_PAGE_SIZE)
            } else {
                0
            };
            let end = if self.settings.proxy_groups_paginated {
                (offset + GROUP_PAGE_SIZE).min(total)
            } else {
                total
            };
            groups[offset..end]
                .iter()
                .position(|(name, _)| name.as_str() == group_name)
                .unwrap_or(usize::MAX)
        };
        peko_client_core::active_route::group_expanded(
            group_name,
            &active_chain,
            &query,
            index,
            GROUP_SEARCH_EXPANSION_LIMIT,
            &self.group_expansion,
        )
    }

    pub(super) fn proxy_rows(&self) -> (usize, Vec<(GroupItem, Vec<NodePair>)>) {
        let language = self.presentation_language;
        let query = self.query.to_lowercase();
        let groups = self.filtered_proxy_groups(&query, language);
        let active_chain = peko_client_core::active_route::active_chain_groups(
            self.snapshot.active_group.as_deref(),
            &self.snapshot.proxies,
        );
        let total = groups.len();
        let offset = if self.settings.proxy_groups_paginated {
            self.list_offset
                .min(total.saturating_sub(1) / GROUP_PAGE_SIZE * GROUP_PAGE_SIZE)
        } else {
            0
        };
        let end = if self.settings.proxy_groups_paginated {
            (offset + GROUP_PAGE_SIZE).min(total)
        } else {
            total
        };
        let visible = &groups[offset..end];
        let mut orders = self.proxy_order.borrow_mut();
        orders.retain(|name, _| {
            visible.iter().enumerate().any(|(index, (group, _))| {
                *group == name
                    && peko_client_core::active_route::group_expanded(
                        name.as_str(),
                        &active_chain,
                        &query,
                        index,
                        GROUP_SEARCH_EXPANSION_LIMIT,
                        &self.group_expansion,
                    )
            })
        });
        let mut rows = Vec::with_capacity(visible.len());
        let mut delay_labels = BTreeMap::<Option<u32>, SharedString>::new();
        let unknown_kind = SharedString::from("");
        for (index, &(group, proxy)) in visible.iter().enumerate() {
            let group_name = SharedString::from(group.shared());
            let expanded = peko_client_core::active_route::group_expanded(
                group.as_str(),
                &active_chain,
                &query,
                index,
                GROUP_SEARCH_EXPANSION_LIMIT,
                &self.group_expansion,
            );
            let mut pairs = Vec::new();
            let mut count = 0;
            let mut start = 0;
            if expanded {
                let group_match = contains_query(group, &query);
                let indices = orders.entry(group.clone()).or_insert_with(|| {
                    proxy_order::sorted_indices(
                        &proxy.all,
                        self.node_sort,
                        |node| self.node_delay(node),
                        |node| group_match || contains_query(node, &query),
                    )
                });
                count = indices.len();
                start = self
                    .group_offsets
                    .get(group.as_str())
                    .copied()
                    .unwrap_or(0)
                    .min(last_page_offset(count));
                let mut node = |index: usize| {
                    let source_name = &proxy.all[index];
                    let name = source_name.as_str();
                    let testing = self.node_testing(name);
                    let delay = if testing { None } else { self.node_delay(name) };
                    let kind = self
                        .snapshot
                        .proxies
                        .proxies
                        .get(name)
                        .map_or_else(|| unknown_kind.clone(), |node| node.kind.shared().into());
                    let delay_label = if testing {
                        SharedString::from("")
                    } else {
                        delay_labels
                            .entry(delay)
                            .or_insert_with(|| proxy_order::delay_label_in(delay, language).into())
                            .clone()
                    };
                    NodeItem {
                        group: group_name.clone(),
                        name: source_name.shared().into(),
                        valid: true,
                        selected: proxy.now.as_str() == name,
                        kind,
                        delay: delay_label,
                        tone: proxy_order::delay_tone(delay),
                        testing,
                        details: proxy_order::node_chain(name, &self.snapshot.proxies).into(),
                    }
                };
                for pair in indices[start..(start + PAGE_SIZE).min(count)].chunks(2) {
                    pairs.push(NodePair {
                        left: node(pair[0]),
                        right: pair
                            .get(1)
                            .map_or_else(NodeItem::default, |index| node(*index)),
                    });
                }
            }
            let (display_title, _) = self.proxy_group_meta(group, language);
            let switch_policy_available =
                matches!(proxy.kind.as_str(), "URLTest" | "Auto" | "Fallback");
            let group_override = switch_policy_available
                .then(|| {
                    self.settings
                        .group_auto_switch_policies
                        .get(group.as_str())
                        .copied()
                })
                .flatten();
            let switch_policy = group_override
                .map_or("", peko_client_core::config::AutoSwitchPolicy::as_str)
                .into();
            let switch_policy_label = if switch_policy_available {
                group_override
                    .map_or_else(
                        || {
                            peko_client_core::config::AutoSwitchPolicy::inherit_short_label(
                                language,
                            )
                        },
                        |policy| policy.short_label(language),
                    )
                    .into()
            } else {
                SharedString::default()
            };
            rows.push((
                GroupItem {
                    id: group_name.clone(),
                    title: display_title.map_or(group_name, Into::into),
                    current: proxy.now.shared().into(),
                    detail: messages::proxy_group_detail(language, proxy.all.len(), &proxy.kind)
                        .into(),
                    expanded,
                    testing: self.testing_groups.contains_key(group.as_str()),
                    health_available: matches!(proxy.kind.as_str(), "LoadBalance" | "Auto"),
                    auto_managed: proxy.kind != "Selector",
                    active_route: active_chain.iter().any(|name| *name == group.as_str()),
                    switch_policy_available,
                    switch_policy,
                    switch_policy_label,
                    page: if expanded {
                        messages::proxy_group_page(
                            language,
                            count,
                            (start + PAGE_SIZE).min(count),
                            if count == 0 { 0 } else { start + 1 },
                        )
                    } else {
                        String::new()
                    }
                    .into(),
                    previous: start > 0,
                    next: start + PAGE_SIZE < count,
                    nodes: ModelRc::default(),
                },
                pairs,
            ));
        }
        (total, rows)
    }

    pub(super) fn connection_rows(&self) -> (usize, Vec<ConnectionItem>) {
        let mut cached = self.connection_order.borrow_mut();
        let indices = cached.get_or_insert_with(|| {
            let query = self.query.to_lowercase();
            let recording = self.page == Page::Connections && self.connection_diagnostics.recording;
            let connections = &self.snapshot.connections.connections;
            let mut indices: Vec<_> = connections
                .iter()
                .enumerate()
                .filter_map(|(index, connection)| {
                    let matches = if recording {
                        query.split_whitespace().all(|word| {
                            connection::matches_query(connection, word)
                                || contains_query(&connection.metadata.process, word)
                                || contains_query(connection.metadata.network.as_str(), word)
                        })
                    } else {
                        connection::matches_query(connection, &query)
                    };
                    matches.then_some(index)
                })
                .collect();
            if self.connection_sort.field.is_some() {
                indices.sort_unstable_by(|a, b| {
                    self.connection_sort
                        .compare(&connections[*a], &connections[*b])
                });
            }
            indices
        });
        let offset = self.list_offset.min(last_page_offset(indices.len()));
        let rows = indices
            .iter()
            .skip(offset)
            .take(PAGE_SIZE)
            .map(|index| {
                let connection = &self.snapshot.connections.connections[*index];
                let rate = |value: Option<u64>| {
                    value.map_or_else(|| "—".into(), |value| format!("{}/s", bytes(value)))
                };
                ConnectionItem {
                    id: connection.id.as_ref().into(),
                    host: format!(
                        "{}:{}",
                        connection::name(connection),
                        connection.metadata.destination_port
                    )
                    .into(),
                    detail: format!(
                        "{} · {}",
                        connection.metadata.network,
                        format::date_text(&connection.start)
                    )
                    .into(),
                    rule: format!("{} {}", connection.rule, connection.rule_payload)
                        .trim()
                        .into(),
                    route: connection
                        .chains
                        .iter()
                        .rev()
                        .map(|name| name.as_str())
                        .collect::<Vec<_>>()
                        .join(" → ")
                        .into(),
                    up: rate(connection.rates.map(|rate| rate.upload)).into(),
                    down: rate(connection.rates.map(|rate| rate.download)).into(),
                    upload: bytes(connection.upload).into(),
                    download: bytes(connection.download).into(),
                    process: connection.metadata.process.shared().into(),
                }
            })
            .collect();
        (indices.len(), rows)
    }

    fn pager(&self, data: &UiData, total: usize, step: usize) {
        let offset = self.list_offset.min(total.saturating_sub(1) / step * step);
        data.set_page_offset(offset as i32);
        data.set_previous(offset > 0);
        data.set_next(offset + step < total);
        data.set_page_status(
            messages::page_range(
                self.presentation_language,
                (offset + step).min(total),
                if total == 0 { 0 } else { offset + 1 },
                total,
            )
            .into(),
        );
    }

    fn present_connection_records(&self, data: &UiData) {
        use request_diagnostics::Contents;

        let state = &self.connection_diagnostics;
        let language = self.presentation_language;
        data.set_connection_view(state.view as i32);
        data.set_connection_recording(state.recording);
        data.set_connection_recording_unconfirmed(state.unconfirmed);
        data.set_connection_recording_view(state.recording_view.to_string().into());
        data.set_connection_diagnostics_available(self.can_read_connection_records());
        data.set_connection_filter(state.filter.as_str().into());
        data.set_connection_records_status(match state.contents {
            Contents::Loading => 1,
            Contents::Unavailable => 2,
            Contents::Failed => 3,
            _ => 0,
        });
        let mut records = Vec::new();
        let mut dns = Vec::new();
        if let Contents::Dns(items) = &state.contents {
            self.pager(data, items.len(), PAGE_SIZE);
            let unknown = messages::connection_diagnostic_unknown(language);
            dns = items
                .iter()
                .skip(data.get_page_offset() as usize)
                .take(PAGE_SIZE)
                .map(|item| {
                    let answers = item
                        .ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    DnsCacheItem {
                        host: item.name.as_str().into(),
                        answers: if answers.is_empty() {
                            unknown
                        } else {
                            &answers
                        }
                        .into(),
                        server: item
                            .from_server
                            .as_deref()
                            .filter(|item| !item.is_empty())
                            .unwrap_or(unknown)
                            .into(),
                        ttl: format!("{} s", item.ttl).into(),
                    }
                })
                .collect();
        } else if !self.live_connection_view() {
            let query = state.query().to_lowercase();
            let filtered: Vec<_> = state
                .history()
                .iter()
                .filter(|record| state.show_record(record, &query))
                .collect();
            self.pager(data, filtered.len(), PAGE_SIZE);
            records = filtered
                .into_iter()
                .skip(data.get_page_offset() as usize)
                .take(PAGE_SIZE)
                .map(|record| connection_record_item(record, language))
                .collect();
        }
        data.set_connection_records(model(data.get_connection_records(), records));
        data.set_dns_cache_items(model(data.get_dns_cache_items(), dns));
    }

    pub(super) fn present(&self, data: &UiData, models: &mut ViewModels) {
        let language = self.presentation_language;
        macro_rules! set {
            ($get:ident, $put:ident, $value:expr) => {{
                let value = $value;
                if data.$get() != value {
                    data.$put(value);
                }
            }};
        }
        macro_rules! text {
            ($get:ident, $put:ident, $value:expr) => {{
                let source = $value;
                let value: &str = source.as_ref();
                if data.$get().as_str() != value {
                    data.$put(value.into());
                }
            }};
        }
        text!(get_version, set_version, peko::VERSION);
        text!(get_core_version, set_core_version, peko::MEOW_VERSION);
        let (copy_revision, written) = self.copy_result.unwrap_or((0, true));
        set!(get_copy_failed, set_copy_failed, !written);
        set!(get_copy_revision, set_copy_revision, copy_revision);
        set!(get_page, set_page, self.page as i32);
        set!(get_ready, set_ready, self.engine.is_some());
        set!(
            get_backup_available,
            set_backup_available,
            self.backup_available()
        );
        set!(get_backup_busy, set_backup_busy, self.backup_busy);
        text!(get_backup_action, set_backup_action, self.backup_action);
        set!(
            get_backup_portable,
            set_backup_portable,
            self.backup_scope == RestoreScope::PortableSettingsAndProfiles
        );
        text!(
            get_backup_remote_service,
            set_backup_remote_service,
            self.backup_receipt
                .as_ref()
                .map_or("", |receipt| receipt.service)
        );
        text!(
            get_backup_remote_id,
            set_backup_remote_id,
            self.backup_receipt
                .as_ref()
                .map_or("", |receipt| receipt.object_id.as_str())
        );
        text!(
            get_backup_webdav_url,
            set_backup_webdav_url,
            &self.backup_webdav_url_input
        );
        set!(
            get_browser_ext_busy,
            set_browser_ext_busy,
            self.browser_extension.busy
        );
        set!(
            get_browser_ext_installed,
            set_browser_ext_installed,
            self.browser_extension.installed
        );
        set!(
            get_browser_ext_guide_open,
            set_browser_ext_guide_open,
            self.browser_extension.guide_open
        );
        text!(
            get_browser_ext_repo_url,
            set_browser_ext_repo_url,
            &self.browser_extension.repo_url
        );
        text!(
            get_browser_ext_feedback,
            set_browser_ext_feedback,
            &self.browser_extension.feedback
        );
        set!(
            get_browser_ext_error,
            set_browser_ext_error,
            self.browser_extension.feedback_error
        );
        set!(get_running, set_running, self.snapshot.running);
        set!(get_core_starting, set_core_starting, self.core_starting());
        set!(
            get_core_reloading,
            set_core_reloading,
            self.core_reloading()
        );
        text!(
            get_network_alert,
            set_network_alert,
            self.network_watch.notice_in(Some(&self.settings), language)
        );
        self.present_protection(data);
        set!(get_working, set_working, self.working);
        text!(get_working_action, set_working_action, &self.working_action);
        set!(
            get_subscription_busy,
            set_subscription_busy,
            self.subscription_busy
        );
        text!(
            get_subscription_updating_id,
            set_subscription_updating_id,
            self.subscription_updating_id.as_deref().unwrap_or("")
        );
        set!(get_geo_updating, set_geo_updating, self.geo_updating);
        set!(get_exiting, set_exiting, self.exiting);
        set!(get_dark, set_dark, self.dark);
        set!(get_accent, set_accent, self.settings.accent_color as i32);
        let style = peko_client_core::config::appearance::Appearance::current(
            &self.settings,
            self.installation_root.as_deref(),
        );
        set!(
            get_theme_pack_revision,
            set_theme_pack_revision,
            style.visible_pack_revision(self.theme_pack_revision)
        );
        set!(
            get_theme_pack_enabled,
            set_theme_pack_enabled,
            !self.settings.theme_pack_disabled
        );
        set!(
            get_hide_seasonal_greeting,
            set_hide_seasonal_greeting,
            self.settings.hide_seasonal_greeting || self.seasonal_greeting_seen
        );
        set!(get_seasonal, set_seasonal, style.christmas);
        set!(get_seasonal_unlocked, set_seasonal_unlocked, style.unlocked);
        set!(
            get_seasonal_choice,
            set_seasonal_choice,
            self.settings.appearance_style.index()
        );
        set!(
            get_appearance,
            set_appearance,
            match self.appearance_mode() {
                ThemeMode::Dark => 0,
                ThemeMode::Light => 1,
                ThemeMode::System => 2,
            }
        );
        set!(
            get_text_scale,
            set_text_scale,
            i32::from(self.settings.text_scale)
        );
        set!(get_autostart, set_autostart, self.autostart);
        set!(get_tray_speed, set_tray_speed, self.settings.tray_speed);
        set!(
            get_tray_speed_supported,
            set_tray_speed_supported,
            !cfg!(windows)
        );
        text!(get_language, set_language, self.settings.language.tag());
        set!(
            get_core_log_level_options,
            set_core_log_level_options,
            strings(
                data.get_core_log_level_options(),
                peko_client_core::config::LogLevel::ALL
                    .iter()
                    .map(|level| level.label(language).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        text!(
            get_core_log_level,
            set_core_log_level,
            self.settings.log_level.label(language)
        );
        text!(
            get_core_log_level_hint,
            set_core_log_level_hint,
            self.settings.log_level.description(language)
        );
        set!(
            get_update_prereleases,
            set_update_prereleases,
            self.settings.update_prereleases
        );
        set!(
            get_dns_override,
            set_dns_override,
            self.settings.dns_override
        );
        set!(get_fake_ip, set_fake_ip, self.settings.fake_ip_enabled());
        set!(get_fake_ip_editor, set_fake_ip_editor, self.fake_ip_editor);
        set!(
            get_fake_ip_exclusions,
            set_fake_ip_exclusions,
            model(
                data.get_fake_ip_exclusions(),
                if self.visible && self.page == Page::Settings && self.fake_ip_editor {
                    self.settings
                        .fake_ip_exclusion_entries()
                        .into_iter()
                        .map(|entry| FakeIpExclusionItem {
                            domain: entry.domain.into(),
                            source: match (entry.custom, entry.dns_override) {
                                (true, true) => messages::fake_ip_source_custom_and_dns(language),
                                (true, false) => messages::fake_ip_source_custom(language),
                                _ => messages::fake_ip_source_dns(language),
                            }
                            .into(),
                        })
                        .collect()
                } else {
                    Vec::new()
                }
            )
        );
        set!(
            get_fake_ip_removed_defaults,
            set_fake_ip_removed_defaults,
            self.settings.fake_ip_disabled_defaults.len() as i32
        );
        set!(
            get_fake_ip_filter_preset_options,
            set_fake_ip_filter_preset_options,
            strings(
                data.get_fake_ip_filter_preset_options(),
                peko_client_core::config::FakeIpFilterPreset::ALL
                    .iter()
                    .map(|preset| preset.label(language).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        text!(
            get_fake_ip_filter_preset,
            set_fake_ip_filter_preset,
            self.settings.fake_ip_filter_preset.label(language)
        );
        set!(get_ipv6, set_ipv6, self.settings.ipv6);
        set!(get_udp, set_udp, self.settings.udp);
        set!(
            get_auto_switch_policy_options,
            set_auto_switch_policy_options,
            strings(
                data.get_auto_switch_policy_options(),
                peko_client_core::config::AutoSwitchPolicy::ALL
                    .iter()
                    .map(|policy| policy.label(language).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        text!(
            get_auto_switch_policy,
            set_auto_switch_policy,
            self.settings.auto_switch_policy.label(language)
        );
        text!(
            get_auto_switch_policy_hint,
            set_auto_switch_policy_hint,
            self.settings.auto_switch_policy.description(language)
        );
        set!(
            get_group_auto_switch_policy_ids,
            set_group_auto_switch_policy_ids,
            strings(
                data.get_group_auto_switch_policy_ids(),
                std::iter::once(String::new())
                    .chain(
                        peko_client_core::config::AutoSwitchPolicy::ALL
                            .iter()
                            .map(|policy| policy.as_str().to_owned()),
                    )
                    .collect::<Vec<_>>()
            )
        );
        set!(
            get_group_auto_switch_policy_options,
            set_group_auto_switch_policy_options,
            strings(
                data.get_group_auto_switch_policy_options(),
                std::iter::once(
                    peko_client_core::config::AutoSwitchPolicy::inherit_option_label(
                        self.settings.auto_switch_policy,
                        language,
                    ),
                )
                .chain(
                    peko_client_core::config::AutoSwitchPolicy::ALL
                        .iter()
                        .map(|policy| policy.label(language).to_owned()),
                )
                .collect::<Vec<_>>()
            )
        );
        set!(
            get_same_ip_merge,
            set_same_ip_merge,
            self.settings.merge_same_ip_protocols
        );
        set!(
            get_same_ip_merge_domains,
            set_same_ip_merge_domains,
            self.settings.merge_same_ip_match_domains
        );
        set!(
            get_same_ip_merge_editor,
            set_same_ip_merge_editor,
            self.same_ip_merge_editor
        );
        let same_ip_top = self
            .settings
            .merge_same_ip_protocol_priority
            .iter()
            .take(4)
            .map(|entry| same_ip_merge::protocol_display_label(entry).into_owned())
            .collect::<Vec<_>>()
            .join(" > ");
        let same_ip_summary = if same_ip_merge::is_recommended_protocol_priority(
            &self.settings.merge_same_ip_protocol_priority,
        ) {
            messages::same_ip_summary_recommended(language, &same_ip_top)
        } else {
            messages::same_ip_summary_custom(language, &same_ip_top)
        };
        text!(
            get_same_ip_merge_summary,
            set_same_ip_merge_summary,
            same_ip_summary
        );
        set!(
            get_same_ip_priority_dirty,
            set_same_ip_priority_dirty,
            self.same_ip_priority_draft != self.settings.merge_same_ip_protocol_priority
        );
        set!(
            get_same_ip_priority_recommended,
            set_same_ip_priority_recommended,
            same_ip_merge::is_recommended_protocol_priority(&self.same_ip_priority_draft)
        );
        set!(
            get_same_ip_preview_busy,
            set_same_ip_preview_busy,
            self.same_ip_preview_busy
        );
        let preview_visible =
            self.visible && self.page == Page::Settings && self.same_ip_merge_editor;
        let preview_status = if !self.same_ip_merge_editor {
            String::new()
        } else if self.settings.active_profile.is_none() {
            messages::same_ip_preview_no_profile(language).to_owned()
        } else if let Some(preview) = &self.same_ip_preview {
            if preview.builtin {
                messages::same_ip_preview_builtin(language).to_owned()
            } else if preview.merged_group_count == 0 {
                messages::same_ip_preview_none(language, preview.total_nodes)
            } else {
                messages::same_ip_preview_summary(
                    language,
                    preview.resulting_nodes,
                    preview.total_nodes,
                    preview.merged_group_count,
                )
            }
        } else {
            String::new()
        };
        text!(
            get_same_ip_preview_status,
            set_same_ip_preview_status,
            preview_status
        );
        text!(
            get_same_ip_preview_error,
            set_same_ip_preview_error,
            if self.same_ip_merge_editor {
                self.same_ip_preview_error.as_str()
            } else {
                ""
            }
        );
        set!(
            get_same_ip_protocol_priority,
            set_same_ip_protocol_priority,
            model(
                data.get_same_ip_protocol_priority(),
                if preview_visible {
                    self.same_ip_priority_draft
                        .iter()
                        .enumerate()
                        .map(|(index, key)| SameIpProtocolItem {
                            key: key.as_str().into(),
                            label: same_ip_merge::protocol_display_label(key).as_ref().into(),
                            rank: (index + 1) as i32,
                        })
                        .collect()
                } else {
                    Vec::new()
                }
            )
        );
        set!(
            get_same_ip_preview_rows,
            set_same_ip_preview_rows,
            model(
                data.get_same_ip_preview_rows(),
                if preview_visible {
                    self.same_ip_preview
                        .as_ref()
                        .map(|preview| {
                            preview
                                .groups
                                .iter()
                                .map(|group| {
                                    let removed_joined = group
                                        .removed
                                        .iter()
                                        .map(|node| format!("{} ({})", node.name, node.detail))
                                        .collect::<Vec<_>>()
                                        .join(" · ");
                                    SameIpMergePreviewItem {
                                        address: group.address.as_str().into(),
                                        kept: messages::same_ip_preview_kept(
                                            language,
                                            &group.kept.detail,
                                            &group.kept.name,
                                        )
                                        .into(),
                                        removed: messages::same_ip_preview_removed(
                                            language,
                                            &removed_joined,
                                        )
                                        .into(),
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            )
        );
        set!(
            get_protected,
            set_protected,
            self.settings.claude_protection.is_some()
        );
        set!(get_ports_dirty, set_ports_dirty, self.ports_dirty());
        set!(get_retry_core, set_retry_core, self.ready_to_retry());
        set!(get_notice_error, set_notice_error, self.error);
        set!(
            get_notice_recover_network,
            set_notice_recover_network,
            self.notice_network_recovery
        );
        set!(
            get_notice_update_actions,
            set_notice_update_actions,
            self.notice_update_actions
        );
        set!(
            get_notice_critical,
            set_notice_critical,
            self.notice_critical
        );
        text!(
            get_notice_reauth_profile,
            set_notice_reauth_profile,
            self.notice_reauth_profile.as_deref().unwrap_or("")
        );
        set!(get_diagnosing, set_diagnosing, self.diagnosing);
        set!(
            get_notice_revision,
            set_notice_revision,
            self.notice_revision as i32
        );
        set!(
            get_notification_busy,
            set_notification_busy,
            self.notification_busy || self.notification_checking || !self.notification_prepared
        );
        set!(
            get_notice_elapsed,
            set_notice_elapsed,
            self.notice_started
                .map_or(0.0, |started| started.elapsed().as_secs_f32())
        );
        text!(get_notice, set_notice, self.display_notice());
        text!(
            get_query,
            set_query,
            if self.page == Page::Connections && !self.live_connection_view() {
                self.connection_diagnostics.query()
            } else {
                &self.query
            }
        );
        let active_profile = self
            .profiles
            .iter()
            .find(|profile| self.settings.active_profile.as_deref() == Some(&profile.id));
        text!(
            get_profile,
            set_profile,
            active_profile.map_or(messages::subscription_not_selected(language), |profile| {
                profile.display_name(language)
            })
        );
        text!(
            get_node,
            set_node,
            self.snapshot.active_node.as_deref().unwrap_or("")
        );
        set!(
            get_mode,
            set_mode,
            match self.snapshot.mode.as_str() {
                "global" => 1,
                "direct" => 2,
                _ => 0,
            }
        );
        let proxy_selection = if self.snapshot.running {
            self.snapshot.proxy_selection()
        } else {
            self.settings.proxy_selection()
        };
        set!(
            get_proxy_mode,
            set_proxy_mode,
            match proxy_selection.legacy_mode() {
                ProxyMode::System => 0,
                ProxyMode::Tun => 1,
                ProxyMode::Off => 2,
                ProxyMode::Pac => 3,
            }
        );
        set!(
            get_proxy_system,
            set_proxy_system,
            proxy_selection.system_proxy
        );
        set!(get_proxy_tun, set_proxy_tun, proxy_selection.tun);
        set!(get_proxy_pac, set_proxy_pac, proxy_selection.pac);
        text!(
            get_download_rate,
            set_download_rate,
            format!("{}/s", bytes(self.snapshot.download_rate))
        );
        text!(
            get_upload_rate,
            set_upload_rate,
            format!("{}/s", bytes(self.snapshot.upload_rate))
        );
        text!(
            get_connection_count,
            set_connection_count,
            self.snapshot.connection_count.to_string()
        );
        text!(
            get_upload_total,
            set_upload_total,
            bytes(self.snapshot.connections.upload_total)
        );
        text!(
            get_download_total,
            set_download_total,
            bytes(self.snapshot.connections.download_total)
        );
        let (home_node_delay, home_node_delay_tone, home_node_route) =
            self.home_node_summary(language);
        text!(get_home_node_delay, set_home_node_delay, home_node_delay);
        set!(
            get_home_node_delay_tone,
            set_home_node_delay_tone,
            home_node_delay_tone
        );
        text!(get_home_node_route, set_home_node_route, home_node_route);
        let (home_profile_usage, home_profile_detail, home_profile_updated, home_profile_interval) =
            home_profile_summary(
                active_profile,
                self.settings.subscription_update_interval_minutes,
                language,
            );
        text!(
            get_home_profile_usage,
            set_home_profile_usage,
            home_profile_usage
        );
        text!(
            get_home_profile_detail,
            set_home_profile_detail,
            home_profile_detail
        );
        text!(
            get_home_profile_updated,
            set_home_profile_updated,
            home_profile_updated
        );
        set!(
            get_home_profile_update_interval,
            set_home_profile_update_interval,
            home_profile_interval
        );
        text!(get_profile_name, set_profile_name, &self.profile_name);
        text!(get_profile_source, set_profile_source, &self.profile_source);
        data.set_import_age_key_reset(self.import_age_key_reset);
        text!(get_test_url, set_test_url, &self.test_url);
        set!(get_probing, set_probing, self.probing);
        set!(get_network_tool, set_network_tool, self.network_tool);
        let pac = &self.pac_settings;
        let status = pac.status.as_ref();
        set!(get_pac_open, set_pac_open, pac.open);
        set!(get_pac_loaded, set_pac_loaded, status.is_some());
        set!(get_pac_busy, set_pac_busy, pac.busy);
        text!(get_pac_action, set_pac_action, pac.action);
        set!(
            get_pac_mutable,
            set_pac_mutable,
            self.settings.claude_protection.is_none() && self.claude.protection_pending.is_none()
        );
        set!(get_pac_subscription, set_pac_subscription, pac.subscription);
        set!(get_pac_auto_update, set_pac_auto_update, pac.auto_update);
        set!(
            get_pac_can_refresh,
            set_pac_can_refresh,
            status.is_some_and(|status| matches!(
                status.source,
                peko::engine::PacSource::Subscription { .. }
            ))
        );
        text!(get_pac_url, set_pac_url, &pac.url);
        text!(get_pac_preset, set_pac_preset, pac.preset_key());
        text!(get_pac_target, set_pac_target, &pac.target);
        text!(get_pac_error, set_pac_error, pac.error_in(language));
        let preview = pac
            .preview
            .as_ref()
            .map(|preview| {
                let decision = match preview.decision {
                    peko_client_core::pac_rules::Decision::Direct => {
                        crate::messages::pac_preview_direct(language)
                    }
                    peko_client_core::pac_rules::Decision::Proxy => {
                        crate::messages::pac_preview_proxy(language)
                    }
                };
                match &preview.revision {
                    Some(revision) => format!("{decision} · {revision}"),
                    None => format!(
                        "{decision} · {}",
                        crate::messages::pac_builtin_label(language)
                    ),
                }
            })
            .unwrap_or_default();
        text!(get_pac_result, set_pac_result, preview);
        let source = status
            .map(|status| match &status.source {
                peko::engine::PacSource::Builtin => {
                    crate::messages::pac_builtin_label(language).into()
                }
                peko::engine::PacSource::Subscription { url, auto_update } => {
                    let auto = if *auto_update {
                        crate::messages::pac_auto_update_enabled(language)
                    } else {
                        crate::messages::pac_auto_update_disabled(language)
                    };
                    format!("{url} · {auto}")
                }
            })
            .unwrap_or_default();
        text!(get_pac_source, set_pac_source, source);
        text!(
            get_pac_effective,
            set_pac_effective,
            status.map_or("", |status| status.effective.label(language))
        );
        text!(
            get_pac_revision,
            set_pac_revision,
            status
                .and_then(|status| status.revision.as_deref())
                .unwrap_or("")
        );
        let counts = status
            .filter(|status| {
                matches!(
                    status.effective,
                    peko::engine::PacEffective::Cached | peko::engine::PacEffective::Active
                )
            })
            .map(|status| messages::pac_rule_counts(language, status.exceptions, status.rules))
            .unwrap_or_default();
        text!(get_pac_counts, set_pac_counts, counts);
        let success = status
            .and_then(|status| status.last_success_unix)
            .and_then(|seconds| i64::try_from(seconds).ok())
            .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
            .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_default();
        text!(get_pac_last_success, set_pac_last_success, success);
        let last_error = status
            .and_then(|status| status.last_error.as_deref())
            .unwrap_or("");
        text!(
            get_pac_last_error,
            set_pac_last_error,
            peko::engine::localize_pac_error(last_error, language)
        );
        text!(get_mixed_port, set_mixed_port, &self.mixed_port);
        text!(get_window_width, set_window_width, &self.window_width);
        text!(get_window_height, set_window_height, &self.window_height);
        text!(get_interval, set_interval, &self.interval_input);
        text!(
            get_subscription_interval,
            set_subscription_interval,
            &self.subscription_interval_input
        );
        text!(
            get_update_interval,
            set_update_interval,
            &self.update_interval_input
        );
        text!(get_geo_interval, set_geo_interval, &self.geo_interval_input);
        text!(get_pac_interval, set_pac_interval, &self.pac_interval_input);
        text!(get_fake_ip_input, set_fake_ip_input, &self.fake_ip_input);
        text!(
            get_fake_ip_error,
            set_fake_ip_error,
            notice::localize_notice(&self.fake_ip_error, true, language)
        );
        text!(
            get_geo_status,
            set_geo_status,
            peko_client_core::geodata::localize_status(&self.geo_status, language)
        );
        set!(
            get_subscription_group_conflict_options,
            set_subscription_group_conflict_options,
            strings(
                data.get_subscription_group_conflict_options(),
                peko_client_core::config::SubscriptionGroupConflictPolicy::ALL
                    .iter()
                    .map(|policy| policy.label(language).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        text!(
            get_subscription_group_conflict,
            set_subscription_group_conflict,
            self.settings
                .subscription_group_conflict_policy
                .label(language)
        );
        set!(
            get_geo_source_options,
            set_geo_source_options,
            strings(
                data.get_geo_source_options(),
                peko_client_core::geodata::GeoSource::ALL
                    .iter()
                    .map(|source| source.label(language).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        text!(
            get_geo_source,
            set_geo_source,
            self.settings.geo_source.label(language)
        );
        set!(get_node_sort, set_node_sort, self.node_sort.index() as i32);
        text!(
            get_connection_sort,
            set_connection_sort,
            match self.connection_sort.field {
                Some(ConnectionField::Name) => "name",
                Some(ConnectionField::Rule) => "rule",
                Some(ConnectionField::Chain) => "chain",
                Some(ConnectionField::UploadRate) => "upload-rate",
                Some(ConnectionField::DownloadRate) => "download-rate",
                Some(ConnectionField::UploadTotal) => "upload-total",
                Some(ConnectionField::DownloadTotal) => "download-total",
                Some(ConnectionField::Start) => "start",
                None => "",
            }
        );
        set!(
            get_descending,
            set_descending,
            self.connection_sort.descending
        );
        set!(
            get_update_checking,
            set_update_checking,
            self.updates.checking
        );
        set!(
            get_update_available,
            set_update_available,
            self.updates.available.is_some()
        );
        set!(
            get_update_installable,
            set_update_installable,
            self.updates
                .available
                .as_ref()
                .is_some_and(|update| update.package.is_some())
        );
        set!(get_update_busy, set_update_busy, self.updates.busy());
        set!(
            get_update_downloading,
            set_update_downloading,
            self.updates.progress.is_some() && self.updates.installing.is_none()
        );
        set!(
            get_update_fraction,
            set_update_fraction,
            self.updates
                .progress
                .as_ref()
                .map_or(0.0, |progress| if progress.total == 0 {
                    0.0
                } else {
                    (progress.received as f64 / progress.total as f64).min(1.0) as f32
                })
        );
        let download_status = self.updates.progress.as_ref().map(|progress| {
            let language = self.presentation_language;
            if progress.route.is_empty() {
                messages::download_preparing(language).to_owned()
            } else if progress.received == 0 {
                messages::download_connecting(language, progress.routing_in(language))
            } else {
                messages::download_progress(
                    language,
                    bytes(progress.received),
                    progress.routing_in(language),
                    bytes(progress.bytes_per_second),
                    bytes(progress.total),
                )
            }
        });
        let update_status = self
            .updates
            .failure
            .as_deref()
            .or(self.updates.outcome.as_deref())
            .or(self.updates.install_stage.as_deref())
            .map(|message| notice::localize_update_message(message, language))
            .or_else(|| download_status.as_deref().map(Cow::Borrowed))
            .unwrap_or_else(|| self.updates.status_in(language));
        text!(get_update_status, set_update_status, update_status);
        data.set_network_results(strings(data.get_network_results(), &self.test_results));
        self.present_overview(data);
        if !self.visible {
            models.clear();
            return;
        }
        let query = self.query.to_lowercase();
        if self.page == Page::Proxies {
            self.present_proxy_sub_filter(data);
            let (total, groups) = self.proxy_rows();
            models.set_groups(groups);
            set!(
                get_groups_paginated,
                set_groups_paginated,
                self.settings.proxy_groups_paginated
            );
            self.pager(
                data,
                total,
                if self.settings.proxy_groups_paginated {
                    GROUP_PAGE_SIZE
                } else {
                    total.max(1)
                },
            );
        } else {
            models.set_groups(Vec::new());
        }
        if self.page == Page::Profiles {
            let profiles: Vec<_> = self
                .profiles
                .iter()
                .filter(|profile| {
                    profile.matches_name(profile.display_name(language), &query)
                        || contains_query(&profile.source, &query)
                })
                .collect();
            let step = if self.settings.profiles_paginated {
                PAGE_SIZE
            } else {
                profiles.len().max(1)
            };
            set!(
                get_profiles_paginated,
                set_profiles_paginated,
                self.settings.profiles_paginated
            );
            self.pager(data, profiles.len(), step);
            reconcile(
                &models.profiles,
                profiles
                    .into_iter()
                    .skip(data.get_page_offset() as usize)
                    .take(step)
                    .map(|profile| ProfileItem {
                        id: profile.id.as_str().into(),
                        name: profile.display_name(language).into(),
                        source: profile.source.as_str().into(),
                        active: self.settings.active_profile.as_deref() == Some(&profile.id),
                        local: profile.is_local(),
                        builtin: profile.is_default(),
                        plugin: profile.is_plugin(),
                        plugin_label: profile.plugin_id().unwrap_or_default().into(),
                        detail: profile_detail_summary(profile, language).into(),
                    })
                    .collect(),
            );
        } else {
            reconcile(&models.profiles, Vec::new());
        }
        self.present_connection_records(data);
        if self.page == Page::Home
            || (self.page == Page::Connections && self.live_connection_view())
        {
            let (total, rows) = self.connection_rows();
            if self.page == Page::Connections {
                self.pager(data, total, PAGE_SIZE);
            }
            reconcile(&models.connections, rows);
        } else {
            reconcile(&models.connections, Vec::new());
        }
        if self.page == Page::Rules {
            self.present_rules(data, models, &query);
            self.present_rule_library(data, models);
        } else {
            reconcile(&models.rules, Vec::new());
        }
        data.set_log_level(self.log_level.map_or("全部等级", logs::Level::label).into());
        if self.page == Page::Logs {
            let logs: Vec<_> = self
                .snapshot
                .logs
                .iter()
                .rev()
                .filter_map(|line| {
                    let level = logs::Level::of(line);
                    let message = peko_client_core::runtime::logging::display(line, language);
                    (self.log_level.is_none_or(|selected| selected == level)
                        && (contains_query(line, &query) || contains_query(&message, &query)))
                    .then(|| (line, message.into_owned(), level))
                })
                .collect();
            self.pager(data, logs.len(), PAGE_SIZE);
            reconcile(
                &models.logs,
                logs.into_iter()
                    .skip(data.get_page_offset() as usize)
                    .take(PAGE_SIZE)
                    .map(|(line, message, level)| LogItem {
                        time: "".into(),
                        level: level.label().into(),
                        original: if line.as_ref() == message {
                            "".into()
                        } else {
                            line.as_ref().into()
                        },
                        message: message.into(),
                        tone: level.tone(),
                    })
                    .collect(),
            );
        } else {
            reconcile(&models.logs, Vec::new());
        }
        if self.page == Page::Websites {
            self.present_sites(data, models, &query);
        } else {
            reconcile(&models.categories, Vec::new());
            reconcile(&models.site_results, Vec::new());
        }
        if self.page == Page::Claude {
            self.present_claude(data, models);
        } else {
            reconcile(&models.claude_results, Vec::new());
        }
        self.present_application_rules(data);
        self.present_application_capture(data);
        self.present_doctor(data);
        self.present_traffic(data);
        self.present_plugins(data);
        self.present_dialog(data);
    }

    fn present_rules(&self, data: &UiData, models: &ViewModels, query: &str) {
        let language = self.presentation_language;
        let state = &self.rule_state;
        data.set_rule_dirty(state.dirty());
        data.set_rule_selected(state.selected.is_some());
        data.set_rule_custom(state.selected_custom().is_some());
        data.set_rule_source(state.filter.to_string().into());
        data.set_rule_warning(state.warning_text(language).into());
        data.set_rule_detail(
            state
                .selected_index()
                .map_or("".into(), |index| state.rows[index].raw.as_ref().into()),
        );
        data.set_rule_profiles(model(
            data.get_rule_profiles(),
            self.profiles
                .iter()
                .map(|profile| Choice {
                    id: profile.id.as_str().into(),
                    label: profile.display_name(language).into(),
                })
                .collect(),
        ));
        data.set_rule_profile_options(strings(
            data.get_rule_profile_options(),
            self.profiles
                .iter()
                .map(|profile| profile.display_name(language)),
        ));
        let selected_profile = self.profiles.iter().find(|profile| {
            state
                .document
                .as_ref()
                .is_some_and(|doc| doc.profile_id == profile.id)
        });
        data.set_rule_profile(
            selected_profile
                .map_or("", |profile| profile.display_name(language))
                .into(),
        );
        data.set_rule_profile_id(selected_profile.map_or("", |profile| &profile.id).into());
        data.set_rule_types(strings(
            data.get_rule_types(),
            if state.document.as_ref().is_some_and(|doc| !doc.builtin) {
                rules_view::TYPES.as_slice()
            } else {
                &[]
            },
        ));
        let document = state.document.as_deref();
        data.set_rule_policies(strings(
            data.get_rule_policies(),
            document.map_or(&[][..], |doc| doc.policies.as_slice()),
        ));
        let shortcuts: [_; peko_client_core::config::SUBSCRIPTION_RULES.len()] = [
            messages::shortcut_block_ads(language),
            messages::shortcut_private_domains(language),
            messages::shortcut_private_ips(language),
            messages::shortcut_china_domains(language),
            messages::shortcut_china_ips(language),
        ];
        data.set_shortcuts(strings(
            data.get_shortcuts(),
            shortcuts.into_iter().enumerate().map(|(index, label)| {
                if document.is_some_and(|doc| doc.included[index]) {
                    messages::shortcut_already_in_subscription(language, label)
                } else {
                    label.into()
                }
            }),
        ));
        data.set_shortcut_available(model(
            data.get_shortcut_available(),
            (0..shortcuts.len())
                .map(|index| document.is_some_and(|doc| !doc.builtin && !doc.included[index]))
                .collect(),
        ));
        data.set_shortcut_values(model(
            data.get_shortcut_values(),
            (0..shortcuts.len())
                .map(|index| {
                    document.is_some_and(|doc| doc.included[index] || state.draft.enabled[index])
                })
                .collect(),
        ));
        let rows: Vec<_> = state
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| state.filter.matches(row.source) && contains_query(&row.raw, query))
            .collect();
        self.pager(data, rows.len(), PAGE_SIZE);
        reconcile(
            &models.rules,
            rows.into_iter()
                .skip(data.get_page_offset() as usize)
                .take(PAGE_SIZE)
                .map(|(index, row)| {
                    let parts = rule_manager::parts(&row.raw).ok();
                    RuleItem {
                        id: row.id.as_str().into(),
                        position: (index + 1).to_string().into(),
                        kind: parts
                            .as_ref()
                            .map_or(messages::rule_complex(language), |parts| parts.kind)
                            .into(),
                        value: parts
                            .as_ref()
                            .map_or(row.raw.as_ref(), |parts| parts.payload)
                            .into(),
                        policy: parts.as_ref().map_or("—", |parts| parts.policy).into(),
                        source: row.source.to_string().into(),
                        selected: state.selected.as_deref() == Some(&row.id),
                        enabled: row.enabled,
                        raw: row.raw.as_ref().into(),
                    }
                })
                .collect(),
        );
    }

    fn present_sites(&self, data: &UiData, models: &ViewModels, query: &str) {
        let language = self.presentation_language;
        let report = ip_report::Report::from_results(&self.site_results);
        let total = report.totals.total();
        let completed = report.totals.completed();
        data.set_site_progress(messages::site_check_progress(language, completed, total).into());
        data.set_site_fraction(if total == 0 {
            0.0
        } else {
            completed as f32 / total as f32
        });
        data.set_sites_busy(self.sites_running());
        data.set_sites_started(self.site_has_run);
        data.set_sites_report(!self.site_show_results);
        data.set_site_category(self.site_category.to_string().into());
        data.set_site_status(self.site_status.to_string().into());
        data.set_site_region(self.site_region.to_string().into());
        data.set_site_category_options(strings(
            data.get_site_category_options(),
            std::iter::once("全部分类")
                .chain(report.categories.iter().map(|category| category.name)),
        ));
        data.set_site_status_options(strings(
            data.get_site_status_options(),
            std::iter::once("全部结果".to_owned())
                .chain(Status::ALL.into_iter().map(|status| status.to_string())),
        ));
        let regions: BTreeSet<_> = self
            .site_results
            .iter()
            .filter_map(|result| ip_report::region(result.as_ref()))
            .collect();
        let region_count = regions.len();
        data.set_site_region_options(strings(
            data.get_site_region_options(),
            ["全部识别地区".to_owned(), "未识别地区".to_owned()]
                .into_iter()
                .chain(
                    regions
                        .into_iter()
                        .map(|code| RegionFilter::Country(code).to_string()),
                ),
        ));
        data.set_site_counts(model(
            data.get_site_counts(),
            Status::ALL
                .into_iter()
                .map(|status| Choice {
                    id: status.to_string().into(),
                    label: format!(
                        "{} {}",
                        status.label_in(language),
                        report.totals.count(status)
                    )
                    .into(),
                })
                .collect(),
        ));
        let exit = self.site_result(0).and_then(|result| result.as_ref().ok());
        let summary = exit.map_or_else(
            || messages::site_check_empty(language).into(),
            |exit| messages::site_exit_summary(language, &exit.summary, region_count),
        );
        data.set_site_summary(summary.into());
        let (country, flag) = peko::flags::label(exit.map_or("", |exit| exit.country.as_str()));
        data.set_site_exit_country(
            match language {
                Language::SimplifiedChinese => country,
                _ => peko_client_core::countries::country_code(country)
                    .and_then(peko_client_core::countries::english_name)
                    .unwrap_or(country),
            }
            .into(),
        );
        data.set_site_exit_flagged(flag.is_some());
        data.set_site_exit_flag(flag.unwrap_or_default().into());
        let categories = report
            .categories
            .into_iter()
            .map(|category| {
                let counts = &category.counts;
                let has_failure =
                    counts.count(Status::Restricted) + counts.count(Status::Failed) > 0;
                CategoryItem {
                    id: category.name.into(),
                    title: category.name.into(),
                    count: counts.total().to_string().into(),
                    detail: counts.summary_in(language).into(),
                    tone: if has_failure { 2 } else { 1 },
                }
            })
            .collect();
        reconcile(&models.categories, categories);
        let indices: Vec<_> = (0..ip_check::services().len())
            .filter(|index| self.site_matches(*index, query))
            .collect();
        self.pager(data, indices.len(), PAGE_SIZE);
        reconcile(
            &models.site_results,
            indices
                .into_iter()
                .skip(data.get_page_offset() as usize)
                .take(PAGE_SIZE)
                .map(|index| {
                    let service = &ip_check::services()[index];
                    let result = self.site_result(index);
                    let status = Status::of(result);
                    let measured = result.and_then(|result| result.as_ref().ok());
                    let country =
                        measured.map_or("", |result| site_result_country(result, language));
                    let flag = measured.and_then(|result| peko::flags::flag_emoji(&result.country));
                    ReportItem {
                        country: String::new().into(),
                        flag: flag.clone().unwrap_or_default().into(),
                        flagged: flag.is_some(),
                        id: service.id.as_str().into(),
                        title: service.name.as_str().into(),
                        value: site_result_value(result, status, language).as_ref().into(),
                        detail: ip_report::list_detail_in(service, result, language).into(),
                        source: country.into(),
                        status_label: status.to_string().into(),
                        tone: tone(status),
                        delay: result
                            .and_then(|result| result.as_ref().ok())
                            .and_then(ip_check::CheckResult::response_millis)
                            .map_or(String::new(), |millis| format!("{millis} ms"))
                            .into(),
                        delay_tone: result
                            .and_then(|result| result.as_ref().ok())
                            .and_then(ip_check::CheckResult::response_millis)
                            .map_or(4, proxy_order::response_tone),
                        block_items: 0,
                    }
                })
                .collect(),
        );
    }

    pub(super) fn protection_health(&self) -> peko_client_core::protection::status::Status {
        if self.claude.protection_pending.is_some() {
            peko_client_core::protection::status::Status::observe(true, true, false, false, None)
        } else if self.settings.claude_protection.is_none() {
            Default::default()
        } else if !self.snapshot.running {
            peko_client_core::protection::status::Status::observe(true, false, false, false, None)
        } else {
            let mut status = self.snapshot.protection_status.clone();
            if status.state == peko_client_core::protection::status::State::Off {
                status = peko_client_core::protection::status::Status::observe(
                    true, false, true, true, None,
                );
            }
            status
        }
    }

    fn present_protection(&self, data: &UiData) {
        data.set_global_override_enabled(self.settings.global_override_enabled);
        data.set_protection_pending(self.claude.protection_pending.is_some());
        let health = self.protection_health();
        data.set_protection_health(health.state as i32);
        data.set_protection_message(
            peko_client_core::error_message::localize(&health.message, self.presentation_language)
                .as_ref()
                .into(),
        );
    }

    fn present_claude(&self, data: &UiData, models: &ViewModels) {
        let language = self.presentation_language;
        let entries = self.claude.entries();
        let counts = self.claude.counts(&entries);
        data.set_claude_normal(counts[0].to_string().into());
        data.set_claude_risk(counts[1].to_string().into());
        data.set_claude_clues(counts[2].to_string().into());
        data.set_browser_session(self.claude.session.is_some());
        data.set_claude_busy(self.claude.busy());
        data.set_claude_status(self.claude.status.display(language).as_ref().into());
        data.set_claude_error(self.claude.error);
        data.set_claude_guard(self.claude.guard_status_in(language).into());
        data.set_protection_status(
            match self.claude.protection_pending {
                Some(true) => messages::claude_protection_enabling(language),
                Some(false) => messages::claude_protection_disabling(language),
                None => "",
            }
            .into(),
        );
        data.set_protection_node(
            self.settings
                .claude_protection
                .as_ref()
                .map_or("", |protection| protection.node.as_str())
                .into(),
        );
        data.set_claude_progress(
            (usize::from(!self.claude.local_busy)
                + usize::from(!self.claude.network_busy)
                + usize::from(!self.claude.audit_busy)
                + usize::from(!self.claude.browser_busy && !self.claude.session_starting))
                as f32
                / 4.0,
        );
        data.set_claude_audit(
            self.claude
                .audit
                .as_ref()
                .map_or(String::new(), |audit| {
                    let missing = if audit.missing_projects > 0 {
                        messages::claude_audit_missing(language, audit.missing_projects)
                    } else {
                        String::new()
                    };
                    let incomplete = if audit.incomplete {
                        messages::claude_audit_incomplete(language)
                    } else {
                        ""
                    };
                    messages::claude_audit_summary(
                        language,
                        audit.files,
                        incomplete,
                        missing,
                        audit.projects,
                    )
                })
                .into(),
        );
        data.set_claude_filter(self.claude.results_filter.map_or(-1, |index| index as i32));
        let mut entries: Vec<_> = entries
            .into_iter()
            .filter(|entry| {
                self.claude.results_filter.is_none_or(|index| {
                    entry.section() == peko::claude_check::REPORT_SECTIONS[index]
                })
            })
            .collect();
        let summary = self.claude.results_filter.is_none();
        if summary {
            peko::claude_check::order_summary(&mut entries, |entry| {
                let signal = match entry {
                    claude_view::Entry::Signal(_, signal) => Some(*signal),
                    _ => None,
                };
                peko::claude_check::summary_order(
                    signal,
                    self.claude.kind(entry) == claude_view::ResultKind::Risk,
                )
            });
        }
        let page_size = if summary { 6 } else { 20 };
        let page = if summary {
            0
        } else {
            self.claude
                .results_page
                .min(entries.len().saturating_sub(1) / page_size)
        };
        data.set_claude_result_page(page as i32);
        data.set_claude_previous(page > 0);
        data.set_claude_next(!summary && (page + 1) * page_size < entries.len());
        let pages = entries.len().div_ceil(page_size).max(1);
        data.set_claude_result_status(
            messages::claude_result_page(language, entries.len(), page + 1, pages).into(),
        );
        reconcile(&models.claude_results, {
            let rows = entries
                .into_iter()
                .skip(if summary { 0 } else { page * page_size })
                .take(if summary { usize::MAX } else { page_size })
                .map(|entry| {
                    let kind = self.claude.kind(&entry);
                    let tone = match kind {
                        claude_view::ResultKind::Normal => 1,
                        claude_view::ResultKind::Risk => 3,
                        claude_view::ResultKind::Unknown => 2,
                    };
                    let section = entry.section();
                    let signal = match &entry {
                        claude_view::Entry::Signal(_, signal) => Some(*signal),
                        _ => None,
                    };
                    let priority = peko::claude_check::summary_order(
                        signal,
                        kind == claude_view::ResultKind::Risk,
                    );
                    let (title, value) = entry.title_value(language);
                    peko::claude_check::BlockRow {
                        section,
                        title,
                        value,
                        priority,
                        tone,
                        summary_hint: matches!(&entry, claude_view::Entry::Routes(_)),
                        item: (entry, tone),
                    }
                })
                .collect::<Vec<_>>();
            if summary {
                let mut headers = Vec::new();
                let mut items = Vec::new();
                for block in peko::claude_check::report_blocks_in(rows, language) {
                    let total = block.rows.len();
                    headers.push(ReportItem {
                        id: block.section.into(),
                        title: block.section.into(),
                        value: block.overview.into(),
                        detail: block.attention.into(),
                        tone: 0,
                        delay_tone: block.tone,
                        block_items: total as i32,
                        ..Default::default()
                    });
                    items.extend(
                        block
                            .rows
                            .into_iter()
                            .take(12)
                            .map(|(entry, tone)| claude_report_item(entry, tone, language)),
                    );
                }
                headers.extend(items);
                headers
            } else {
                rows.into_iter()
                    .map(|row| claude_report_item(row.item.0, row.item.1, language))
                    .collect()
            }
        });
    }

    fn present_dialog(&self, data: &UiData) {
        let language = self.presentation_language;
        let rules_locked = self.page != Page::Rules
            || self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some();
        data.set_modal_error("".into());
        data.set_modal_copy("".into());
        data.set_connection_selected_id("".into());
        data.set_modal_country("".into());
        data.set_modal_flagged(false);
        data.set_modal_flag(String::new().into());
        data.set_modal_description("".into());
        data.set_modal_accept("".into());
        data.set_modal_danger(false);
        data.set_modal_can_accept(!self.working && !self.exiting);
        data.set_connection_detail_recorded(false);
        if self.connection_detail.is_none() {
            data.set_connection_details(model(data.get_connection_details(), Vec::new()));
        }
        let kind;
        data.set_edit_age_key_reset(self.edit_age_key_reset);
        data.set_clear_age_key(
            self.profile_editor
                .as_ref()
                .is_some_and(|editor| editor.clear_age_key),
        );
        data.set_edit_is_plugin(false);
        data.set_edit_plugin_missing(false);
        data.set_edit_plugin_reauth_mode(false);
        data.set_edit_plugin_reauth_message("".into());
        data.set_edit_plugin_has_session(false);
        data.set_edit_plugin_name("".into());
        if let Some(confirmation) = &self.confirmation {
            kind = 1;
            data.set_modal_title(confirmation.title.as_str().into());
            data.set_modal_description(confirmation.description.as_str().into());
            let wait = confirmation.wait();
            data.set_modal_accept(if wait == 0 {
                confirmation.accept.into()
            } else {
                messages::confirmation_countdown(language, confirmation.accept, wait).into()
            });
            data.set_modal_can_accept(wait == 0 && !self.working && !self.exiting);
            data.set_modal_danger(!matches!(
                &confirmation.pending,
                desktop_view::Pending::NotificationSettings
                    | desktop_view::Pending::InstallUpdate(_)
                    | desktop_view::Pending::OpenReferencingLb(..)
                    | desktop_view::Pending::DoctorPrivilegedFix(_)
            ));
        } else if let Some(editor) = &self.lb_editor {
            kind = 20;
            data.set_modal_title(messages::lb_editor_title(language).into());
            let unlocked = !self.working
                && !self.exiting
                && self.settings.claude_protection.is_none()
                && self.claude.protection_pending.is_none();
            data.set_lb_profile_name(editor.profile_name.as_str().into());
            data.set_lb_busy(editor.busy || editor.saving);
            data.set_lb_editable(unlocked && !editor.saving);
            data.set_lb_groups(model(
                data.get_lb_groups(),
                editor
                    .groups
                    .iter()
                    .map(|g| LbGroupListItem {
                        id: g.id.to_string().into(),
                        name: g.name.as_str().into(),
                        strategy: g.strategy.as_str().into(),
                        summary: String::new().into(),
                        selected: Some(g.id) == editor.selected_id,
                    })
                    .collect(),
            ));
            let selected = editor.selected_group();
            data.set_lb_can_delete_group(selected.is_some());
            data.set_lb_group_name(selected.map_or("", |g| g.name.as_str()).into());
            data.set_lb_strategy(
                selected
                    .map_or("round-robin", |g| g.strategy.as_str())
                    .into(),
            );
            data.set_lb_include(selected.map_or("", |g| g.include_filter.as_str()).into());
            data.set_lb_exclude(selected.map_or("", |g| g.exclude_filter.as_str()).into());
            data.set_lb_probe_url(
                selected
                    .map_or("https://www.gstatic.com/generate_204", |g| {
                        g.health_policy.url.as_str()
                    })
                    .into(),
            );
            data.set_lb_expected_status(
                selected
                    .map_or("204", |g| g.health_policy.expected_status.as_str())
                    .into(),
            );
            data.set_lb_interval(editor.interval_text.as_str().into());
            data.set_lb_timeout(editor.timeout_text.as_str().into());
            data.set_lb_confirm_delay(editor.confirm_delay_text.as_str().into());
            data.set_lb_lazy(selected.is_none_or(|g| g.health_policy.lazy));
            data.set_lb_failover(selected.is_none_or(|g| g.health_policy.dial_failover));

            let source_rows: Vec<LbSourceCheckItem> = self
                .profiles
                .iter()
                .filter(|p| !p.is_default())
                .map(|p| {
                    let is_selected =
                        selected.is_some_and(|g| g.sources.iter().any(|s| s == &p.id));
                    let sp = editor
                        .preview
                        .as_ref()
                        .and_then(|pv| pv.sources.iter().find(|s| s.profile_id == p.id));
                    let (matched, excluded, preview_names, err) = if let Some(sp) = sp {
                        let m = messages::lb_source_matched(
                            language,
                            sp.matched_names.len(),
                            sp.total_leaves,
                        );
                        let ex = if sp.excluded_names.is_empty() {
                            String::new()
                        } else {
                            messages::lb_source_excluded(language, sp.excluded_names.len())
                        };
                        let preview_names = if sp.matched_names.is_empty() {
                            String::new()
                        } else {
                            let sample: Vec<&str> = sp
                                .matched_names
                                .iter()
                                .take(6)
                                .map(String::as_str)
                                .collect();
                            let tail = if sp.matched_names.len() > 6 {
                                format!(" …(+{})", sp.matched_names.len() - 6)
                            } else {
                                String::new()
                            };
                            format!("{}{tail}", sample.join("、"))
                        };
                        (m, ex, preview_names, sp.error.clone().unwrap_or_default())
                    } else {
                        (String::new(), String::new(), String::new(), String::new())
                    };
                    LbSourceCheckItem {
                        id: p.id.as_str().into(),
                        label: p.display_name(language).into(),
                        selected: is_selected,
                        matched: matched.into(),
                        excluded: excluded.into(),
                        preview_names: preview_names.into(),
                        error: err.into(),
                    }
                })
                .collect();
            data.set_lb_sources(model(data.get_lb_sources(), source_rows));

            data.set_lb_attach_groups(model(
                data.get_lb_attach_groups(),
                editor
                    .attach_candidates
                    .iter()
                    .map(|name| Choice {
                        id: name.as_str().into(),
                        label: name.as_str().into(),
                    })
                    .collect(),
            ));
            data.set_lb_attach_selected(model(
                data.get_lb_attach_selected(),
                editor
                    .attach_candidates
                    .iter()
                    .map(|name| selected.is_some_and(|g| g.attach_to_groups.contains(name)))
                    .collect(),
            ));
            let (preview_summary, preview_ok) = if let Some(preview) = &editor.preview {
                if let Some(err) = &preview.error {
                    (err.clone(), false)
                } else {
                    (
                        messages::lb_preview_summary(language, preview.total_matched),
                        true,
                    )
                }
            } else {
                (String::new(), false)
            };
            data.set_lb_preview_summary(preview_summary.into());
            data.set_lb_preview_ok(preview_ok);
            data.set_lb_error(
                peko_client_core::error_message::localize(&editor.error, language)
                    .as_ref()
                    .into(),
            );
            data.set_modal_accept(messages::button_save(language).into());
            data.set_modal_can_accept(unlocked && !editor.saving);
        } else if let Some(viewer) = &self.group_health {
            kind = 21;
            data.set_modal_title(
                if viewer.is_auto {
                    messages::group_health_auto_title(language)
                } else {
                    messages::group_health_lb_title(language)
                }
                .into(),
            );
            data.set_health_group_name(viewer.group.as_str().into());
            data.set_health_busy(viewer.busy);
            match &viewer.snapshot {
                Some(load_balance::GroupHealthSnapshotKind::LoadBalance(snap)) => {
                    present_lb_health(data, snap, language);
                }
                Some(load_balance::GroupHealthSnapshotKind::Auto(proxy)) => {
                    present_auto_health(data, proxy, &self.snapshot.proxies, language);
                }
                None => {
                    data.set_health_group_status("".into());
                    data.set_health_group_tone(4);
                    data.set_health_group_strategy("".into());
                    data.set_health_probe_meta("".into());
                    data.set_health_counts("".into());
                    data.set_health_failover_summary("".into());
                    data.set_health_members(model(data.get_health_members(), Vec::new()));
                }
            }
            data.set_health_error(
                peko_client_core::error_message::localize(&viewer.error, language)
                    .as_ref()
                    .into(),
            );
        } else if let Some(editor) = &self.profile_extension {
            kind = 17;
            data.set_modal_title(messages::subscription_extension_title(language).into());
            let name = self
                .profiles
                .iter()
                .find(|profile| profile.id == editor.profile_id)
                .map_or("", |profile| profile.display_name(language));
            data.set_modal_description(name.into());
            let draft = editor.document.as_ref().map(|document| &document.draft);
            let approved = draft.and_then(|draft| draft.script.as_ref());
            let standard = draft.map(|draft| &draft.standard);
            let unlocked = !self.working
                && !self.exiting
                && self.settings.claude_protection.is_none()
                && self.claude.protection_pending.is_none();
            let editable = unlocked && editor.editable();
            data.set_profile_extension_editable(editable);
            data.set_profile_extension_busy(editor.busy);
            data.set_profile_extension_mode(
                draft
                    .map_or("standard", |draft| profile_extension::mode_key(draft.mode))
                    .into(),
            );
            data.set_profile_extension_include(
                standard
                    .and_then(|standard| standard.include.as_deref())
                    .unwrap_or("")
                    .into(),
            );
            data.set_profile_extension_exclude(
                standard
                    .and_then(|standard| standard.exclude.as_deref())
                    .unwrap_or("")
                    .into(),
            );
            data.set_profile_extension_digest(
                editor
                    .script
                    .as_ref()
                    .map_or("", |draft| draft.content_sha256.as_str())
                    .into(),
            );
            data.set_profile_extension_approved(
                approved
                    .map_or("", |approval| approval.content_sha256.as_str())
                    .into(),
            );
            data.set_profile_extension_approval_key(
                editor
                    .script
                    .as_ref()
                    .filter(|script| approved != Some(&profile_extension::approval(script)))
                    .map(profile_extension::script_approval_key)
                    .unwrap_or_default()
                    .into(),
            );
            let profiles = self
                .profiles
                .iter()
                .filter(|profile| profile.id != editor.profile_id && !profile.is_default());
            data.set_profile_extension_profile_names(strings(
                data.get_profile_extension_profile_names(),
                profiles
                    .clone()
                    .map(|profile| profile.display_name(language)),
            ));
            data.set_profile_extension_profile_ids(strings(
                data.get_profile_extension_profile_ids(),
                profiles.map(|profile| profile.id.as_str()),
            ));
            let sources =
                draft
                    .and_then(|draft| draft.custom.as_ref())
                    .map_or_else(Vec::new, |custom| {
                        custom
                            .providers
                            .iter()
                            .map(|provider| Choice {
                                id: provider.id.to_string().into(),
                                label: provider.label.as_str().into(),
                            })
                            .collect()
                    });
            data.set_profile_extension_sources(model(
                data.get_profile_extension_sources(),
                sources,
            ));
            data.set_profile_extension_preview(editor.preview.is_some());
            data.set_profile_extension_diff(
                editor
                    .preview
                    .as_ref()
                    .map_or_else(String::new, |preview| {
                        profile_extension::summary(preview, language)
                    })
                    .into(),
            );
            data.set_modal_error(
                profile_extension::translated_error(&editor.error, language).into(),
            );
            if editor.document.is_some() {
                data.set_modal_accept(
                    if editor.preview.is_some() {
                        messages::subscription_extension_apply_preview(language)
                    } else {
                        messages::subscription_extension_preview(language)
                    }
                    .into(),
                );
            }
            data.set_modal_can_accept(editable);
        } else if let Some(editor) = &self.profile_editor {
            kind = 2;
            let current = self.profiles.iter().find(|p| p.id == editor.id);
            data.set_edit_id(editor.id.as_str().into());
            data.set_edit_name(editor.name.as_str().into());
            data.set_edit_source(editor.source.as_str().into());
            data.set_edit_local(current.is_some_and(Profile::is_local));
            data.set_edit_active(self.settings.active_profile.as_deref() == Some(&editor.id));
            data.set_edit_detail(
                current
                    .map(|profile| profile_detail_summary(profile, language))
                    .unwrap_or_default()
                    .into(),
            );
            data.set_modal_error(
                peko_client_core::error_message::localize(&editor.error, language)
                    .as_ref()
                    .into(),
            );
            if let Some(form) = &editor.plugin_form {
                data.set_edit_is_plugin(true);
                data.set_edit_plugin_missing(form.missing_plugin);
                data.set_edit_plugin_has_session(form.has_session);
                data.set_edit_plugin_reauth_mode(form.reauth_mode);
                data.set_edit_plugin_reauth_message(form.reauth_message.as_str().into());
                data.set_edit_plugin_name(form.plugin_display_name().into());
                if form.reauth_mode {
                    data.set_modal_title(
                        messages::subscription_plugin_reauth_title(language).into(),
                    );
                    data.set_modal_accept(
                        messages::subscription_plugin_reauth_accept(language).into(),
                    );
                } else {
                    data.set_modal_title(messages::subscription_edit_title(language).into());
                    data.set_modal_accept(messages::button_save(language).into());
                }
                form.present(data, true);
                data.set_modal_can_accept(
                    !self.working
                        && !self.subscription_busy
                        && !self.exiting
                        && form.can_submit(true, &editor.name),
                );
            } else {
                data.set_modal_title(messages::subscription_edit_title(language).into());
                data.set_modal_accept(messages::button_save(language).into());
            }
        } else if self.import_open {
            kind = 3;
            data.set_modal_title(messages::subscription_add_title(language).into());
            data.set_modal_accept(messages::button_import(language).into());
            match self.import_mode {
                import_plugins::ImportMode::Plugin => {
                    data.set_import_mode("plugin".into());
                    self.import_plugin_form.present(data, false);
                    data.set_modal_error(
                        peko_client_core::error_message::localize(
                            &self.import_plugin_form.error,
                            language,
                        )
                        .as_ref()
                        .into(),
                    );
                    data.set_modal_can_accept(
                        !self.working
                            && !self.subscription_busy
                            && !self.exiting
                            && self
                                .import_plugin_form
                                .can_submit(false, &self.profile_name),
                    );
                }
                import_plugins::ImportMode::Standard => {
                    data.set_import_mode("standard".into());
                    data.set_modal_can_accept(
                        !self.working
                            && !self.subscription_busy
                            && !self.exiting
                            && !self.profile_source.trim().is_empty(),
                    );
                }
            }
        } else if let Some(editor) = &self.application_capture.editor {
            kind = 19;
            self.present_application_capture_dialog(data, editor);
        } else if let Some(editor) = self
            .application_rules
            .editor
            .as_ref()
            .filter(|_| self.page != Page::ApplicationProxy)
        {
            kind = 18;
            self.present_application_rules_dialog(data, editor);
        } else if let Some(profile) = self
            .rule_state
            .pending_profile
            .as_ref()
            .filter(|_| !rules_locked)
        {
            kind = 6;
            let name = self
                .profiles
                .iter()
                .find(|candidate| candidate.id == profile.id)
                .map_or(profile.name.as_str(), |candidate| {
                    candidate.display_name(language)
                });
            data.set_modal_title(messages::rule_switch_configuration_title(language).into());
            data.set_modal_description(
                messages::rule_switch_configuration_detail(language, name).into(),
            );
            data.set_modal_accept(messages::rule_switch_configuration_confirm(language).into());
        } else if let Some(editor) = self.rule_state.editor.as_ref().filter(|_| !rules_locked) {
            kind = 4;
            data.set_modal_title(messages::rule_edit_title(language).into());
            data.set_modal_accept(messages::rule_save_draft(language).into());
            data.set_rule_text_mode(editor.text_mode);
            data.set_rule_raw(editor.raw.as_str().into());
            data.set_rule_kind(editor.kind.as_str().into());
            data.set_rule_payload(editor.payload.as_str().into());
            data.set_rule_policy(editor.policy.as_str().into());
            data.set_rule_position(editor.position.as_str().into());
            data.set_rule_enabled(editor.enabled);
            data.set_rule_no_resolve(editor.no_resolve);
            data.set_modal_error(
                peko_client_core::error_message::localize(&editor.error, language)
                    .as_ref()
                    .into(),
            );
        } else if self.rule_state.move_open && !rules_locked {
            kind = 5;
            data.set_modal_title(messages::rule_move_title(language).into());
            data.set_modal_accept(messages::rule_move_confirm(language).into());
            data.set_rule_move_position(self.rule_state.move_position.as_str().into());
        } else if self.page == Page::Rules
            && self.rule_state.detail_open
            && let Some(index) = self.rule_state.selected_index()
        {
            kind = 15;
            let rule = &self.rule_state.rows[index];
            let source = match rule.source {
                rule_manager::Source::Custom => messages::rule_source_custom(language),
                rule_manager::Source::Shortcut => messages::rule_source_shortcut(language),
                rule_manager::Source::Subscription => messages::rule_source_subscription(language),
            };
            let status = if rule.enabled {
                messages::rule_status_enabled(language)
            } else {
                messages::rule_status_disabled(language)
            };
            data.set_modal_title(messages::rule_detail_title(language).into());
            data.set_modal_description(
                messages::rule_detail_summary(language, source, status).into(),
            );
            data.set_modal_copy(rule.raw.as_ref().into());
            data.set_rule_enabled(rule.enabled);
        } else if let Some(guide) = self.claude.guide {
            match guide {
                claude_view::Guide::Protection => {
                    kind = 7;
                    let wait = self.claude.protection_wait();
                    data.set_modal_title(messages::claude_protection_title(language).into());
                    data.set_modal_description(messages::claude_protection_detail(language).into());
                    data.set_modal_accept(if wait == 0 {
                        messages::claude_protection_confirm(language).into()
                    } else {
                        messages::claude_protection_countdown(language, wait).into()
                    });
                    data.set_modal_can_accept(wait == 0 && !self.working && !self.claude.busy());
                }
                claude_view::Guide::Supplement => {
                    kind = 8;
                    data.set_modal_title(messages::claude_supplement_title(language).into());
                    data.set_modal_description(messages::claude_supplement_detail(language).into());
                }
            }
        } else if let Some(id) = &self.connection_detail {
            kind = 10;
            data.set_connection_selected_id(id.as_str().into());
            data.set_modal_title(messages::connection_details_title(language).into());
            let recorded = self
                .connection_diagnostics
                .history()
                .iter()
                .find(|entry| entry.connection.id.as_ref() == id);
            data.set_connection_detail_recorded(recorded.is_some());
            let connection = if let Some(record) = recorded {
                Some(&record.connection)
            } else if self.live_connection_view() {
                self.snapshot
                    .connections
                    .connections
                    .iter()
                    .find(|connection| connection.id.as_ref() == id)
            } else {
                None
            };
            let rows = connection.map_or_else(Vec::new, |connection| {
                if self.connection_diagnostics.recording {
                    let diagnostic = match recorded {
                        Some(record) => record.diagnostic.as_ref(),
                        None => self.connection_lookup.diagnostic.as_ref(),
                    };
                    let mut rows = diagnostic_details(
                        diagnostic,
                        recorded.and_then(RecordedConnection::elapsed),
                        language,
                    );
                    rows.extend(connection_details(
                        connection,
                        "",
                        language,
                        messages::connection_diagnostic_unknown(language),
                    ));
                    rows
                } else {
                    connection_details(
                        connection,
                        self.connection_lookup.addresses(connection),
                        language,
                        "—",
                    )
                }
            });
            data.set_modal_copy(
                rows.iter()
                    .map(|row| messages::connection_details_line(language, &row.label, &row.value))
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into(),
            );
            data.set_connection_details(model(data.get_connection_details(), rows));
            if connection.is_none() {
                data.set_modal_description(messages::connection_details_ended(language).into());
            }
        } else if let Some(line) = &self.log_detail {
            kind = 13;
            data.set_modal_title(messages::log_details_title(language).into());
            let message = peko_client_core::runtime::logging::display(line, language);
            data.set_modal_description(message.as_ref().into());
            data.set_modal_copy(message.as_ref().into());
        } else if let Some(index) = self.site_detail {
            kind = 11;
            let service = &ip_check::services()[index];
            data.set_modal_title(service.name.as_str().into());
            data.set_modal_description(
                match self.site_result(index) {
                    Some(outcome @ Ok(result)) => {
                        let country = site_result_country(result, language);
                        let flag = peko::flags::flag_emoji(&result.country);
                        data.set_modal_country(country.into());
                        data.set_modal_flagged(flag.is_some());
                        data.set_modal_flag(flag.unwrap_or_default().into());
                        let summary = if result.authentication_check_skipped {
                            Status::Unknown.label_in(language)
                        } else {
                            Status::of(Some(outcome)).summary_in(&result.summary, language)
                        };
                        let duration = ip_report::response_duration_in(result, language);
                        let detail = ip_report::detail_in(service, outcome, language);
                        if duration.is_empty() {
                            format!("{summary}\n\n{detail}")
                        } else {
                            format!("{summary}\n{duration}\n\n{detail}")
                        }
                    }
                    Some(outcome @ Err(_)) => {
                        ip_report::detail_in(service, outcome, language).into_owned()
                    }
                    None => messages::site_check_not_completed(language).into(),
                }
                .into(),
            );
            data.set_modal_copy(if data.get_modal_country().is_empty() {
                data.get_modal_description()
            } else {
                format!(
                    "{}\n{}",
                    data.get_modal_country(),
                    data.get_modal_description()
                )
                .into()
            });
        } else if let Some(conflict) = &self.subscription_conflict {
            kind = 23;
            let groups =
                conflict
                    .conflicts
                    .join(if matches!(language, Language::SimplifiedChinese) {
                        "、"
                    } else {
                        ", "
                    });
            data.set_modal_title(messages::subscription_conflict_title(language).into());
            data.set_modal_description(
                messages::subscription_conflict_description(
                    language,
                    &groups,
                    &conflict.profile_name,
                )
                .into(),
            );
            data.set_modal_can_accept(!self.subscription_busy && !self.working && !self.exiting);
            data.set_modal_accept(
                peko_client_core::messages::subscription_group_conflict_prefer_local(language)
                    .into(),
            );
        } else if self.import_plugins.is_some() {
            kind = 22;
            self.present_import_plugins(data, language);
        } else if self.traffic.detail.is_some() {
            kind = 24;
            self.present_traffic_detail(data, language);
        } else if self.accent_open {
            kind = 12;
            data.set_modal_title(messages::accent_color_title(language).into());
            data.set_modal_can_accept(!self.exiting);
            data.set_modal_accept(messages::button_done(language).into());
        } else {
            kind = 0;
        }
        if kind == 0
            && let Some(editor) = &self.application_rules.editor
        {
            self.present_application_rules_dialog(data, editor);
        }
        data.set_modal(kind);
    }
}

fn present_lb_health(
    data: &UiData,
    snap: &peko_client_core::api::GroupHealthSnapshot,
    language: Language,
) {
    let (status_label, tone) = match snap.group_status.as_str() {
        "available" => (messages::group_health_status_available(language), 1),
        "probing" => (messages::group_health_status_probing(language), 2),
        "no-healthy-nodes" => (messages::group_health_status_no_healthy_nodes(language), 3),
        "no-matched-nodes" => (messages::group_health_status_no_matched_nodes(language), 3),
        other => (other, 4),
    };
    data.set_health_group_status(status_label.into());
    data.set_health_group_tone(tone);
    data.set_health_group_strategy(snap.strategy.as_str().into());
    let lazy_text = if snap.lazy {
        messages::group_health_probe_lazy(language)
    } else {
        messages::group_health_probe_active(language)
    };
    data.set_health_probe_meta(
        format!(
            "{} · HTTP {} · {}s / {}ms · {lazy_text}",
            snap.probe_url, snap.expected_status, snap.interval_secs, snap.timeout_ms
        )
        .into(),
    );
    data.set_health_counts(
        messages::lb_health_counts(
            language,
            snap.evicted_count,
            snap.healthy_count,
            snap.matched_count,
            snap.probing_count,
        )
        .into(),
    );
    let failover = snap.last_failover.as_ref().map_or_else(String::new, |f| {
        let outcome = if f.succeeded {
            messages::group_health_outcome_succeeded(language)
        } else {
            messages::group_health_outcome_failed(language)
        };
        messages::lb_health_last_failover(
            language,
            &f.from_name,
            &f.from_source,
            outcome,
            &f.reason,
            &f.to_name,
            &f.to_source,
        )
    });
    data.set_health_failover_summary(failover.into());
    let members: Vec<LbMemberHealthItem> = snap
        .members
        .iter()
        .map(|m| {
            let (m_status, m_tone) = match m.status.as_str() {
                "healthy" => (messages::group_health_member_healthy(language), 1),
                "probing" => (messages::group_health_member_probing(language), 2),
                "evicted" => (messages::group_health_member_evicted(language), 3),
                other => (other, 4),
            };
            let delay = m.last_delay_ms.map_or_else(
                || messages::group_health_delay_unmeasured(language).to_owned(),
                |ms| format!("{ms} ms"),
            );
            let counters = messages::lb_health_member_counters(
                language,
                m.consecutive_failures,
                m.consecutive_successes,
            );
            let err = m
                .last_error
                .as_deref()
                .or(m.reason.as_deref())
                .unwrap_or("")
                .to_owned();
            LbMemberHealthItem {
                source: m.source.as_str().into(),
                source_label: m.source_label.as_deref().unwrap_or("").into(),
                name: m.name.as_str().into(),
                kind: m.proxy_type.as_str().into(),
                udp: m.udp,
                status: m_status.into(),
                delay: delay.into(),
                counters: counters.into(),
                error: err.into(),
                checked_at: m.last_checked_at.as_deref().unwrap_or("").into(),
                tone: m_tone,
            }
        })
        .collect();
    data.set_health_members(model(data.get_health_members(), members));
}

fn profile_detail_summary(profile: &Profile, language: Language) -> String {
    if profile.is_local() {
        shared_messages::subscription_local_configuration(language).into()
    } else {
        peko_client_core::subscription::summary(profile.usage.as_deref(), profile.updated, language)
    }
}

impl App {
    fn home_node_summary(&self, language: Language) -> (String, i32, String) {
        if !self.snapshot.running {
            return ("—".into(), 4, String::new());
        }
        let Some(node) = self.snapshot.active_node.as_deref() else {
            return ("—".into(), 4, String::new());
        };
        let route = self
            .snapshot
            .active_route
            .as_deref()
            .filter(|chain| chain.len() > 1)
            .map(|chain| chain[..chain.len() - 1].join(" → "))
            .unwrap_or_default();
        if peko_client_core::active_route::terminal(node) {
            return ("—".into(), 4, route);
        }
        let delay = self.node_delay(node);
        (
            proxy_order::delay_label_in(delay, language),
            proxy_order::delay_tone(delay),
            route,
        )
    }
}

fn home_profile_summary(
    profile: Option<&Profile>,
    interval_minutes: u32,
    language: Language,
) -> (String, String, String, i32) {
    let Some(profile) = profile else {
        return ("—".into(), String::new(), "—".into(), -2);
    };
    let updated = peko_client_core::subscription::updated_timestamp(profile.updated)
        .unwrap_or_else(|| "—".into());
    if profile.is_local() {
        return (
            shared_messages::subscription_local_configuration(language).into(),
            String::new(),
            updated,
            -1,
        );
    }
    let parts = peko_client_core::subscription::summary_parts(
        profile.usage.as_deref(),
        profile.updated,
        language,
    );
    let mut usage = None;
    let mut expiry = None;
    for part in parts {
        match part {
            peko_client_core::subscription::SummaryPart::Usage(text) if usage.is_none() => {
                usage = Some(text);
            }
            peko_client_core::subscription::SummaryPart::Expiry { label, .. }
                if expiry.is_none() =>
            {
                expiry = Some(label);
            }
            _ => {}
        }
    }
    (
        usage.unwrap_or_else(|| "—".into()),
        expiry.unwrap_or_default(),
        updated,
        i32::try_from(interval_minutes).unwrap_or(i32::MAX),
    )
}

fn present_auto_health(
    data: &UiData,
    proxy: &peko_client_core::api::Proxy,
    proxies: &peko_client_core::api::Proxies,
    language: Language,
) {
    let strategy = if !proxy.fixed.is_empty() {
        messages::auto_health_strategy_pinned(language, &proxy.fixed)
    } else if !proxy.now.is_empty() {
        messages::auto_health_strategy_active(language, &proxy.now)
    } else {
        "Auto".to_owned()
    };
    data.set_health_group_strategy(strategy.into());

    let mut probe_parts = Vec::new();
    if !proxy.test_url.is_empty() {
        probe_parts.push(proxy.test_url.as_str().to_owned());
    }
    if !proxy.expected_status.is_empty() {
        probe_parts.push(format!("HTTP {}", proxy.expected_status));
    }
    data.set_health_probe_meta(probe_parts.join(" · ").into());

    let Some(aq) = &proxy.auto_quality else {
        data.set_health_group_status(
            messages::group_health_status_no_quality_data(language).into(),
        );
        data.set_health_group_tone(4);
        data.set_health_counts(
            messages::auto_health_counts_no_quality(language, proxy.all.len()).into(),
        );
        data.set_health_failover_summary("".into());
        data.set_health_members(model(data.get_health_members(), Vec::new()));
        return;
    };

    let (mut healthy, mut half_open, mut open) = (0usize, 0usize, 0usize);
    for member in aq.members.values() {
        match member.circuit_state.as_str() {
            "healthy" => healthy += 1,
            "half_open" => half_open += 1,
            "open" => open += 1,
            _ => {}
        }
    }
    let (status_label, tone) = if aq.members.is_empty() {
        (messages::group_health_status_no_probe_data(language), 4)
    } else if healthy > 0 || half_open > 0 {
        (messages::group_health_status_available(language), 1)
    } else {
        (messages::group_health_status_all_circuits_open(language), 3)
    };
    data.set_health_group_status(status_label.into());
    data.set_health_group_tone(tone);
    data.set_health_counts(
        messages::auto_health_counts(
            language,
            half_open,
            healthy,
            proxy.all.len().max(aq.members.len()),
            open,
        )
        .into(),
    );

    let summary = aq
        .last_switch_reason
        .as_ref()
        .map_or_else(String::new, |reason| {
            let reason_label = match reason.as_str() {
                "initial" => messages::auto_health_switch_reason_initial(language),
                "circuit_open" => messages::auto_health_switch_reason_circuit_open(language),
                "promoted" => messages::auto_health_switch_reason_promoted(language),
                "pinned" => messages::auto_health_switch_reason_pinned(language),
                other => other,
            };
            let timestamp = aq
                .last_switch_at
                .and_then(|secs| i64::try_from(secs).ok())
                .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
                .map(|ts| {
                    ts.with_timezone(&chrono::Local)
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string()
                });
            match timestamp {
                Some(ts) => messages::auto_health_last_switch_with_time(language, reason_label, ts),
                None => messages::auto_health_last_switch(language, reason_label),
            }
        });
    data.set_health_failover_summary(summary.into());

    let mut ordered_names: Vec<&str> = proxy.all.iter().map(|n| n.as_str()).collect();
    for name in aq.members.keys() {
        if !ordered_names.contains(&name.as_str()) {
            ordered_names.push(name.as_str());
        }
    }
    let members: Vec<LbMemberHealthItem> = ordered_names
        .into_iter()
        .map(|name| {
            let quality = aq.members.get(name);
            let node = proxies.proxies.get(name);
            let (m_status, m_tone) = match quality.map(|q| q.circuit_state.as_str()) {
                Some("healthy") => (messages::group_health_member_healthy(language), 1),
                Some("half_open") => (messages::auto_health_member_half_open(language), 2),
                Some("open") => (messages::auto_health_member_open(language), 3),
                Some(other) if !other.is_empty() => (other, 4),
                _ => (messages::auto_health_member_unprobed(language), 4),
            };
            let delay = match quality {
                Some(q) => match (q.effective_cost_ms, q.rtt_ewma_ms) {
                    (Some(cost), Some(rtt)) => messages::auto_health_delay_cost_rtt(
                        language,
                        format!("{cost:.0}"),
                        format!("{rtt:.0}"),
                    ),
                    (Some(cost), None) => {
                        messages::auto_health_delay_cost(language, format!("{cost:.0}"))
                    }
                    (None, Some(rtt)) => format!("RTT {:.0} ms", rtt),
                    (None, None) => messages::group_health_delay_unmeasured(language).to_owned(),
                },
                None => messages::group_health_delay_unmeasured(language).to_owned(),
            };
            let mut metric_parts = Vec::new();
            if let Some(q) = quality {
                if q.jitter_ms > 0.0 {
                    metric_parts.push(messages::auto_health_metric_jitter(
                        language,
                        format!("{:.0}", q.jitter_ms),
                    ));
                }
                if let Some(ttfb) = q.ttfb_ewma_ms {
                    metric_parts.push(format!("TTFB {:.0} ms", ttfb));
                }
                metric_parts.push(messages::auto_health_metric_fail_rate(
                    language,
                    format!("{:.0}", q.fail_rate * 100.0),
                ));
                if let Some(kbps) = q.throughput_kbps {
                    metric_parts.push(format!("{:.0} KiB/s", kbps));
                }
            }
            LbMemberHealthItem {
                source: "".into(),
                source_label: if proxy.now.as_str() == name {
                    messages::auto_health_member_active(language).into()
                } else {
                    "".into()
                },
                name: name.into(),
                kind: node.map_or("Proxy", |n| n.kind.as_str()).into(),
                udp: node.is_some_and(|n| n.udp),
                status: m_status.into(),
                delay: delay.into(),
                counters: metric_parts.join(" · ").into(),
                error: "".into(),
                checked_at: "".into(),
                tone: m_tone,
            }
        })
        .collect();
    data.set_health_members(model(data.get_health_members(), members));
}
