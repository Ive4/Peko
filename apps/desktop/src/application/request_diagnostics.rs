//! View-scoped reads of the current owner's in-memory diagnostics.
use super::*;
use peko::control::{Command, desktop_diagnostics_request};
use peko_client_core::api::{
    ConnectionOutcome, DnsCacheRecord, HistoryPage, HistoryQuery, RecordedConnection,
};

const HISTORY_LIMIT: usize = 256;
const HISTORY_PAGE_LIMIT: u16 = 128;
const DNS_CACHE_LIMIT: u16 = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum View {
    #[default]
    Live,
    Recent,
    Failed,
    Dns,
}

impl View {
    pub(super) fn from_key(key: &str) -> Self {
        match key {
            "recent" => Self::Recent,
            "failed" => Self::Failed,
            "dns" => Self::Dns,
            _ => Self::Live,
        }
    }

    fn is_history(self) -> bool {
        matches!(self, Self::Recent | Self::Failed)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) enum Contents {
    #[default]
    Idle,
    Loading,
    History(Vec<RecordedConnection>),
    Dns(Vec<DnsCacheRecord>),
    Unavailable,
    Failed,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) view: View,
    pub(super) recording: bool,
    pub(super) unconfirmed: bool,
    pub(super) contents: Contents,
    pub(super) generation: u64,
    pub(super) recording_view: u64,
    pub(super) filter: String,
    history_query: String,
    dns_query: String,
    task: Option<AbortHandle>,
}

impl State {
    pub(super) fn query(&self) -> &str {
        match self.view {
            View::Dns => &self.dns_query,
            _ => &self.history_query,
        }
    }

    fn invalidate(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.generation = self.generation.wrapping_add(1);
        self.contents = Contents::Idle;
    }

    pub(super) fn history(&self) -> &[RecordedConnection] {
        match &self.contents {
            Contents::History(rows) if self.recording && self.view.is_history() => rows,
            _ => &[],
        }
    }

    pub(super) fn show_record(&self, record: &RecordedConnection, query: &str) -> bool {
        let diagnostic = record.diagnostic.as_ref();
        if self.view == View::Failed && !diagnostic.is_some_and(|value| is_failure(value.outcome)) {
            return false;
        }
        let connection = &record.connection;
        query.split_whitespace().all(|word| {
            let application = || contains_query(&connection.metadata.process, word);
            let policy = || {
                diagnostic
                    .and_then(|detail| detail.policy.as_deref())
                    .is_some_and(|value| contains_query(value, word))
            };
            let outbound = || {
                diagnostic
                    .and_then(|detail| detail.outbound.as_deref())
                    .is_some_and(|value| contains_query(value, word))
            };
            let protocol = || contains_query(connection.metadata.network.as_str(), word);
            let rule = || {
                contains_query(&connection.rule, word)
                    || contains_query(&connection.rule_payload, word)
            };
            match self.filter.as_str() {
                "app" => application(),
                "policy" => policy(),
                "outbound" => outbound(),
                "protocol" => protocol(),
                "rule" => rule(),
                _ => {
                    connection::matches_query(connection, word)
                        || application()
                        || policy()
                        || outbound()
                        || protocol()
                }
            }
        })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.invalidate();
    }
}

fn is_failure(outcome: ConnectionOutcome) -> bool {
    matches!(
        outcome,
        ConnectionOutcome::Rejected
            | ConnectionOutcome::RouteFailed
            | ConnectionOutcome::DialFailed
            | ConnectionOutcome::RelayFailed
    )
}

async fn read_history<Fut>(
    mut fetch: impl FnMut(HistoryQuery, Option<String>) -> Fut,
) -> anyhow::Result<Contents>
where
    Fut: std::future::Future<Output = anyhow::Result<Option<HistoryPage>>> + Send,
{
    let mut entries = Vec::new();
    let mut before = None;
    let mut epoch = None;
    for _ in 0..HISTORY_LIMIT.div_ceil(usize::from(HISTORY_PAGE_LIMIT)) {
        let page = fetch(
            HistoryQuery {
                before,
                limit: HISTORY_PAGE_LIMIT,
            },
            epoch.clone(),
        )
        .await?;
        let Some(page) = page else {
            return Ok(Contents::Unavailable);
        };
        anyhow::ensure!(page.enabled != Some(false), "请求诊断已经停用");
        anyhow::ensure!(
            epoch
                .as_ref()
                .is_none_or(|previous| previous == &page.epoch),
            "读取期间连接历史已变更"
        );
        anyhow::ensure!(
            page.entries.len() <= usize::from(HISTORY_PAGE_LIMIT),
            "连接历史超过分页上限"
        );
        entries.extend(page.entries);
        let Some(next) = page.next_before else { break };
        anyhow::ensure!(
            before.is_none_or(|previous| next < previous),
            "连接历史分页位置无效"
        );
        before = Some(next);
        epoch = Some(page.epoch);
    }
    Ok(Contents::History(entries))
}

impl App {
    pub(super) fn invalidate_connection_view(&mut self) {
        self.clear_connection_detail();
        self.connection_diagnostics.invalidate();
    }

    pub(super) fn live_connection_view(&self) -> bool {
        self.connection_diagnostics.view == View::Live
    }

    pub(super) fn change_connection_view(&mut self, view: View) -> Task<Message> {
        if self.page != Page::Connections
            || self.connection_diagnostics.view == view
            || (view != View::Live && !self.can_read_connection_records())
            || (view.is_history() && !self.connection_diagnostics.recording)
        {
            return Task::none();
        }
        self.invalidate_connection_view();
        self.connection_diagnostics.view = view;
        self.list_offset = 0;
        self.refresh_connection_records()
    }

    pub(super) fn update_connection_session(
        &mut self,
        recording: bool,
        unconfirmed: bool,
        available: bool,
    ) {
        self.invalidate_connection_view();
        if self.connection_diagnostics.recording != recording {
            *self.connection_order.get_mut() = None;
        }
        self.connection_diagnostics.recording = recording;
        self.connection_diagnostics.unconfirmed = unconfirmed;
        self.connection_diagnostics.recording_view =
            self.connection_diagnostics.recording_view.wrapping_add(1);
        if !available || (!recording && self.connection_diagnostics.view.is_history()) {
            self.connection_diagnostics.view = View::Live;
        }
        if self.page == Page::Connections {
            self.list_offset = 0;
        }
    }

    pub(super) fn set_connection_records_query(&mut self, query: String) -> Task<Message> {
        let state = &mut self.connection_diagnostics;
        match state.view {
            View::Dns => {
                let changed = state.dns_query.trim() != query.trim();
                state.dns_query = query;
                if changed {
                    return self.refresh_connection_records();
                }
            }
            _ => state.history_query = query,
        }
        self.list_offset = 0;
        Task::none()
    }

    pub(super) fn set_connection_filter(&mut self, filter: &str) {
        if self.connection_diagnostics.view.is_history() {
            self.connection_diagnostics.filter = filter.to_owned();
            self.list_offset = 0;
        }
    }

    pub(super) fn can_read_connection_records(&self) -> bool {
        self.visible
            && self.snapshot.running
            && !self.exiting
            && !self.working
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
            && !self
                .queued_actions
                .iter()
                .any(|action| matches!(action, Action::RequestDiagnostics { .. }))
    }

    pub(super) fn refresh_connection_records(&mut self) -> Task<Message> {
        let view = self.connection_diagnostics.view;
        if self.page != Page::Connections || view == View::Live {
            return Task::none();
        }
        self.invalidate_connection_view();
        self.list_offset = 0;
        if !self.can_read_connection_records()
            || (view.is_history() && !self.connection_diagnostics.recording)
        {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let state = &mut self.connection_diagnostics;
        state.contents = Contents::Loading;
        let generation = state.generation;
        let search = state.dns_query.trim();
        let search = (view == View::Dns && !search.is_empty()).then(|| search.to_owned());
        let (task, handle) = Task::perform(
            async move {
                match view {
                    View::Dns => desktop_diagnostics_request(
                        &engine,
                        Command::DnsCache {
                            search,
                            limit: DNS_CACHE_LIMIT,
                        },
                    )
                    .await
                    .map(Contents::Dns),
                    _ => {
                        read_history(|query, epoch| {
                            let engine = Arc::clone(&engine);
                            async move {
                                desktop_diagnostics_request(
                                    &engine,
                                    Command::ConnectionHistory { query, epoch },
                                )
                                .await
                            }
                        })
                        .await
                    }
                }
                .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::ConnectionRecordsLoaded(generation, result),
        )
        .abortable();
        state.task = Some(handle);
        task
    }

    pub(super) fn accept_connection_records(
        &mut self,
        generation: u64,
        result: Result<Contents, String>,
    ) {
        let state = &mut self.connection_diagnostics;
        if generation != state.generation
            || self.page != Page::Connections
            || !self.visible
            || self.exiting
        {
            return;
        }
        state.task = None;
        match result {
            Ok(contents) => state.contents = contents,
            Err(error) => {
                state.contents = Contents::Failed;
                self.show_notice(error, true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_diagnostics_reads_at_most_two_pages_and_preserves_the_opaque_epoch() {
        let mut requests = Vec::new();
        let contents = read_history(|query, epoch| {
            requests.push((query.before, query.limit, epoch));
            let end = query.before.unwrap_or(400);
            let next_before = end - u64::from(query.limit);
            std::future::ready(Ok(Some(HistoryPage {
                epoch: "opaque/session marker".into(),
                enabled: Some(true),
                entries: (next_before..end)
                    .rev()
                    .map(|seq| RecordedConnection {
                        seq,
                        connection: Default::default(),
                        diagnostic: None,
                        end: None,
                    })
                    .collect(),
                next_before: Some(next_before),
            })))
        })
        .await
        .unwrap();
        assert_eq!(
            requests,
            [
                (None, 128, None),
                (Some(272), 128, Some("opaque/session marker".into())),
            ]
        );
        let Contents::History(records) = contents else {
            panic!("expected history")
        };
        assert_eq!(records.len(), 256);
        assert_eq!(records.first().unwrap().seq, 399);
        assert_eq!(records.last().unwrap().seq, 144);
    }
}
