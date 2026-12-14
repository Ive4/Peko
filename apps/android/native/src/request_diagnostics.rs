use crate::{connection_detail, messages};
use peko_mobile_runtime::core::{
    api::{
        Api, ConnectionDiagnostic, ConnectionOutcome, DnsCacheRecord, HistoryPage, HistoryQuery,
        RecordedConnection,
    },
    config::Language,
    connection,
    model::contains_query,
};
use std::time::Duration;
use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};

const PAGE_LIMIT: u16 = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum View {
    #[default]
    Live,
    Recent,
    Failed,
    Dns,
}

impl View {
    #[cfg(target_os = "android")]
    pub(crate) fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Recent,
            2 => Self::Failed,
            3 => Self::Dns,
            _ => Self::Live,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) revision: i32,
    pub(crate) view: View,
    pub(crate) search: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Status {
    #[default]
    Checking,
    Unavailable,
    Unsupported,
    Disabled,
    Enabled(Option<String>),
}

impl Status {
    fn from_page(page: &HistoryPage) -> Self {
        match page.enabled {
            Some(true) => Self::Enabled(Some(page.epoch.clone())),
            Some(false) => Self::Disabled,
            None => Self::Unsupported,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CoreContext {
    generation: u64,
    changing: bool,
}

impl CoreContext {
    pub(crate) fn begin_change(context: &watch::Sender<Self>) -> CoreContextChange<'_> {
        context.send_modify(|current| {
            current.generation = current.generation.wrapping_add(1);
            current.changing = true;
        });
        CoreContextChange(context)
    }

    pub(crate) fn ready(self) -> bool {
        !self.changing
    }

    pub(crate) fn permits(self, captured: Self) -> bool {
        self.ready() && self == captured
    }

    pub(crate) fn permits_switch(self, rendered_generation: &str) -> bool {
        self.ready() && rendered_generation.parse().ok() == Some(self.generation)
    }
}

pub(crate) struct CoreContextChange<'a>(&'a watch::Sender<CoreContext>);

impl Drop for CoreContextChange<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|current| current.changing = false);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SnapshotStatus {
    #[default]
    Checking,
    Ready,
    Unavailable,
}

#[derive(Default)]
pub(crate) struct Sample {
    pub(crate) status: Status,
    pub(crate) snapshot: SnapshotStatus,
    pub(crate) records: Vec<RecordedConnection>,
    pub(crate) active: Option<Option<ConnectionDiagnostic>>,
    dns: Vec<DnsCacheRecord>,
}

impl Sample {
    #[cfg(all(test, not(target_os = "android"), feature = "mobile-ui-tests"))]
    pub(crate) fn dns_fixture(name: &str) -> Self {
        Self {
            status: Status::Disabled,
            snapshot: SnapshotStatus::Ready,
            dns: vec![DnsCacheRecord {
                name: name.into(),
                ips: Vec::new(),
                from_server: None,
                ttl: 30,
            }],
            ..Self::default()
        }
    }

    pub(crate) fn retain_confirmed_status(&mut self, previous: &Status) {
        if self.status == Status::Unavailable
            && matches!(
                previous,
                Status::Enabled(_) | Status::Disabled | Status::Unsupported
            )
        {
            self.status = previous.clone();
        }
    }

    #[cfg(target_os = "android")]
    pub(crate) fn clear_snapshot(&mut self) {
        *self = Self {
            status: std::mem::take(&mut self.status),
            ..Self::default()
        };
    }

    pub(crate) fn rows(&self, language: Language) -> Vec<Row> {
        let unknown = messages::connection_diagnostic_unknown(language);
        self.records
            .iter()
            .map(|record| {
                let diagnostic = record.diagnostic.as_ref();
                let header = connection::name(&record.connection);
                Row {
                    id: record.connection.id.to_string(),
                    title: if header.is_empty() { unknown } else { header }.into(),
                    detail: diagnostic
                        .map_or(unknown, |value| {
                            connection_detail::outcome_label(value.outcome, language)
                        })
                        .into(),
                    meta: diagnostic
                        .and_then(|value| value.outbound.as_deref())
                        .filter(|outbound| !outbound.is_empty())
                        .unwrap_or(unknown)
                        .into(),
                }
            })
            .chain(self.dns.iter().map(|record| {
                let answers = record
                    .ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let ttl = messages::connection_diagnostic_dns_ttl(language, record.ttl);
                Row {
                    id: String::new(),
                    title: record.name.clone(),
                    detail: if answers.is_empty() {
                        messages::connection_diagnostic_no_dns_answer(language).into()
                    } else {
                        answers
                    },
                    meta: record
                        .from_server
                        .as_deref()
                        .filter(|server| !server.is_empty())
                        .map_or_else(|| ttl.clone(), |server| format!("{server} · {ttl}")),
                }
            }))
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) meta: String,
}

pub(crate) async fn read(api: &Api, request: &Request, active: Option<&str>) -> Sample {
    let deadline = Instant::now() + Duration::from_secs(3);
    let records = matches!(request.view, View::Recent | View::Failed);
    let history = timeout_at(
        deadline,
        api.connection_history(HistoryQuery {
            before: None,
            limit: if records { PAGE_LIMIT } else { 1 },
        }),
    );
    let (history, dns) = if request.view == View::Dns {
        let search = request.search.trim();
        let (history, dns) = tokio::join!(
            history,
            timeout_at(
                deadline,
                api.dns_cache((!search.is_empty()).then_some(search), PAGE_LIMIT),
            ),
        );
        (history, Some(dns))
    } else {
        (history.await, None)
    };
    let (page, mut sample) = match history {
        Ok(Ok(Some(page))) => {
            let status = Status::from_page(&page);
            (
                Some(page),
                Sample {
                    status,
                    snapshot: SnapshotStatus::Ready,
                    ..Sample::default()
                },
            )
        }
        Ok(Ok(None)) => (
            None,
            Sample {
                status: Status::Unsupported,
                ..Sample::default()
            },
        ),
        _ => (
            None,
            Sample {
                status: Status::Unavailable,
                snapshot: SnapshotStatus::Unavailable,
                ..Sample::default()
            },
        ),
    };
    if let Some(dns) = dns {
        match dns {
            Ok(Ok(dns)) => {
                sample.dns = dns;
                sample.snapshot = SnapshotStatus::Ready;
            }
            _ => sample.snapshot = SnapshotStatus::Unavailable,
        }
        return sample;
    }
    let Some(mut page) = page.filter(|_| matches!(sample.status, Status::Enabled(_))) else {
        return sample;
    };
    if records {
        if let Some(before) = page.next_before {
            let Ok(Ok(Some(next))) = timeout_at(
                deadline,
                api.connection_history(HistoryQuery {
                    before: Some(before),
                    limit: PAGE_LIMIT,
                }),
            )
            .await
            else {
                sample.snapshot = SnapshotStatus::Unavailable;
                return sample;
            };
            let status = Status::from_page(&next);
            if status != sample.status {
                return Sample {
                    status,
                    ..Sample::default()
                };
            }
            page.entries
                .extend(next.entries.into_iter().filter(|entry| entry.seq < before));
        }
        let search = request.search.trim().to_lowercase();
        sample.records = page
            .entries
            .into_iter()
            .filter(|record| record_matches(record, request.view, &search))
            .collect();
    } else if let Some(id) = active {
        match timeout_at(deadline, api.connection_diagnostic(id)).await {
            Ok(Ok(active)) => sample.active = Some(active),
            _ => sample.snapshot = SnapshotStatus::Unavailable,
        }
    }
    sample
}

fn record_matches(record: &RecordedConnection, view: View, search: &str) -> bool {
    let notes = record.diagnostic.as_ref();
    let failed = notes.is_some_and(|value| {
        matches!(
            value.outcome,
            ConnectionOutcome::Rejected
                | ConnectionOutcome::RouteFailed
                | ConnectionOutcome::DialFailed
                | ConnectionOutcome::RelayFailed
        )
    });
    if view == View::Failed && !failed {
        return false;
    }
    let connection = &record.connection;
    [
        connection.metadata.host.as_ref(),
        connection.metadata.sniff_host.as_str(),
        connection.metadata.process.as_str(),
        connection.metadata.destination_ip.as_ref(),
        connection.rule.as_str(),
        connection.rule_payload.as_str(),
        &connection.metadata.network.to_string(),
        notes
            .and_then(|value| value.policy.as_deref())
            .unwrap_or_default(),
        notes
            .and_then(|value| value.outbound.as_deref())
            .unwrap_or_default(),
    ]
    .into_iter()
    .any(|value| contains_query(value, search))
}

#[cfg(any(target_os = "android", all(test, feature = "mobile-ui-tests")))]
pub(crate) mod ui {
    use super::{CoreContext, Language, Sample, SnapshotStatus, Status, watch};
    #[cfg(target_os = "android")]
    use crate::android::{
        AndroidWindow, MobileData, MobileView, RequestDiagnosticsRow,
        RequestDiagnosticsSnapshotStatus, RequestDiagnosticsStatus,
    };
    #[cfg(not(target_os = "android"))]
    use crate::test_ui::{
        AndroidWindow, MobileData, MobileView, RequestDiagnosticsRow,
        RequestDiagnosticsSnapshotStatus, RequestDiagnosticsStatus,
    };
    use crate::{connection_detail, list_presentation::ui::stable};
    use slint::{ComponentHandle, ModelRc, VecModel};

    pub(crate) fn should_publish(ui: &AndroidWindow, revision: i32) -> bool {
        ui.get_current_page() == crate::connection_detail::CONNECTIONS_PAGE
            && ui.global::<MobileView>().get_request_diagnostics_revision() == revision
    }

    pub(crate) struct Projection {
        revision: i32,
        context: CoreContext,
        status: RequestDiagnosticsStatus,
        snapshot: RequestDiagnosticsSnapshotStatus,
        rows: Vec<RequestDiagnosticsRow>,
    }

    impl Projection {
        pub(crate) fn new(
            sample: &Sample,
            revision: i32,
            context: CoreContext,
            language: Language,
        ) -> Self {
            let status = match sample.status {
                Status::Checking => RequestDiagnosticsStatus::Checking,
                Status::Unavailable => RequestDiagnosticsStatus::Unavailable,
                Status::Unsupported => RequestDiagnosticsStatus::Unsupported,
                Status::Disabled => RequestDiagnosticsStatus::Disabled,
                Status::Enabled(_) => RequestDiagnosticsStatus::Enabled,
            };
            let snapshot = match sample.snapshot {
                SnapshotStatus::Checking => RequestDiagnosticsSnapshotStatus::Checking,
                SnapshotStatus::Ready => RequestDiagnosticsSnapshotStatus::Ready,
                SnapshotStatus::Unavailable => RequestDiagnosticsSnapshotStatus::Unavailable,
            };
            let rows = sample
                .rows(language)
                .into_iter()
                .map(|row| RequestDiagnosticsRow {
                    id: row.id.into(),
                    title: row.title.into(),
                    detail: row.detail.into(),
                    meta: row.meta.into(),
                })
                .collect();
            Self {
                revision,
                context,
                status,
                snapshot,
                rows,
            }
        }

        pub(crate) fn apply(
            self,
            ui: &AndroidWindow,
            current: bool,
            native_context: &watch::Receiver<CoreContext>,
            detail: Option<connection_detail::ui::Projection>,
        ) {
            // Keep a queued frame from publishing while a native reload starts.
            let native_context = native_context.borrow();
            let context_current = native_context.permits(self.context);
            let current_view = current && should_publish(ui, self.revision);
            if current_view && *native_context == self.context {
                let data = ui.global::<MobileData>();
                data.set_request_diagnostics_core_generation(if context_current {
                    self.context.generation.to_string().into()
                } else {
                    "".into()
                });
                data.set_request_diagnostics_status(self.status);
                data.set_request_diagnostics_rows(stable(
                    data.get_request_diagnostics_rows(),
                    ModelRc::new(VecModel::from(self.rows)),
                ));
                data.set_request_diagnostics_snapshot_status(self.snapshot);
            }
            if let Some(detail) = detail {
                let diagnostics_current = context_current
                    && current_view
                    && self.status == RequestDiagnosticsStatus::Enabled;
                detail.apply(ui, context_current, diagnostics_current);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_mobile_runtime::core::{api::Connections, config::Settings};
    use serde_json::{Value, json};
    use std::collections::VecDeque;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        sync::oneshot,
        task::JoinHandle,
    };

    struct Response(&'static str, &'static str, Value);

    async fn controller(responses: Vec<Response>) -> (Api, JoinHandle<()>) {
        controller_pausing(responses, None).await
    }

    async fn controller_pausing(
        responses: Vec<Response>,
        mut pause: Option<(usize, oneshot::Sender<()>, oneshot::Receiver<()>)>,
    ) -> (Api, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::new(&Settings {
            controller_port: listener.local_addr().unwrap().port(),
            secret: "fixture".into(),
            ..Settings::default()
        })
        .unwrap();
        let server = tokio::spawn(async move {
            let mut pending = VecDeque::from_iter(responses.into_iter().enumerate());
            while let Some((_, first)) = pending.front() {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                // DNS and the recording status are requested concurrently.
                let dns_first = first.0 == "GET /connections/history?limit=1 HTTP/1.1"
                    && pending.get(1).is_some_and(|(_, response)| {
                        response.0.starts_with("GET /dns/results?") && line.trim_end() == response.0
                    });
                let (index, Response(request, status, body)) =
                    pending.remove(usize::from(dns_first)).unwrap();
                assert_eq!(line.trim_end(), request);
                let mut authenticated = false;
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let header = line.trim_end().to_ascii_lowercase();
                    authenticated |= header == "authorization: bearer fixture";
                    if let Some(value) = header.strip_prefix("content-length: ") {
                        length = value.parse().unwrap();
                    }
                }
                assert!(authenticated);
                if request.starts_with("PATCH") {
                    let mut payload = vec![0; length];
                    reader.read_exact(&mut payload).await.unwrap();
                    let payload: Value = serde_json::from_slice(&payload).unwrap();
                    assert_eq!(payload, json!({ "enabled": body["requested"] }));
                }
                let body = if status == "204 No Content" {
                    String::new()
                } else {
                    body.to_string()
                };
                if let Some((_, arrived, resume)) = pause.take_if(|(paused, _, _)| *paused == index)
                {
                    arrived.send(()).unwrap();
                    resume.await.unwrap();
                }
                stream.write_all(format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        });
        (api, server)
    }

    const EPOCH: &str = "00000000-0000-0000-0000-000000000001";
    const NEXT_EPOCH: &str = "00000000-0000-0000-0000-000000000002";

    fn page(epoch: &str, enabled: bool, entries: Vec<Value>, before: Option<u64>) -> Value {
        json!({"epoch":epoch, "enabled":enabled, "entries":entries, "next_before":before})
    }

    fn entries(sequences: impl Iterator<Item = u64>) -> Vec<Value> {
        sequences
            .map(|seq| {
                json!({
                    "seq": seq,
                    "connection": {
                        "id": seq.to_string(),
                        "metadata": {"process": "fixture.app", "network":"udp"},
                        "diagnostic": {"outcome": if seq == 1 { "cancelled" } else { "dialFailed" },
                            "outbound":"fixture-node"}
                    }
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn legacy_history_preserves_live_review_and_close() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "400 Bad Request",
                json!({"message":"Body invalid"}),
            ),
            Response(
                "GET /connections HTTP/1.1",
                "200 OK",
                json!({"connections":[{"id":"live"}]}),
            ),
            Response(
                "DELETE /connections/live HTTP/1.1",
                "204 No Content",
                Value::Null,
            ),
        ])
        .await;
        assert_eq!(
            read(&api, &Request::default(), None).await.status,
            Status::Unsupported
        );
        let current: Connections = api.get("connections").await.unwrap();
        assert_eq!(current.connections[0].id.as_ref(), "live");
        api.close_connection(&current.connections[0].id)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn history_loads_at_most_two_pages_and_drops_rows_if_epoch_changes_between_them() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=128 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, entries((129..=256).rev()), Some(129)),
            ),
            Response(
                "GET /connections/history?limit=128&before=129 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, entries((1..=128).rev()), None),
            ),
            Response(
                "GET /connections/history?limit=128 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, entries((129..=256).rev()), Some(129)),
            ),
            Response(
                "GET /connections/history?limit=128&before=129 HTTP/1.1",
                "200 OK",
                page(NEXT_EPOCH, true, entries((1..=128).rev()), None),
            ),
        ])
        .await;
        let request = Request {
            view: View::Recent,
            ..Request::default()
        };
        let recent = read(&api, &request, None).await;
        assert_eq!(recent.status, Status::Enabled(Some(EPOCH.into())));
        assert_eq!(recent.records.len(), 256);
        assert_eq!(recent.records[0].seq, 256);
        assert_eq!(recent.records[255].seq, 1);
        let changed = read(&api, &request, None).await;
        assert_eq!(changed.status, Status::Enabled(Some(NEXT_EPOCH.into())));
        assert!(changed.records.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn results_follow_confirmed_session_switch_and_keep_dns_cache_separate() {
        let (api, server) = controller(vec![
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(EPOCH, false, vec![], None)),
            Response("GET /dns/results?limit=128&search=fixture.test HTTP/1.1", "200 OK",
                json!([{"name":"fixture.test", "ips":["192.0.2.2"], "ttl":5}])),
            Response("PATCH /connections/history HTTP/1.1", "200 OK", json!({"requested":true, "enabled":true, "epoch":NEXT_EPOCH})),
            Response("GET /connections/history?limit=128 HTTP/1.1", "200 OK", page(NEXT_EPOCH, true, entries((1..=2).rev()), None)),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(NEXT_EPOCH, true, vec![], None)),
            Response("GET /dns/results?limit=128&search=fixture.test HTTP/1.1", "200 OK",
                json!([{"name":"fixture.test", "ips":["192.0.2.2"], "ttl":5, "from_server":"resolver.test"}])),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(NEXT_EPOCH, true, vec![], None)),
            Response("GET /connections/live HTTP/1.1", "200 OK",
                json!({"id":"live", "diagnostic":{"outcome":"connected", "outbound":"live-node", "dns":null}})),
            Response("PATCH /connections/history HTTP/1.1", "200 OK", json!({"requested":false, "enabled":false, "epoch":EPOCH})),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(EPOCH, false, vec![], None)),
            Response("GET /dns/results?limit=128&search=fixture.test HTTP/1.1", "200 OK",
                json!([{"name":"fixture.test", "ips":["192.0.2.2"], "ttl":5, "from_server":"resolver.test"}])),
        ]).await;
        let dns = Request {
            view: View::Dns,
            search: "fixture.test".into(),
            ..Request::default()
        };
        assert_eq!(read(&api, &dns, None).await.status, Status::Disabled);
        assert!(api.set_request_diagnostics(true).await.unwrap());
        let failed = Request {
            view: View::Failed,
            search: "FIXTURE.APP".into(),
            ..Request::default()
        };
        let failed = read(&api, &failed, None).await.rows(Language::English);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].id, "2");
        assert_eq!(failed[0].meta, "fixture-node");
        let cache = read(&api, &dns, None).await.rows(Language::English);
        assert_eq!(cache.len(), 1);
        assert!(cache[0].id.is_empty());
        assert_eq!(cache[0].detail, "192.0.2.2");
        assert_eq!(cache[0].meta, "resolver.test · TTL 5 s");
        let active = read(&api, &Request::default(), Some("live"))
            .await
            .active
            .unwrap()
            .unwrap();
        assert_eq!(active.outbound.as_deref(), Some("live-node"));
        assert!(active.dns.is_none());
        assert!(!api.set_request_diagnostics(false).await.unwrap());
        let after_off = read(&api, &dns, None).await;
        assert_eq!(after_off.status, Status::Disabled);
        assert!(after_off.records.is_empty());
        assert_eq!(after_off.rows(Language::English), cache);
        server.await.unwrap();
    }

    #[test]
    fn rendered_switches_require_the_same_ready_core_generation() {
        let (context, _) = watch::channel(CoreContext::default());
        assert!(context.borrow().permits_switch("0"));
        assert!(!context.borrow().permits_switch(""));
        let change = CoreContext::begin_change(&context);
        assert!(!context.borrow().permits_switch("0"));
        assert!(!context.borrow().permits_switch("1"));
        drop(change);
        assert!(!context.borrow().permits_switch("0"));
        assert!(context.borrow().permits_switch("1"));
    }

    #[tokio::test]
    async fn dns_cache_filters_even_when_history_is_off_or_cannot_be_read() {
        for (http, history, expected) in [
            ("200 OK", page(EPOCH, false, vec![], None), Status::Disabled),
            (
                "400 Bad Request",
                json!({"message":"Body invalid"}),
                Status::Unsupported,
            ),
            (
                "503 Service Unavailable",
                json!({"message":"History temporarily unavailable"}),
                Status::Unavailable,
            ),
        ] {
            let (api, server) = controller(vec![
                Response("GET /connections/history?limit=1 HTTP/1.1", http, history),
                Response(
                    "GET /dns/results?limit=128&search=192.0.2.42 HTTP/1.1",
                    "200 OK",
                    json!([{"name":"cache.fixture.test","ips":["192.0.2.42"],"ttl":30}]),
                ),
            ])
            .await;
            let sample = read(
                &api,
                &Request {
                    view: View::Dns,
                    search: " 192.0.2.42 ".into(),
                    ..Request::default()
                },
                None,
            )
            .await;
            assert_eq!(sample.status, expected);
            assert_eq!(sample.snapshot, SnapshotStatus::Ready);
            let rows = sample.rows(Language::English);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].title, "cache.fixture.test");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unavailable_dns_still_allows_disabling_confirmed_recording() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, vec![], None),
            ),
            Response(
                "GET /dns/results?limit=128 HTTP/1.1",
                "503 Service Unavailable",
                json!({"message":"DNS cache unavailable"}),
            ),
            Response(
                "PATCH /connections/history HTTP/1.1",
                "200 OK",
                json!({"requested":false, "enabled":false, "epoch":NEXT_EPOCH}),
            ),
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(NEXT_EPOCH, false, vec![], None),
            ),
        ])
        .await;
        let request = Request {
            view: View::Dns,
            ..Request::default()
        };
        let sample = read(&api, &request, None).await;
        assert_eq!(sample.status, Status::Enabled(Some(EPOCH.into())));
        assert_eq!(sample.snapshot, SnapshotStatus::Unavailable);
        assert!(sample.rows(Language::English).is_empty());
        assert!(!api.set_request_diagnostics(false).await.unwrap());
        assert_eq!(
            read(&api, &Request::default(), None).await.status,
            Status::Disabled
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unavailable_live_notes_preserve_confirmed_recording() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, vec![], None),
            ),
            Response(
                "GET /connections/live HTTP/1.1",
                "503 Service Unavailable",
                json!({"message":"Live notes unavailable"}),
            ),
        ])
        .await;
        let sample = read(&api, &Request::default(), Some("live")).await;
        assert_eq!(sample.status, Status::Enabled(Some(EPOCH.into())));
        assert_eq!(sample.snapshot, SnapshotStatus::Unavailable);
        assert!(sample.active.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_late_dns_response_from_the_previous_resolver_context_is_stale() {
        let (arrived, request_arrived) = oneshot::channel();
        let (resume, send_response) = oneshot::channel();
        let (api, server) = controller_pausing(
            vec![
                Response(
                    "GET /connections/history?limit=1 HTTP/1.1",
                    "200 OK",
                    page(EPOCH, true, vec![], None),
                ),
                Response(
                    "GET /dns/results?limit=128 HTTP/1.1",
                    "200 OK",
                    json!([{"name":"fixture.test", "ips":["192.0.2.2"], "ttl":5}]),
                ),
            ],
            Some((1, arrived, send_response)),
        )
        .await;
        let request = Request {
            view: View::Dns,
            ..Request::default()
        };
        let previous = CoreContext::default();
        let (send, receive) = watch::channel(previous);
        let pending = tokio::spawn(async move { read(&api, &request, None).await });
        tokio::time::timeout(Duration::from_secs(3), request_arrived)
            .await
            .unwrap()
            .unwrap();
        let reload = CoreContext::begin_change(&send);
        assert!(!receive.borrow().permits(previous));
        assert!(!receive.borrow().ready());
        drop(reload);
        resume.send(()).unwrap();
        let delayed = pending.await.unwrap();
        assert_eq!(delayed.status, Status::Enabled(Some(EPOCH.into())));
        assert_eq!(delayed.rows(Language::English)[0].detail, "192.0.2.2");
        assert!(receive.borrow().ready());
        assert!(!receive.borrow().permits(previous));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_read_failure_uses_confirmed_status_in_the_same_context() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, vec![], None),
            ),
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "503 Service Unavailable",
                json!({"message":"History temporarily unavailable"}),
            ),
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(NEXT_EPOCH, false, vec![], None),
            ),
        ])
        .await;
        let request = Request::default();
        let previous = read(&api, &request, None).await;
        let mut failed = read(&api, &request, None).await;
        failed.retain_confirmed_status(&Status::Checking);
        assert_eq!(failed.status, Status::Unavailable);
        failed.retain_confirmed_status(&previous.status);
        assert_eq!(failed.status, Status::Enabled(Some(EPOCH.into())));
        assert_eq!(failed.snapshot, SnapshotStatus::Unavailable);

        let mut disabled = read(&api, &request, None).await;
        disabled.retain_confirmed_status(&previous.status);
        assert_eq!(disabled.status, Status::Disabled);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn direct_route_protection_rejection_leaves_recording_enabled() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, vec![], None),
            ),
            Response("GET /proxies HTTP/1.1", "200 OK", json!({"proxies":{}})),
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, vec![], None),
            ),
        ])
        .await;
        let request = Request::default();
        let recording = Status::Enabled(Some(EPOCH.into()));
        assert_eq!(read(&api, &request, None).await.status, recording);
        let error = crate::startup_protection::prepare_enable(
            &api,
            &Settings::default(),
            "rules: ['MATCH,DIRECT']\n",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("代理节点"), "{error:#}");
        assert_eq!(read(&api, &request, None).await.status, recording);
        server.await.unwrap();
    }
}
