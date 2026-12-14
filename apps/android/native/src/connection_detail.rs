use crate::messages;
use peko_mobile_runtime::core::{
    api::{Connection, ConnectionDiagnostic, ConnectionDns, ConnectionOutcome, RecordedConnection},
    config::Language,
    connection::{detail_values_in, hostname},
};
use tokio::{sync::watch, task::JoinHandle};

pub(crate) const CONNECTIONS_PAGE: i32 = 3;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Selection {
    pub(crate) id: String,
    pub(crate) request: i32,
}

impl Selection {
    pub(crate) fn matches(&self, id: &str, request: i32) -> bool {
        self.id == id && self.request == request
    }
}

pub(crate) fn dismiss(visible: &watch::Sender<Option<Selection>>, id: &str, request: i32) {
    visible.send_if_modified(|current| {
        if current
            .as_ref()
            .is_some_and(|current| current.matches(id, request))
        {
            *current = None;
            true
        } else {
            false
        }
    });
}

pub(crate) fn discard_hidden(
    detail: &mut Option<Detail>,
    address_job: &mut Option<JoinHandle<()>>,
    visible: Option<&Selection>,
) {
    if detail
        .as_ref()
        .is_some_and(|detail| Some(&detail.selection) != visible)
    {
        *detail = None;
        if let Some(job) = address_job.take() {
            job.abort();
        }
    }
}

pub(crate) fn accept_address(
    detail: &mut Option<Detail>,
    address_job: &mut Option<JoinHandle<()>>,
    visible: Option<&Selection>,
    selection: &Selection,
    request: &AddressRequest,
    value: String,
) -> bool {
    if Some(selection) != visible
        || !detail
            .as_mut()
            .is_some_and(|detail| detail.record_address(selection, request, value))
    {
        return false;
    }
    *address_job = None;
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Unavailable,
    Loading,
    Available,
    Ended,
    Recorded,
}

enum Observation {
    Unavailable,
    Loading,
    Available(Box<Connection>),
    Ended,
    Recorded(Box<RecordedConnection>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AddressRequest {
    pub(crate) host: String,
    generation: u64,
}

struct Address {
    request: AddressRequest,
    value: String,
}

pub(crate) struct Detail {
    pub(crate) selection: Selection,
    observation: Observation,
    address: Option<Address>,
    address_generation: u64,
    diagnostic: Option<Option<ConnectionDiagnostic>>,
}

impl Detail {
    pub(crate) fn new(selection: Selection) -> Self {
        Self {
            selection,
            observation: Observation::Loading,
            address: None,
            address_generation: 0,
            diagnostic: None,
        }
    }

    pub(crate) fn from_record(selection: Selection, record: Option<&RecordedConnection>) -> Self {
        let mut detail = Self::new(selection);
        detail.observation = record.map_or(Observation::Ended, |record| {
            Observation::Recorded(Box::new(record.clone()))
        });
        detail
    }

    pub(crate) fn status(&self) -> Status {
        match self.observation {
            Observation::Unavailable => Status::Unavailable,
            Observation::Loading => Status::Loading,
            Observation::Available(_) => Status::Available,
            Observation::Ended => Status::Ended,
            Observation::Recorded(_) => Status::Recorded,
        }
    }

    pub(crate) fn selection_for_refresh(&self, page: i32) -> Option<Selection> {
        (page == CONNECTIONS_PAGE && !matches!(self.status(), Status::Ended | Status::Recorded))
            .then(|| self.selection.clone())
    }

    pub(crate) fn confirm(&mut self, selection: &Selection, connections: &[Connection]) -> bool {
        if self.selection != *selection || matches!(self.status(), Status::Ended | Status::Recorded)
        {
            return false;
        }
        self.observation = connections
            .iter()
            .find(|connection| connection.id.as_ref() == selection.id)
            .map_or(Observation::Ended, |connection| {
                Observation::Available(Box::new(connection.clone()))
            });
        if self.address_host().is_none() {
            self.address = None;
        }
        true
    }

    pub(crate) fn refresh_failed(&mut self, selection: &Selection) {
        if self.selection == *selection && self.status() == Status::Loading {
            self.observation = Observation::Unavailable;
        }
    }

    pub(crate) fn core_stopped(&mut self) {
        self.clear_diagnostics();
        if self.status() != Status::Ended {
            self.observation = Observation::Unavailable;
            self.address = None;
        }
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) fn set_diagnostic(
        &mut self,
        selection: &Selection,
        diagnostic: Option<ConnectionDiagnostic>,
    ) {
        if self.selection == *selection
            && !matches!(self.status(), Status::Recorded | Status::Ended)
        {
            self.diagnostic = Some(diagnostic);
        }
    }

    pub(crate) fn clear_diagnostics(&mut self) {
        self.diagnostic = None;
        if self.status() == Status::Recorded {
            self.observation = Observation::Ended;
        }
    }

    #[cfg(target_os = "android")]
    pub(crate) fn clear_resolved_address(&mut self) {
        self.address = None;
    }

    pub(crate) fn wait_for_close_confirmation(&mut self, id: &str) {
        if self.selection.id == id {
            self.wait_for_all_close_confirmation();
        }
    }

    pub(crate) fn wait_for_all_close_confirmation(&mut self) {
        if self.status() == Status::Available {
            self.observation = Observation::Loading;
            self.address = None;
        }
    }

    fn address_host(&self) -> Option<&str> {
        let Observation::Available(connection) = &self.observation else {
            return None;
        };
        let host = hostname(connection).trim_end_matches('.');
        (connection.metadata.destination_ip.is_empty() && !host.is_empty()).then_some(host)
    }

    pub(crate) fn needs_address(&self) -> bool {
        self.address_host().is_some()
    }

    pub(crate) fn begin_address(&mut self) -> Option<AddressRequest> {
        let host = self.address_host()?;
        if self
            .address
            .as_ref()
            .is_some_and(|address| address.request.host == host)
        {
            return None;
        }
        let host = host.to_owned();
        self.address_generation = self.address_generation.wrapping_add(1);
        let request = AddressRequest {
            host,
            generation: self.address_generation,
        };
        self.address = Some(Address {
            request: request.clone(),
            value: String::new(),
        });
        Some(request)
    }

    pub(crate) fn record_address(
        &mut self,
        selection: &Selection,
        request: &AddressRequest,
        value: String,
    ) -> bool {
        if self.selection != *selection
            || self.address_host() != Some(request.host.as_str())
            || !self
                .address
                .as_ref()
                .is_some_and(|address| address.request == *request)
        {
            return false;
        }
        self.address = Some(Address {
            request: request.clone(),
            value,
        });
        true
    }

    pub(crate) fn values(&self, language: Language) -> Option<Vec<(&'static str, String)>> {
        let mut values = self.base_values(language, true)?;
        values.extend(self.diagnostic_values(language));
        Some(values)
    }

    #[cfg(target_os = "android")]
    pub(crate) fn copy_values(
        &self,
        language: Language,
        context_current: bool,
    ) -> Option<Vec<(&'static str, String)>> {
        if context_current {
            self.values(language)
        } else if self.status() == Status::Available {
            self.base_values(language, false)
        } else {
            None
        }
    }

    fn base_values(
        &self,
        language: Language,
        use_resolved_address: bool,
    ) -> Option<Vec<(&'static str, String)>> {
        if let Observation::Recorded(record) = &self.observation {
            return Some(detail_values_in(&record.connection, "", language));
        }
        let Observation::Available(connection) = &self.observation else {
            return None;
        };
        let resolved = self
            .address
            .as_ref()
            .filter(|address| {
                use_resolved_address && self.address_host() == Some(address.request.host.as_str())
            })
            .map_or("", |address| address.value.as_str());
        Some(detail_values_in(connection, resolved, language))
    }

    fn diagnostic_values(&self, language: Language) -> Vec<(&'static str, String)> {
        if let Observation::Recorded(record) = &self.observation {
            let mut values = diagnostic_values(record.diagnostic.as_ref(), language).to_vec();
            let elapsed = record.elapsed().map_or_else(
                || messages::connection_diagnostic_unknown(language).into(),
                |elapsed| format!("{} ms", elapsed.as_millis()),
            );
            values.push((messages::connection_diagnostic_elapsed(language), elapsed));
            values
        } else {
            self.diagnostic
                .as_ref()
                .map_or_else(Vec::new, |diagnostic| {
                    diagnostic_values(diagnostic.as_ref(), language).into()
                })
        }
    }
}

pub(crate) fn outcome_label(outcome: ConnectionOutcome, language: Language) -> &'static str {
    match outcome {
        ConnectionOutcome::Routing => messages::connection_diagnostic_routing(language),
        ConnectionOutcome::Dialing => messages::connection_diagnostic_dialing(language),
        ConnectionOutcome::Connected => messages::connection_diagnostic_connected(language),
        ConnectionOutcome::Rejected => messages::connection_diagnostic_rejected(language),
        ConnectionOutcome::RouteFailed => messages::connection_diagnostic_route_failed(language),
        ConnectionOutcome::DialFailed => messages::connection_diagnostic_dial_failed(language),
        ConnectionOutcome::RelayFailed => messages::connection_diagnostic_relay_failed(language),
        ConnectionOutcome::Cancelled => messages::connection_diagnostic_cancelled(language),
    }
}

fn diagnostic_values(
    diagnostic: Option<&ConnectionDiagnostic>,
    language: Language,
) -> [(&'static str, String); 4] {
    let unknown = messages::connection_diagnostic_unknown(language);
    let policy = diagnostic.and_then(|value| value.policy.as_deref());
    let outbound = diagnostic.and_then(|value| value.outbound.as_deref());
    let dns = match diagnostic.and_then(|value| value.dns.as_ref()) {
        Some(ConnectionDns::Resolved { answers }) if !answers.is_empty() => answers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        Some(ConnectionDns::Resolved { .. } | ConnectionDns::NoAnswer) => {
            messages::connection_diagnostic_no_dns_answer(language).into()
        }
        Some(ConnectionDns::Failed) => messages::connection_diagnostic_dns_failed(language).into(),
        None => unknown.into(),
    };
    let outcome = diagnostic.map_or(unknown, |value| outcome_label(value.outcome, language));
    [
        (
            messages::connection_diagnostic_result(language),
            outcome.into(),
        ),
        (
            messages::connection_diagnostic_policy(language),
            policy
                .filter(|value| !value.is_empty())
                .unwrap_or(unknown)
                .into(),
        ),
        (
            messages::connection_diagnostic_outbound(language),
            outbound
                .filter(|value| !value.is_empty())
                .unwrap_or(unknown)
                .into(),
        ),
        (messages::connection_diagnostic_dns(language), dns),
    ]
}

#[cfg(any(target_os = "android", all(test, feature = "mobile-ui-tests")))]
pub(crate) mod ui {
    use super::{Detail, Language, Selection, Status};
    #[cfg(target_os = "android")]
    use crate::android::{
        AndroidWindow, ConnectionDetailSnapshot, ConnectionDetailStatus, DetailItem, MobileData,
        MobileView,
    };
    use crate::list_presentation::ui::stable;
    #[cfg(not(target_os = "android"))]
    use crate::test_ui::{
        AndroidWindow, ConnectionDetailSnapshot, ConnectionDetailStatus, DetailItem, MobileData,
        MobileView,
    };
    use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

    pub(crate) struct Projection {
        selection: Selection,
        status: Status,
        rows: Vec<(&'static str, String)>,
        diagnostics: Vec<(&'static str, String)>,
    }

    impl Projection {
        pub(crate) fn new(detail: &Detail, language: Language) -> Self {
            Self {
                selection: detail.selection.clone(),
                status: detail.status(),
                rows: detail.base_values(language, true).unwrap_or_default(),
                diagnostics: detail.diagnostic_values(language),
            }
        }

        pub(crate) fn apply(
            mut self,
            ui: &AndroidWindow,
            context_current: bool,
            diagnostics_current: bool,
        ) {
            if ui.get_current_detail() != 5
                || !self.selection.matches(
                    ui.get_selected_id().as_str(),
                    ui.global::<MobileView>().get_connection_detail_request(),
                )
            {
                return;
            }
            let status = match self.status {
                Status::Unavailable => ConnectionDetailStatus::Unavailable,
                Status::Loading => ConnectionDetailStatus::Loading,
                Status::Available if !context_current => {
                    self.rows.clear();
                    ConnectionDetailStatus::Loading
                }
                Status::Available => ConnectionDetailStatus::Available,
                Status::Ended => ConnectionDetailStatus::Ended,
                Status::Recorded if !diagnostics_current => {
                    self.rows.clear();
                    ConnectionDetailStatus::Ended
                }
                Status::Recorded => ConnectionDetailStatus::Recorded,
            };
            if context_current
                && diagnostics_current
                && matches!(
                    status,
                    ConnectionDetailStatus::Available | ConnectionDetailStatus::Recorded
                )
            {
                self.rows.extend(self.diagnostics);
            }
            let rows = self
                .rows
                .into_iter()
                .map(|(label, value)| DetailItem {
                    label: label.into(),
                    value: if value.is_empty() {
                        "—".into()
                    } else {
                        value.into()
                    },
                })
                .collect::<Vec<_>>();
            let rows = ModelRc::new(VecModel::from(rows));
            let data = ui.global::<MobileData>();
            let previous = data.get_connection_detail();
            let rows = if self
                .selection
                .matches(previous.id.as_str(), previous.request)
                && previous.status == status
            {
                stable(previous.rows, rows)
            } else {
                rows
            };
            data.set_connection_detail(ConnectionDetailSnapshot {
                id: self.selection.id.into(),
                request: self.selection.request,
                status,
                rows,
            });
        }
    }

    pub(crate) fn begin_loading(ui: &AndroidWindow, id: SharedString, request: i32) {
        ui.global::<MobileData>()
            .set_connection_detail(ConnectionDetailSnapshot {
                id,
                request,
                status: ConnectionDetailStatus::Loading,
                rows: Default::default(),
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_mobile_runtime::core::api::Metadata;

    fn selection(id: &str, request: i32) -> Selection {
        Selection {
            id: id.into(),
            request,
        }
    }

    fn connection(id: &str, host: &str) -> Connection {
        Connection {
            id: id.into(),
            metadata: Metadata {
                host: host.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn finished_details_report_only_the_recorded_outbound_and_dns() {
        let current = selection("flow", 3);
        let mut connection = connection("flow", "request.test");
        connection.start = "2026-12-08T12:00:00Z".into();
        connection.chains = vec!["last-chain-member".into(), "route-group".into()];
        let mut record = RecordedConnection {
            seq: 1,
            connection,
            diagnostic: Some(ConnectionDiagnostic {
                outcome: ConnectionOutcome::DialFailed,
                policy: Some("selected-group".into()),
                outbound: Some("dialed-node".into()),
                dns: Some(ConnectionDns::Resolved {
                    answers: vec!["192.0.2.2".parse().unwrap()],
                }),
            }),
            end: Some("2026-12-08T12:00:00.125Z".into()),
        };
        let detail = Detail::from_record(current.clone(), Some(&record));
        assert_eq!(detail.status(), Status::Recorded);
        let values = detail.values(Language::English).unwrap();
        assert!(values.contains(&("Matched policy", "selected-group".into())));
        assert!(values.contains(&("Actual outbound", "dialed-node".into())));
        assert!(values.contains(&("Connection DNS", "192.0.2.2".into())));
        assert!(values.contains(&("Result", "Dial failed".into())));
        assert!(values.contains(&("Elapsed", "125 ms".into())));
        assert!(!detail.needs_address());
        assert!(detail.selection_for_refresh(CONNECTIONS_PAGE).is_none());

        let diagnostic = record.diagnostic.as_mut().unwrap();
        diagnostic.outbound = None;
        diagnostic.dns = None;
        let mut detail = Detail::from_record(current, Some(&record));
        let values = detail.values(Language::English).unwrap();
        assert!(values.contains(&("Actual outbound", "Unknown".into())));
        assert!(values.contains(&("Connection DNS", "Unknown".into())));
        detail.clear_diagnostics();
        assert_eq!(detail.status(), Status::Ended);
        assert!(detail.values(Language::English).is_none());
    }

    #[test]
    fn diagnostics_for_a_previous_live_detail_do_not_change_the_current_detail() {
        let current = selection("flow", 4);
        let mut detail = Detail::new(current.clone());
        detail.confirm(&current, &[connection("flow", "request.test")]);
        let previous = selection("flow", 3);
        let diagnostic = ConnectionDiagnostic {
            outcome: ConnectionOutcome::Connected,
            policy: Some("policy".into()),
            outbound: Some("node".into()),
            dns: None,
        };
        detail.set_diagnostic(&previous, Some(diagnostic.clone()));
        assert!(
            !detail
                .values(Language::English)
                .unwrap()
                .iter()
                .any(|(label, _)| *label == "Actual outbound")
        );
        detail.set_diagnostic(&current, Some(diagnostic));
        assert!(
            detail
                .values(Language::English)
                .unwrap()
                .contains(&("Actual outbound", "node".into()))
        );
        detail.clear_diagnostics();
        assert_eq!(detail.status(), Status::Available);
        detail.wait_for_close_confirmation("flow");
        assert_eq!(detail.status(), Status::Loading);
    }

    #[test]
    fn only_a_complete_refresh_for_the_current_request_can_confirm_the_end() {
        let current = selection("current", 3);
        let mut detail = Detail::new(current.clone());
        assert_eq!(detail.status(), Status::Loading);
        assert!(detail.values(Language::English).is_none());
        assert!(current.matches("current", 3));
        assert!(!current.matches("previous", 3));
        assert!(!current.matches("current", 2));
        assert!(!detail.confirm(&selection("previous", 3), &[]));
        assert!(!detail.confirm(&selection("current", 2), &[]));
        assert_eq!(detail.status(), Status::Loading);

        detail.refresh_failed(&current);
        assert_eq!(detail.status(), Status::Unavailable);
        let mut full: Vec<_> = (0..55)
            .map(|index| connection(&index.to_string(), ""))
            .collect();
        full.push(connection("current", "current.test"));
        detail.confirm(&current, &full);
        assert_eq!(detail.status(), Status::Available);
        let preview = &full[..50];
        for page in [0, -1] {
            if let Some(selection) = detail.selection_for_refresh(page) {
                detail.confirm(&selection, preview);
            }
            assert_eq!(detail.status(), Status::Available);
        }
        detail.refresh_failed(&current);
        assert_eq!(detail.status(), Status::Available);
        let sampled = detail.selection_for_refresh(CONNECTIONS_PAGE).unwrap();
        assert!(detail.confirm(&sampled, &full[..55]));
        assert_eq!(detail.status(), Status::Ended);
        assert!(detail.values(Language::English).is_none());
        assert!(detail.selection_for_refresh(CONNECTIONS_PAGE).is_none());
        detail.core_stopped();
        assert_eq!(detail.status(), Status::Ended);
    }

    #[test]
    fn close_waits_for_controllers_next_full_snapshot_and_core_stop_is_unavailable() {
        let current = selection("current", 3);
        let mut detail = Detail::new(current.clone());
        let full = [connection("current", "current.test")];
        detail.confirm(&current, &full);
        detail.wait_for_close_confirmation("other");
        assert_eq!(detail.status(), Status::Available);
        detail.wait_for_close_confirmation("current");
        assert_eq!(detail.status(), Status::Loading);
        assert!(detail.values(Language::English).is_none());
        detail.confirm(&current, &full);
        assert_eq!(detail.status(), Status::Available);
        detail.core_stopped();
        assert_eq!(detail.status(), Status::Unavailable);
        detail.confirm(&current, &[]);
        assert_eq!(detail.status(), Status::Ended);
    }

    #[test]
    fn a_resolver_result_matches_the_request_id_and_current_hostname() {
        let current = selection("same", 3);
        let mut detail = Detail::new(current.clone());
        detail.confirm(&current, &[connection("same", "before.test")]);
        let before = detail.begin_address().unwrap();
        assert_eq!(before.host, "before.test");
        assert!(detail.begin_address().is_none());
        assert!(!detail.record_address(&selection("same", 2), &before, "192.0.2.1".into()));
        assert!(!detail.record_address(&selection("other", 3), &before, "192.0.2.1".into()));
        detail.confirm(&current, &[connection("same", "after.test")]);
        assert!(!detail.record_address(&current, &before, "192.0.2.1".into()));
        let after = detail.begin_address().unwrap();
        assert_eq!(after.host, "after.test");
        assert!(detail.record_address(&current, &after, "192.0.2.2".into()));
        let values = detail.values(Language::English).unwrap();
        assert!(values.contains(&("Destination IP", "192.0.2.2".into())));
        assert!(values.contains(&("Connection ID", "same".into())));
        let mut with_address = connection("same", "after.test");
        with_address.metadata.destination_ip = "192.0.2.3".into();
        assert!(detail.confirm(&current, &[with_address]));
        assert!(!detail.needs_address());
        assert!(!detail.record_address(&current, &after, "192.0.2.2".into()));
    }

    #[tokio::test]
    async fn stale_dns_for_the_same_connection_keeps_the_new_request_cancellable() {
        let current = selection("same", 3);
        let mut detail = Detail::new(current.clone());
        let full = [connection("same", "same.test")];
        detail.confirm(&current, &full);
        let old = detail.begin_address().unwrap();
        detail.wait_for_close_confirmation("same");
        assert_eq!(detail.status(), Status::Loading);
        detail.confirm(&current, &full);
        let new = detail.begin_address().unwrap();
        assert_ne!(old, new);

        let (resolver, closed) = tokio::sync::oneshot::channel::<()>();
        let mut address_job = Some(tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(resolver);
        }));
        let mut detail = Some(detail);
        assert!(!accept_address(
            &mut detail,
            &mut address_job,
            Some(&current),
            &current,
            &old,
            "192.0.2.1".into(),
        ));
        assert!(address_job.is_some());
        assert!(
            !detail
                .as_ref()
                .unwrap()
                .values(Language::English)
                .unwrap()
                .contains(&("Destination IP", "192.0.2.1".into()))
        );
        discard_hidden(&mut detail, &mut address_job, None);
        assert!(address_job.is_none());
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), closed)
                .await
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn closing_all_disables_detail_actions_until_a_full_refresh_confirms_the_result() {
        let current = selection("current", 3);
        let mut detail = Detail::new(current.clone());
        detail.confirm(&current, &[connection("current", "current.test")]);
        detail.wait_for_all_close_confirmation();
        assert_eq!(detail.status(), Status::Loading);
        assert!(detail.values(Language::English).is_none());
        detail.refresh_failed(&current);
        assert_eq!(detail.status(), Status::Unavailable);
        assert!(detail.values(Language::English).is_none());
        detail.confirm(&current, &[]);
        assert_eq!(detail.status(), Status::Ended);
        assert!(detail.values(Language::English).is_none());
    }

    #[tokio::test]
    async fn dismissing_the_visible_request_drops_its_detail_and_cancels_dns() {
        let current = selection("same", 3);
        let (shown, mut visible) = watch::channel(Some(current.clone()));
        let mut detail = Some(Detail::new(current.clone()));
        let (resolver, closed) = tokio::sync::oneshot::channel::<()>();
        let mut address_job = Some(tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(resolver);
        }));

        dismiss(&shown, "same", 2);
        dismiss(&shown, "other", 3);
        assert!(!visible.has_changed().unwrap());
        assert!(!address_job.as_ref().unwrap().is_finished());

        dismiss(&shown, "same", 3);
        visible.changed().await.unwrap();
        discard_hidden(&mut detail, &mut address_job, visible.borrow().as_ref());
        assert!(detail.is_none());
        assert!(address_job.is_none());
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), closed)
                .await
                .unwrap()
                .is_err()
        );

        let reopened = selection("same", 4);
        shown.send_replace(Some(reopened.clone()));
        dismiss(&shown, "same", 3);
        let mut detail = Some(Detail::new(reopened.clone()));
        discard_hidden(
            &mut detail,
            &mut address_job,
            visible.borrow_and_update().as_ref(),
        );
        let detail = detail.as_mut().unwrap();
        assert!(detail.selection.matches("same", 4));
        assert!(!detail.confirm(&current, &[]));
        let old = AddressRequest {
            host: "old.test".into(),
            generation: 1,
        };
        assert!(!detail.record_address(&current, &old, "192.0.2.1".into()));
    }

    #[cfg(all(not(target_os = "android"), feature = "mobile-ui-tests"))]
    #[test]
    fn opening_from_home_publishes_loading_before_slint_opens_the_detail() {
        use crate::test_ui::{
            AndroidWindow, ConnectionDetailStatus, MobileActions, MobileData, MobileIntent,
            MobileView,
        };
        use slint::{
            ComponentHandle,
            platform::{
                Platform, PlatformError, WindowAdapter,
                software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
            },
        };
        use std::rc::Rc;

        struct Headless;
        impl Platform for Headless {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
        }

        slint::platform::set_platform(Box::new(Headless)).unwrap();
        let window = AndroidWindow::new().unwrap();
        let view = window.global::<MobileView>();
        let weak = window.as_weak();
        window
            .global::<MobileActions>()
            .on_request(move |intent, id, sequence| {
                if intent == MobileIntent::ConnectionDetail {
                    let window = weak.upgrade().unwrap();
                    assert_eq!(window.get_current_detail(), 0);
                    assert_eq!(window.get_current_page(), CONNECTIONS_PAGE);
                    ui::begin_loading(&window, id, sequence.as_str().parse().unwrap());
                }
            });
        assert_eq!(window.get_current_page(), 0);
        view.invoke_navigate(CONNECTIONS_PAGE);
        view.invoke_open_connection("home-row".into());
        assert_eq!(window.get_current_detail(), 5);
        let snapshot = window.global::<MobileData>().get_connection_detail();
        assert_eq!(snapshot.status, ConnectionDetailStatus::Loading);
        assert_eq!(snapshot.id.as_str(), "home-row");
        assert_eq!(snapshot.request, view.get_connection_detail_request());
    }
}
