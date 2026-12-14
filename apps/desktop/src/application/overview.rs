//! Home-page network overview: host addresses, exit IP, DNS and common-service
//! reachability. Local reads run without the core; probes need the local proxy.
use super::presentation::model;
use super::*;
use futures_util::FutureExt;
use peko::overview as probes;
use peko_desktop_protocol::{OverviewItem, Text as SharedString, UiData};

/// Resolved with the system resolver to show whether DNS works and how fast.
const DNS_HOST: &str = "github.com";
/// Results older than this are measured again when the home page is open.
const STALE: Duration = Duration::from_secs(180);
/// A node switch changes the exit; wait this long between automatic reruns.
const NODE_DEBOUNCE: Duration = Duration::from_secs(5);

type Probe<T> = Option<Result<T, String>>;

#[derive(Default)]
struct ProbeState {
    generation: u64,
    started: Option<std::time::Instant>,
    dirty: bool,
    aborter: Option<AbortHandle>,
    running: bool,
    node: String,
    pending: usize,
}

impl ProbeState {
    fn busy(&self) -> bool {
        self.pending > 0
    }

    fn invalidate(&mut self) {
        if let Some(handle) = self.aborter.take() {
            handle.abort();
        }
        self.generation = self.generation.wrapping_add(1);
        self.pending = 0;
        self.dirty = true;
    }

    fn begin(&mut self, running: bool, node: String) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.started = Some(std::time::Instant::now());
        self.dirty = false;
        self.running = running;
        self.node = node;
        self.generation
    }

    fn complete(&mut self, generation: u64) -> bool {
        if generation != self.generation {
            return false;
        }
        self.pending = self.pending.saturating_sub(1);
        if self.pending == 0 {
            self.aborter = None;
        }
        true
    }

    fn due(&self, running: bool, node: &str) -> bool {
        let Some(started) = self.started else {
            return true;
        };
        !self.busy()
            && (started.elapsed() > STALE
                || ((self.dirty || running != self.running || (running && node != self.node))
                    && started.elapsed() >= NODE_DEBOUNCE))
    }
}

#[derive(Default)]
pub(super) struct Overview {
    network: ProbeState,
    services_state: ProbeState,
    pub(super) host: Probe<platform::HostInfo>,
    pub(super) dns: Probe<(Vec<String>, u128)>,
    pub(super) exit: Probe<ip_check::CheckResult>,
    pub(super) services: Vec<Probe<probes::Status>>,
}

impl Overview {
    pub(super) fn busy(&self) -> bool {
        self.network.busy() || self.services_state.busy()
    }

    fn invalidate_network(&mut self) {
        self.network.invalidate();
        self.host = None;
        self.dns = None;
        self.exit = None;
    }

    fn invalidate_services(&mut self) {
        self.services_state.invalidate();
        self.services.clear();
    }

    /// Forget results that no longer describe the current network.
    pub(super) fn invalidate(&mut self) {
        self.invalidate_network();
        self.invalidate_services();
    }
}

impl App {
    fn can_refresh_overview(&self) -> bool {
        self.page == Page::Home && self.visible && !self.busy && !self.working && !self.exiting
    }

    /// Start runs when the visible home page has missing or stale measurements.
    pub(super) fn overview_tick(&mut self) -> Task<Message> {
        if self.page != Page::Home || !self.visible || self.exiting {
            if self.overview.network.busy() {
                self.overview.invalidate_network();
            }
            if self.overview.services_state.busy() {
                self.overview.invalidate_services();
            }
            return Task::none();
        }
        if self.busy || self.working {
            return Task::none();
        }
        let running = self.snapshot.running;
        let node = self.snapshot.active_node.as_deref().unwrap_or("");
        let network_due = !self.overview.network.busy() && self.overview.network.due(running, node);
        let services_due =
            !self.overview.services_state.busy() && self.overview.services_state.due(running, node);
        let mut tasks = Vec::new();
        if network_due {
            tasks.push(self.overview_network_refresh());
        }
        if services_due {
            tasks.push(self.overview_services_refresh());
        }
        Task::batch(tasks)
    }

    pub(super) fn overview_network_refresh(&mut self) -> Task<Message> {
        if !self.can_refresh_overview() || self.overview.network.busy() {
            return Task::none();
        }
        let running = self.snapshot.running;
        let port = self.settings.mixed_port;
        let node = self.snapshot.active_node.clone().unwrap_or_default();
        let overview = &mut self.overview;
        let generation = overview.network.begin(running, node);
        overview.host = None;
        overview.dns = None;
        overview.exit = None;
        let mut tasks = vec![Task::perform(
            async {
                tokio::task::spawn_blocking(platform::host_info)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|result| result.map_err(|e| format!("{e:#}")))
            },
            move |result| Message::OverviewHost(generation, result),
        )];
        if running {
            tasks.push(Task::perform(
                async {
                    probes::dns_lookup(DNS_HOST)
                        .await
                        .map_err(|e| e.to_string())
                },
                move |result| Message::OverviewDns(generation, result),
            ));
            tasks.push(Task::perform(
                async move {
                    ip_check::check("exit-ip", port)
                        .await
                        .map_err(|e| e.to_string())
                },
                move |result| Message::OverviewExit(generation, result),
            ));
        }
        overview.network.pending = tasks.len();
        let (task, handle) = Task::batch(tasks).abortable();
        overview.network.aborter = Some(handle);
        task
    }

    pub(super) fn overview_services_refresh(&mut self) -> Task<Message> {
        if !self.can_refresh_overview() || self.overview.services_state.busy() {
            return Task::none();
        }
        let running = self.snapshot.running;
        let port = self.settings.mixed_port;
        let node = self.snapshot.active_node.clone().unwrap_or_default();
        let overview = &mut self.overview;
        let _generation = overview.services_state.begin(running, node);
        if !running {
            overview.services.clear();
            overview.services_state.pending = 0;
            overview.services_state.aborter = None;
            return Task::none();
        }
        let generation = overview.services_state.generation;
        overview.services = vec![None; probes::TARGETS.len()];
        let checker =
            async move { probes::Checker::new(port).map_err(|error| error.to_string()) }.shared();
        let tasks: Vec<_> = probes::TARGETS
            .iter()
            .enumerate()
            .map(|(index, target)| {
                let url = target.url;
                let checker = checker.clone();
                Task::perform(
                    async move {
                        checker
                            .await?
                            .check(url)
                            .await
                            .map_err(|error| error.to_string())
                    },
                    move |result| Message::OverviewService(generation, index, result),
                )
            })
            .collect();
        overview.services_state.pending = tasks.len();
        let (task, handle) = Task::batch(tasks).abortable();
        overview.services_state.aborter = Some(handle);
        task
    }

    pub(super) fn overview_network_done(
        &mut self,
        generation: u64,
        store: impl FnOnce(&mut Overview),
    ) {
        if self.overview.network.complete(generation) {
            store(&mut self.overview);
        }
    }

    pub(super) fn overview_service_done(
        &mut self,
        generation: u64,
        store: impl FnOnce(&mut Overview),
    ) {
        if self.overview.services_state.complete(generation) {
            store(&mut self.overview);
        }
    }

    pub(super) fn present_overview(&self, data: &UiData) {
        let overview = &self.overview;
        let report = probes::View {
            running: self.snapshot.running,
            network_busy: overview.network.busy(),
            services_busy: overview.services_state.busy(),
            services_dirty: overview.services_state.dirty,
            services_measured: overview.services_state.started.is_some(),
            hidden: self.privacy_hidden,
            runtime: probes::RuntimeSummary::from_settings(&self.settings),
            host: &overview.host,
            dns: &overview.dns,
            exit: &overview.exit,
            services: &overview.services,
        }
        .present_in(self.presentation_language);
        let row = |entry: probes::Item| OverviewItem {
            id: entry.id.into(),
            title: entry.title.into(),
            value: entry.value.into(),
            detail: entry.detail.into(),
            tone: entry.tone,
            delay: entry.delay.into(),
            delay_tone: entry.delay_tone,
            flagged: !entry.flag.is_empty(),
            flag: entry.flag.into(),
            fogged: entry.fogged,
        };
        data.set_overview_network(model(
            data.get_overview_network(),
            report.network.into_iter().map(row).collect(),
        ));
        data.set_overview_services(model(
            data.get_overview_services(),
            report.services.into_iter().map(row).collect(),
        ));
        let status = SharedString::from(report.status.as_str());
        if data.get_overview_status() != status {
            data.set_overview_status(status);
        }
        if data.get_privacy_hidden() != self.privacy_hidden {
            data.set_privacy_hidden(self.privacy_hidden);
        }
        if data.get_overview_network_busy() != report.network_busy {
            data.set_overview_network_busy(report.network_busy);
        }
        if data.get_overview_services_busy() != report.services_busy {
            data.set_overview_services_busy(report.services_busy);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalidating_a_recent_probe_keeps_the_node_debounce() {
        let mut overview = Overview {
            network: ProbeState {
                started: Some(std::time::Instant::now()),
                running: true,
                node: "old".into(),
                pending: 2,
                ..Default::default()
            },
            services_state: ProbeState {
                started: Some(std::time::Instant::now()),
                running: true,
                node: "old".into(),
                pending: 2,
                ..Default::default()
            },
            ..Default::default()
        };
        let net_generation = overview.network.generation;
        let svc_generation = overview.services_state.generation;
        overview.invalidate();
        assert_ne!(overview.network.generation, net_generation);
        assert_ne!(overview.services_state.generation, svc_generation);
        assert!(!overview.busy());
        assert!(!overview.network.due(true, "new"));
        assert!(!overview.services_state.due(true, "new"));
        overview.network.started = Some(std::time::Instant::now() - NODE_DEBOUNCE);
        overview.services_state.started = Some(std::time::Instant::now() - NODE_DEBOUNCE);
        assert!(overview.network.due(true, "new"));
        assert!(overview.services_state.due(true, "new"));
    }

    #[test]
    fn invalidation_aborts_inflight_probes_and_discards_old_results() {
        let (net_handle, _net_registration) = AbortHandle::new_pair();
        let (svc_handle, _svc_registration) = AbortHandle::new_pair();
        let net_observer = net_handle.clone();
        let svc_observer = svc_handle.clone();
        let mut overview = Overview {
            network: ProbeState {
                aborter: Some(net_handle),
                pending: 2,
                ..Default::default()
            },
            services_state: ProbeState {
                aborter: Some(svc_handle),
                pending: 1,
                ..Default::default()
            },
            host: Some(Ok(platform::HostInfo::default())),
            dns: Some(Ok((vec!["198.18.0.1".into()], 1))),
            services: vec![Some(Ok(probes::Status {
                health: probes::Health::Ok,
                status: 204,
                millis: 42,
            }))],
            ..Default::default()
        };
        overview.invalidate_network();
        assert!(net_observer.is_aborted());
        assert!(!svc_observer.is_aborted());
        assert!(overview.host.is_none());
        assert!(overview.dns.is_none());
        assert!(overview.network.aborter.is_none());
        assert!(!overview.network.busy());
        assert!(overview.services_state.busy());
        assert_eq!(overview.services.len(), 1);
    }
}
