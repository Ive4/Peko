use crate::{NativeHost, core};
use core::overview::{HostInfo, Presentation, Probe, Status, View};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinHandle};

const STALE: Duration = Duration::from_secs(180);
const DEBOUNCE: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub running: bool,
    pub port: u16,
    pub route: String,
}

pub struct Input {
    pub context: Context,
    pub visible: bool,
    pub idle: bool,
}

enum ResultEvent {
    Host(Result<HostInfo, String>),
    Dns(Result<(Vec<String>, u128), String>),
    Exit(Result<core::ip_check::CheckResult, String>),
    Service(usize, Result<Status, String>),
    NetworkFinished,
    ServicesFinished,
}

pub struct Event {
    generation: u64,
    value: ResultEvent,
}

#[derive(Default)]
struct ProbeLane {
    started: Option<Instant>,
    generation: u64,
    job: Option<JoinHandle<()>>,
    pending: usize,
    dirty: bool,
}

impl Drop for ProbeLane {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            job.abort();
        }
    }
}

impl ProbeLane {
    fn busy(&self) -> bool {
        self.pending > 0
    }

    fn invalidate(&mut self) {
        if let Some(job) = self.job.take() {
            job.abort();
        }
        self.generation = self.generation.wrapping_add(1);
        self.pending = 0;
        self.dirty = true;
    }

    fn due(&self) -> bool {
        self.started.is_none_or(|started| {
            started.elapsed() >= STALE || (self.dirty && started.elapsed() >= DEBOUNCE)
        })
    }

    fn begin(&mut self, pending: usize) -> u64 {
        self.invalidate();
        self.started = Some(Instant::now());
        self.dirty = false;
        self.pending = pending;
        self.generation
    }

    fn complete_one(&mut self) {
        self.pending = self.pending.saturating_sub(1);
        if !self.busy() {
            self.job = None;
        }
    }
}

#[derive(Default)]
pub struct Monitor {
    context: Option<Context>,
    network: ProbeLane,
    services_lane: ProbeLane,
    hidden: bool,
    host: Probe<HostInfo>,
    dns: Probe<(Vec<String>, u128)>,
    exit: Probe<core::ip_check::CheckResult>,
    services: Vec<Probe<Status>>,
}

impl Monitor {
    pub fn busy(&self) -> bool {
        self.network.busy() || self.services_lane.busy()
    }

    pub fn toggle_privacy(&mut self) {
        self.hidden = !self.hidden;
    }

    fn invalidate_network(&mut self) {
        self.network.invalidate();
        self.host = None;
        self.dns = None;
        self.exit = None;
    }

    fn invalidate_services(&mut self) {
        self.services_lane.invalidate();
        self.services.clear();
    }

    fn invalidate(&mut self) {
        self.invalidate_network();
        self.invalidate_services();
    }

    pub fn tick(
        &mut self,
        input: Input,
        native: Arc<dyn NativeHost>,
        send: mpsc::Sender<Event>,
        force_network: bool,
        force_services: bool,
    ) {
        if self.context.as_ref() != Some(&input.context) {
            self.invalidate();
            self.context = Some(input.context.clone());
        }
        if !input.visible {
            if self.network.busy() {
                self.invalidate_network();
            }
            if self.services_lane.busy() {
                self.invalidate_services();
            }
            return;
        }
        if !input.idle {
            return;
        }
        let running = input.context.running;
        let port = input.context.port;
        if !self.network.busy() && (force_network || self.network.due()) {
            let generation = self.network.begin(if running { 3 } else { 1 });
            self.host = None;
            self.dns = None;
            self.exit = None;
            let native = native.clone();
            let send = send.clone();
            self.network.job = Some(tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                tasks.spawn(async move {
                    let result = tokio::task::spawn_blocking(move || {
                        native
                            .request(serde_json::json!({"op":"network-info"}))
                            .and_then(|value| serde_json::from_value(value).map_err(Into::into))
                            .map_err(|error| format!("{error:#}"))
                    })
                    .await
                    .map_err(|error| error.to_string())
                    .and_then(|result| result);
                    ResultEvent::Host(result)
                });
                if running {
                    tasks.spawn(async {
                        ResultEvent::Dns(
                            core::overview::dns_lookup("github.com")
                                .await
                                .map_err(|error| error.to_string()),
                        )
                    });
                    tasks.spawn(async move {
                        ResultEvent::Exit(
                            core::ip_check::check("exit-ip", port)
                                .await
                                .map_err(|error| error.to_string()),
                        )
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    let Ok(value) = result else { continue };
                    if send.send(Event { generation, value }).await.is_err() {
                        break;
                    }
                }
                let _ = send
                    .send(Event {
                        generation,
                        value: ResultEvent::NetworkFinished,
                    })
                    .await;
            }));
        }
        if !self.services_lane.busy() && (force_services || self.services_lane.due()) {
            if !running {
                self.services_lane.begin(0);
                self.services.clear();
                return;
            }
            let generation = self.services_lane.begin(core::overview::TARGETS.len());
            self.services = vec![None; core::overview::TARGETS.len()];
            self.services_lane.job = Some(tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                let checker = core::overview::Checker::new(port).map_err(|error| error.to_string());
                for (index, target) in core::overview::TARGETS.iter().enumerate() {
                    let checker = checker.clone();
                    tasks.spawn(async move {
                        ResultEvent::Service(
                            index,
                            match checker {
                                Ok(checker) => checker
                                    .check(target.url)
                                    .await
                                    .map_err(|error| error.to_string()),
                                Err(error) => Err(error),
                            },
                        )
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    let Ok(value) = result else { continue };
                    if send.send(Event { generation, value }).await.is_err() {
                        break;
                    }
                }
                let _ = send
                    .send(Event {
                        generation,
                        value: ResultEvent::ServicesFinished,
                    })
                    .await;
            }));
        }
    }

    pub fn apply(&mut self, event: Event) {
        match event.value {
            ResultEvent::NetworkFinished => {
                if event.generation != self.network.generation || !self.network.busy() {
                    return;
                }
                self.host.get_or_insert_with(|| Err("检测任务中断".into()));
                if self.context.as_ref().is_some_and(|context| context.running) {
                    self.dns.get_or_insert_with(|| Err("检测任务中断".into()));
                    self.exit.get_or_insert_with(|| Err("检测任务中断".into()));
                }
                self.network.pending = 0;
                self.network.job = None;
            }
            ResultEvent::ServicesFinished => {
                if event.generation != self.services_lane.generation || !self.services_lane.busy() {
                    return;
                }
                if self.context.as_ref().is_some_and(|context| context.running) {
                    for slot in &mut self.services {
                        slot.get_or_insert_with(|| Err("检测任务中断".into()));
                    }
                }
                self.services_lane.pending = 0;
                self.services_lane.job = None;
            }
            ResultEvent::Host(result) => {
                if event.generation != self.network.generation || !self.network.busy() {
                    return;
                }
                self.host = Some(result);
                self.network.complete_one();
            }
            ResultEvent::Dns(result) => {
                if event.generation != self.network.generation || !self.network.busy() {
                    return;
                }
                self.dns = Some(result);
                self.network.complete_one();
            }
            ResultEvent::Exit(result) => {
                if event.generation != self.network.generation || !self.network.busy() {
                    return;
                }
                self.exit = Some(result);
                self.network.complete_one();
            }
            ResultEvent::Service(index, result) => {
                if event.generation != self.services_lane.generation || !self.services_lane.busy() {
                    return;
                }
                if let Some(slot) = self.services.get_mut(index) {
                    *slot = Some(result);
                }
                self.services_lane.complete_one();
            }
        }
    }

    pub fn present(&self, running: bool) -> Presentation {
        self.present_in(
            running,
            core::overview::RuntimeSummary::default(),
            core::config::Language::SimplifiedChinese,
        )
    }

    pub fn present_in(
        &self,
        running: bool,
        runtime: core::overview::RuntimeSummary,
        language: core::config::Language,
    ) -> Presentation {
        View {
            running,
            network_busy: self.network.busy(),
            services_busy: self.services_lane.busy(),
            services_dirty: self.services_lane.dirty,
            services_measured: self.services_lane.started.is_some(),
            hidden: self.hidden,
            runtime,
            host: &self.host,
            dns: &self.dns,
            exit: &self.exit,
            services: &self.services,
        }
        .present_in(language)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Host(AtomicUsize);
    impl NativeHost for Host {
        fn request(&self, value: serde_json::Value) -> anyhow::Result<serde_json::Value> {
            assert_eq!(value["op"], "network-info");
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"addresses":["192.168.1.9"],"dns":["1.1.1.1"]}))
        }
    }

    fn input(visible: bool) -> Input {
        Input {
            context: Context {
                running: false,
                port: 0,
                route: "default".into(),
            },
            visible,
            idle: true,
        }
    }

    #[tokio::test]
    async fn stopped_core_reads_only_host_and_reuses_results_until_stale() {
        let native = Arc::new(Host::default());
        let (send, mut receive) = mpsc::channel(16);
        let mut monitor = Monitor::default();
        monitor.tick(input(true), native.clone(), send.clone(), false, false);
        let event = tokio::time::timeout(Duration::from_secs(2), receive.recv())
            .await
            .unwrap()
            .unwrap();
        monitor.apply(event);
        assert!(!monitor.busy());
        assert_eq!(native.0.load(Ordering::SeqCst), 1);
        let view = monitor.present(false);
        assert_eq!(view.network[0].value, "192.168.1.9");
        assert!(view.services.iter().all(|row| row.value == "未检测"));
        assert!(monitor.dns.is_none());
        monitor.tick(input(true), native.clone(), send, false, false);
        assert!(!monitor.busy());
        monitor.toggle_privacy();
        let view = monitor.present(false);
        assert_ne!(view.network[0].value, "192.168.1.9");
        assert!(view.network[0].fogged);
        let configured = monitor.present_in(
            true,
            core::overview::RuntimeSummary {
                mixed_port: 7897,
                ipv6: true,
                udp: true,
                dns_override: true,
                fake_ip: true,
            },
            core::config::Language::English,
        );
        assert_eq!(configured.network.len(), 6);
        assert_eq!(configured.network[4].value, "127.0.0.1:7897");
        assert!(!configured.network[4].fogged);
        assert_eq!(configured.network[5].value, "IPv6 · UDP");
    }

    #[tokio::test]
    async fn leaving_home_aborts_and_late_results_cannot_repopulate_the_model() {
        let native = Arc::new(Host::default());
        let (send, _receive) = mpsc::channel(16);
        let mut monitor = Monitor::default();
        monitor.tick(input(true), native.clone(), send.clone(), false, false);
        let generation = monitor.network.generation;
        monitor.tick(input(false), native.clone(), send.clone(), false, false);
        assert!(!monitor.busy());
        assert!(monitor.network.job.is_none());
        monitor.apply(Event {
            generation,
            value: ResultEvent::Host(Ok(HostInfo::default())),
        });
        assert!(monitor.host.is_none());
        monitor.tick(input(true), native.clone(), send.clone(), false, false);
        assert!(!monitor.busy());
        monitor.network.started = Some(Instant::now() - DEBOUNCE);
        monitor.tick(input(true), native, send, false, false);
        assert!(monitor.network.busy());
        assert!(!monitor.services_lane.busy());
    }

    #[tokio::test]
    async fn manual_network_refresh_does_not_clear_or_start_service_probes() {
        let native = Arc::new(Host::default());
        let (send, mut receive) = mpsc::channel(16);
        let mut monitor = Monitor {
            context: Some(Context {
                running: true,
                port: 7897,
                route: "default".into(),
            }),
            services: vec![Some(Ok(Status {
                health: core::overview::Health::Ok,
                status: 204,
                millis: 88,
            }))],
            ..Default::default()
        };
        monitor.network.started = Some(Instant::now());
        monitor.services_lane.started = Some(Instant::now());

        let running_input = Input {
            context: monitor.context.clone().unwrap(),
            visible: true,
            idle: true,
        };
        monitor.tick(running_input, native.clone(), send, true, false);
        assert!(monitor.network.busy());
        assert!(!monitor.services_lane.busy());
        let view = monitor.present(true);
        assert!(view.network_busy);
        assert!(!view.services_busy);
        assert_eq!(view.services[0].value, "88 ms");
        // Clean up background network job.
        monitor.invalidate();
        let _ = receive.try_recv();
    }
}
