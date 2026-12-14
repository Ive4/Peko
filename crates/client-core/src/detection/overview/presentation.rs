use super::{Health, Status, TARGETS};
use crate::{config::Language, ip_check, messages};
use std::net::IpAddr;

pub type Probe<T> = Option<Result<T, String>>;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostInfo {
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub value: String,
    pub detail: String,
    pub tone: i32,
    pub delay: String,
    pub delay_tone: i32,
    pub flag: String,
    pub fogged: bool,
}

pub struct Presentation {
    pub network: Vec<Item>,
    pub services: Vec<Item>,
    pub status: String,
    pub network_busy: bool,
    pub services_busy: bool,
    pub hidden: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeSummary {
    pub mixed_port: u16,
    pub ipv6: bool,
    pub udp: bool,
    pub dns_override: bool,
    pub fake_ip: bool,
}

impl RuntimeSummary {
    pub fn from_settings(settings: &crate::config::Settings) -> Self {
        Self {
            mixed_port: settings.mixed_port,
            ipv6: settings.ipv6,
            udp: settings.udp || settings.claude_protection.is_some(),
            dns_override: settings.dns_override,
            fake_ip: settings.fake_ip_enabled(),
        }
    }
}

pub struct View<'a> {
    pub running: bool,
    pub network_busy: bool,
    pub services_busy: bool,
    pub services_dirty: bool,
    pub services_measured: bool,
    pub hidden: bool,
    pub runtime: RuntimeSummary,
    pub host: &'a Probe<HostInfo>,
    pub dns: &'a Probe<(Vec<String>, u128)>,
    pub exit: &'a Probe<ip_check::CheckResult>,
    pub services: &'a [Probe<Status>],
}

fn item(id: &str, title: &str, value: &str, detail: &str, tone: i32) -> Item {
    Item {
        id: id.into(),
        title: title.into(),
        value: value.into(),
        detail: detail.into(),
        tone,
        ..Default::default()
    }
}

fn probe_error(error: &str, language: Language) -> &str {
    match error {
        "超时" => messages::overview_timeout(language),
        "无法连接" => messages::overview_connection_failed(language),
        "请求失败" => messages::overview_request_failed(language),
        "未返回地址" => messages::overview_no_address(language),
        "检测任务中断" => messages::overview_interrupted(language),
        _ => error,
    }
}

impl Item {
    fn with_delay(mut self, millis: u128) -> Self {
        self.delay = format!("{millis} ms");
        self.delay_tone = crate::proxy_order::response_tone(millis);
        self
    }
}

fn disguise(ip: IpAddr) -> String {
    use std::hash::BuildHasher;
    static SALT: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    let mut state = SALT.get_or_init(Default::default).hash_one(ip) | 1;
    let mut next = move |range: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % range
    };
    match ip {
        IpAddr::V4(ip) => ip
            .octets()
            .iter()
            .map(|octet| {
                let (minimum, count) = match octet.to_string().len() {
                    1 => (0, 10),
                    2 => (10, 90),
                    _ => (100, 156),
                };
                (minimum + (u64::from(*octet) - minimum + 1 + next(count - 1)) % count).to_string()
            })
            .collect::<Vec<_>>()
            .join("."),
        IpAddr::V6(ip) => ip
            .to_string()
            .chars()
            .map(|symbol| {
                if let Some(digit) = symbol.to_digit(16) {
                    char::from_digit((digit + 1 + next(15) as u32) % 16, 16).unwrap_or('0')
                } else {
                    symbol
                }
            })
            .collect(),
    }
}

impl View<'_> {
    fn address(&self, ip: IpAddr) -> String {
        if self.hidden {
            disguise(ip)
        } else {
            ip.to_string()
        }
    }

    fn addresses(&self, ips: &[IpAddr]) -> String {
        ips.iter()
            .map(|ip| self.address(*ip))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn present(&self) -> Presentation {
        self.present_in(Language::SimplifiedChinese)
    }

    pub fn present_in(&self, language: Language) -> Presentation {
        let network_waiting = if self.network_busy {
            messages::overview_checking(language)
        } else {
            "—"
        };
        let service_waiting = if self.services_busy {
            messages::overview_checking(language)
        } else {
            "—"
        };
        let lan_title = messages::overview_local_ip(language);
        let dns_title = messages::overview_dns_servers(language);
        let exit_title = messages::overview_exit_ip(language);
        let lookup_title = messages::overview_dns_lookup(language);
        let start_core = messages::overview_start_core(language);
        let (lan, dns_servers) = match self.host {
            None => (
                item("lan", lan_title, network_waiting, "", 4),
                item("dns", dns_title, network_waiting, "", 4),
            ),
            Some(Err(error)) => (
                item(
                    "lan",
                    lan_title,
                    messages::overview_read_failed(language),
                    probe_error(error, language),
                    3,
                ),
                item(
                    "dns",
                    dns_title,
                    messages::overview_read_failed(language),
                    probe_error(error, language),
                    3,
                ),
            ),
            Some(Ok(info)) => {
                let family = match (
                    info.addresses.iter().any(IpAddr::is_ipv4),
                    info.addresses.iter().any(IpAddr::is_ipv6),
                ) {
                    (true, true) => "IPv4 + IPv6",
                    (true, false) => messages::overview_ipv4_only(language),
                    (false, true) => messages::overview_ipv6_only(language),
                    (false, false) => "",
                };
                let mut lan = item(
                    "lan",
                    lan_title,
                    messages::overview_not_detected(language),
                    family,
                    2,
                );
                if !info.addresses.is_empty() {
                    lan.value = self.addresses(&info.addresses);
                    lan.tone = 0;
                    lan.fogged = self.hidden;
                }
                let mut dns = item(
                    "dns",
                    dns_title,
                    messages::overview_not_found(language),
                    messages::overview_resolver_configuration(language),
                    2,
                );
                if !info.dns.is_empty() {
                    dns.value = self.addresses(&info.dns);
                    dns.tone = 0;
                    dns.fogged = self.hidden;
                }
                (lan, dns)
            }
        };
        let exit = match self.exit {
            _ if !self.running => item("exit", exit_title, "—", start_core, 4),
            None => item("exit", exit_title, network_waiting, "", 4),
            Some(Err(error)) => item(
                "exit",
                exit_title,
                messages::ip_check_failed(language),
                probe_error(error, language),
                3,
            ),
            Some(Ok(result)) => match result.summary.parse::<IpAddr>() {
                Err(_) => item(
                    "exit",
                    exit_title,
                    messages::ip_exit_unconfirmed(language),
                    &result.summary,
                    2,
                ),
                Ok(address) => {
                    let country = crate::countries::localized_name(
                        crate::countries::country_text(&result.country),
                        language,
                    );
                    let flag = crate::countries::flag_emoji(&result.country);
                    let mut entry = item("exit", exit_title, &self.address(address), &country, 1);
                    if let Some(millis) = result.response_millis() {
                        entry = entry.with_delay(millis);
                    }
                    entry.flag = flag.unwrap_or_default();
                    entry.fogged = self.hidden;
                    entry
                }
            },
        };
        let lookup = match self.dns {
            _ if !self.running => item("lookup", lookup_title, "—", start_core, 4),
            None => item("lookup", lookup_title, network_waiting, "", 4),
            Some(Err(error)) => item(
                "lookup",
                lookup_title,
                messages::overview_lookup_failed(language),
                probe_error(error, language),
                3,
            ),
            Some(Ok((addresses, millis))) => {
                let first = addresses.first().map_or("", String::as_str);
                let fake = first.starts_with("198.18.") || first.starts_with("198.19.");
                let parsed = first.parse::<IpAddr>().ok();
                let address = parsed.map_or_else(|| first.to_owned(), |ip| self.address(ip));
                let mut entry = item(
                    "lookup",
                    lookup_title,
                    &address,
                    if fake {
                        "github.com · Fake-IP"
                    } else {
                        "github.com"
                    },
                    1,
                )
                .with_delay(*millis);
                entry.fogged = self.hidden && parsed.is_some();
                entry
            }
        };
        let port = {
            let value = if self.runtime.mixed_port > 0 {
                format!("127.0.0.1:{}", self.runtime.mixed_port)
            } else {
                "—".into()
            };
            let detail = if self.runtime.mixed_port == 0 {
                messages::overview_not_configured(language)
            } else if !self.running {
                messages::overview_core_stopped(language)
            } else {
                "HTTP / SOCKS5"
            };
            let tone = if self.running && self.runtime.mixed_port > 0 {
                1
            } else {
                4
            };
            item(
                "port",
                messages::overview_mixed_port(language),
                &value,
                detail,
                tone,
            )
        };
        let stack = {
            let value = match (self.runtime.ipv6, self.runtime.udp) {
                (true, true) => "IPv6 · UDP",
                (true, false) => "IPv6 · TCP",
                (false, true) => "IPv4 · UDP",
                (false, false) => "IPv4 · TCP",
            };
            let detail = match (self.runtime.dns_override, self.runtime.fake_ip) {
                (true, true) => messages::overview_dns_fake_ip(language),
                (true, false) => messages::overview_dns_redir_host(language),
                (false, _) => messages::overview_dns_profile(language),
            };
            item(
                "stack",
                messages::overview_protocols_and_dns(language),
                value,
                detail,
                if self.running { 0 } else { 4 },
            )
        };
        let mut reachable = 0;
        let services = TARGETS
            .iter()
            .enumerate()
            .map(|(index, target)| {
                let result = self.services.get(index).and_then(Option::as_ref);
                match result {
                    _ if !self.running => item(
                        target.id,
                        target.name,
                        messages::ip_status_untested(language),
                        messages::overview_core_stopped(language),
                        4,
                    ),
                    None => item(target.id, target.name, service_waiting, "", 4),
                    Some(Err(error)) => item(
                        target.id,
                        target.name,
                        probe_error(error, language),
                        messages::overview_no_response(language),
                        3,
                    ),
                    Some(Ok(status)) => match status.health {
                        Health::Ok | Health::Reachable => {
                            reachable += 1;
                            item(
                                target.id,
                                target.name,
                                &format!("{} ms", status.millis),
                                &if status.health == Health::Reachable {
                                    messages::overview_http_reachable(language, status.status)
                                } else {
                                    format!("HTTP {}", status.status)
                                },
                                if status.health == Health::Ok { 1 } else { 2 },
                            )
                            .with_delay(status.millis)
                        }
                        Health::Error => item(
                            target.id,
                            target.name,
                            messages::overview_service_error(language),
                            &format!("HTTP {}", status.status),
                            3,
                        ),
                    },
                }
            })
            .collect();
        let status = if self.services_busy {
            messages::overview_checking(language).into()
        } else if !self.running {
            messages::overview_core_stopped_local_only(language).into()
        } else if self.services_dirty {
            messages::overview_waiting_to_recheck(language).into()
        } else if !self.services_measured {
            String::new()
        } else {
            messages::overview_reachable_count(language, reachable, TARGETS.len())
        };
        Presentation {
            network: vec![lan, exit, dns_servers, lookup, port, stack],
            services,
            status,
            network_busy: self.network_busy,
            services_busy: self.services_busy,
            hidden: self.hidden,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_time_color_does_not_override_service_health() {
        let services = [
            Some(Ok(Status {
                health: Health::Ok,
                status: 200,
                millis: 925,
            })),
            Some(Ok(Status {
                health: Health::Reachable,
                status: 403,
                millis: 128,
            })),
            Some(Ok(Status {
                health: Health::Error,
                status: 502,
                millis: 30,
            })),
        ];
        let report = View {
            running: true,
            network_busy: false,
            services_busy: false,
            services_dirty: false,
            services_measured: true,
            hidden: false,
            runtime: RuntimeSummary::default(),
            host: &None,
            dns: &None,
            exit: &None,
            services: &services,
        }
        .present();
        assert_eq!(
            (report.services[0].tone, report.services[0].delay_tone),
            (1, 3)
        );
        assert_eq!(
            (report.services[1].tone, report.services[1].delay_tone),
            (2, 1)
        );
        assert!(report.services[1].detail.contains("可达"));
        assert_eq!(report.services[2].tone, 3);
        assert!(report.services[2].delay.is_empty());
    }

    #[test]
    fn english_overview_translates_display_without_rewriting_external_values() {
        let host = Some(Ok(HostInfo {
            addresses: vec!["192.0.2.12".parse().unwrap()],
            dns: vec![],
        }));
        let exit = Some(Ok(ip_check::CheckResult {
            state: ip_check::State::Identified,
            summary: "198.51.100.7".into(),
            country: "🇩🇪 德国".into(),
            millis: Some(42),
            authentication_check_skipped: false,
            detail: String::new(),
            target_exit: None,
        }));
        let services = [
            Some(Err("超时".into())),
            Some(Err("custom evidence".into())),
        ];
        let view = View {
            running: true,
            network_busy: false,
            services_busy: false,
            services_dirty: false,
            services_measured: true,
            hidden: false,
            runtime: RuntimeSummary::default(),
            host: &host,
            dns: &None,
            exit: &exit,
            services: &services,
        };
        let english = view.present_in(Language::English);
        let chinese = view.present();
        assert_eq!(english.network[0].id, chinese.network[0].id);
        assert_eq!(english.network[0].title, "Local IP");
        assert_eq!(english.network[0].value, "192.0.2.12");
        assert_eq!(english.network[1].detail, "Germany");
        assert_eq!(english.network[1].flag, chinese.network[1].flag);
        assert_eq!(english.services[0].value, "Timed out");
        assert_eq!(english.services[1].value, "custom evidence");
        assert_eq!(english.status, "Reachable 0 / 8");
        assert_eq!(chinese.services[0].value, "超时");
    }

    #[test]
    fn privacy_changes_the_address_before_either_host_receives_the_display_model() {
        let host = Some(Ok(HostInfo {
            addresses: vec!["192.168.1.23".parse().unwrap()],
            dns: vec!["1.1.1.1".parse().unwrap()],
        }));
        let dns = Some(Ok((vec!["198.18.0.18".into()], 12)));
        let view = View {
            running: true,
            network_busy: false,
            services_busy: false,
            services_dirty: false,
            services_measured: true,
            hidden: true,
            runtime: RuntimeSummary {
                mixed_port: 7897,
                ipv6: true,
                udp: true,
                dns_override: true,
                fake_ip: true,
            },
            host: &host,
            dns: &dns,
            exit: &None,
            services: &[],
        };
        let report = view.present();
        for (index, address) in [(0, "192.168.1.23"), (2, "1.1.1.1"), (3, "198.18.0.18")] {
            assert!(report.network[index].fogged);
            assert!(!report.network[index].value.contains(address));
        }
        assert!(report.network[3].detail.contains("github.com"));
        assert!(report.network[3].detail.contains("Fake-IP"));
        assert!(!report.network[4].fogged);
        assert_eq!(report.network[4].value, "127.0.0.1:7897");
        assert!(!report.network[5].fogged);
        assert_eq!(report.network, view.present().network);
    }

    #[test]
    fn network_overview_includes_six_items_with_port_and_protocol_stack() {
        let host = Some(Ok(HostInfo {
            addresses: vec![
                "192.168.1.23".parse().unwrap(),
                "2408:8000::5".parse().unwrap(),
            ],
            dns: vec![
                "223.5.5.5".parse().unwrap(),
                "119.29.29.29".parse().unwrap(),
            ],
        }));
        let dns = Some(Ok((vec!["140.82.112.4".into()], 24)));
        let runtime = RuntimeSummary {
            mixed_port: 7897,
            ipv6: true,
            udp: true,
            dns_override: true,
            fake_ip: true,
        };
        let view = View {
            running: true,
            network_busy: false,
            services_busy: false,
            services_dirty: false,
            services_measured: true,
            hidden: false,
            runtime,
            host: &host,
            dns: &dns,
            exit: &None,
            services: &[],
        };
        let zh = view.present();
        let ids: Vec<_> = zh.network.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids, ["lan", "exit", "dns", "lookup", "port", "stack"]);
        assert_eq!(zh.network[0].value, "192.168.1.23, 2408:8000::5");
        assert_eq!(zh.network[2].value, "223.5.5.5, 119.29.29.29");
        assert_eq!(zh.network[3].value, "140.82.112.4");
        assert_eq!(zh.network[3].detail, "github.com");
        assert_eq!(zh.network[4].title, "混合端口");
        assert_eq!(zh.network[4].value, "127.0.0.1:7897");
        assert_eq!(zh.network[4].detail, "HTTP / SOCKS5");
        assert_eq!(zh.network[4].tone, 1);
        assert_eq!(zh.network[5].title, "DNS 与协议");
        assert_eq!(zh.network[5].value, "IPv6 · UDP");
        assert_eq!(zh.network[5].detail, "DNS 覆盖 · Fake-IP");
        assert_eq!(zh.network[5].tone, 0);

        let en = view.present_in(Language::English);
        assert_eq!(en.network[4].title, "Mixed port");
        assert_eq!(en.network[5].title, "DNS & protocols");
        assert_eq!(en.network[5].detail, "DNS override · Fake-IP");

        let stopped = View {
            running: false,
            runtime: RuntimeSummary {
                mixed_port: 0,
                ipv6: false,
                udp: false,
                dns_override: false,
                fake_ip: false,
            },
            ..view
        }
        .present();
        assert_eq!(stopped.network[4].value, "—");
        assert_eq!(stopped.network[4].detail, "未配置");
        assert_eq!(stopped.network[4].tone, 4);
        assert_eq!(stopped.network[5].value, "IPv4 · TCP");
        assert_eq!(stopped.network[5].detail, "订阅自带 DNS");
        assert_eq!(stopped.network[5].tone, 4);

        let stopped_port = View {
            running: false,
            runtime: RuntimeSummary {
                mixed_port: 7897,
                ipv6: true,
                udp: false,
                dns_override: true,
                fake_ip: false,
            },
            ..view
        }
        .present();
        assert_eq!(stopped_port.network[4].value, "127.0.0.1:7897");
        assert_eq!(stopped_port.network[4].detail, "内核未运行");
        assert_eq!(stopped_port.network[4].tone, 4);
        assert_eq!(stopped_port.network[5].value, "IPv6 · TCP");
        assert_eq!(stopped_port.network[5].detail, "DNS 覆盖 · Redir-Host");
    }

    #[test]
    fn disguise_keeps_shape_and_never_returns_the_original_address() {
        for text in [
            "0.0.0.0",
            "192.168.1.23",
            "255.255.255.255",
            "::1",
            "2408:8000::5",
        ] {
            let address = text.parse().unwrap();
            let hidden = disguise(address);
            assert_ne!(hidden, text);
            assert_eq!(hidden, disguise(address));
            assert_eq!(hidden.len(), text.len());
            assert!(hidden.parse::<IpAddr>().is_ok());
        }
    }
}
