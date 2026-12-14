//! Desktop route discovery supplies native proxy preferences to shared downloads.
#[cfg(test)]
pub(crate) use peko_client_core::network::routes;
pub(crate) use peko_client_core::network::{DownloadPorts, Route, request_error};

pub(crate) fn available_routes(port: Option<DownloadPorts>, scheme: &str) -> Vec<Route> {
    peko_client_core::network::download_routes(
        port,
        crate::platform::configured_proxy(scheme).ok().flatten(),
    )
}

pub(super) fn apply_system_dns(config: &mut yaml_serde::Value) {
    use std::{cell::LazyCell, net::SocketAddr};
    use yaml_serde::Value;

    fn is_system(value: &Value) -> bool {
        value
            .as_str()
            .is_some_and(|text| matches!(text, "system" | "system://"))
    }

    fn replace(value: &mut Value, servers: impl Fn() -> Vec<Value> + Copy) {
        match value {
            Value::Mapping(entries) => {
                for entry in entries.values_mut() {
                    replace(entry, servers);
                }
            }
            Value::Sequence(entries) if entries.iter().any(is_system) => {
                let mut expanded = Vec::new();
                for entry in std::mem::take(entries) {
                    if is_system(&entry) {
                        expanded.extend(servers());
                    } else {
                        expanded.push(entry);
                    }
                }
                *entries = expanded;
            }
            _ if is_system(value) => *value = Value::Sequence(servers()),
            _ => {}
        }
    }

    let servers = LazyCell::new(|| {
        let servers = crate::platform::host_info()
            .map(|info| info.dns)
            .unwrap_or_default();
        if servers.is_empty() {
            return vec![Value::from("rcode://refused")];
        }
        servers
            .into_iter()
            .map(|ip| Value::from(format!("udp://{}", SocketAddr::new(ip, 53))))
            .collect()
    });
    if let Some(dns) = config["dns"].as_mapping_mut() {
        for field in crate::config::DNS_UPSTREAM_FIELDS {
            if let Some(value) = dns.get_mut(field) {
                replace(value, || (*servers).clone());
            }
        }
    }
}
