//! Android system DNS template substitution for embedded Meow configs.
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    sync::{LazyLock, RwLock},
};

static SYSTEM_DNS: LazyLock<RwLock<Vec<String>>> = LazyLock::new(|| RwLock::new(Vec::new()));

pub(crate) fn set_system_dns(value: &str) {
    let mut servers = Vec::new();
    for ip in value
        .split(',')
        .map(str::trim)
        .filter_map(|s| s.parse::<IpAddr>().ok())
    {
        let server = match ip {
            IpAddr::V4(ip) => format!("udp://{ip}:53"),
            IpAddr::V6(ip) => format!("udp://[{ip}]:53"),
        };
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    *SYSTEM_DNS
        .write()
        .unwrap_or_else(|poison| poison.into_inner()) = servers;
}

pub(crate) fn patch_system_dns(document: &mut Value) {
    let servers = SYSTEM_DNS
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    patch_system_dns_with(document, &servers);
}

fn patch_system_dns_with(document: &mut Value, servers: &[String]) {
    fn is_system(value: &str) -> bool {
        matches!(value.trim(), "system" | "system://" | "dhcp://system")
    }

    fn replace(value: &mut Value, servers: &[String]) {
        match value {
            Value::Array(entries) => {
                let mut result = Vec::new();
                for mut entry in std::mem::take(entries) {
                    if entry.as_str().is_some_and(is_system) {
                        if servers.is_empty() {
                            result.push(json!("rcode://refused"));
                        } else {
                            result.extend(servers.iter().map(|server| json!(server)));
                        }
                    } else {
                        replace(&mut entry, servers);
                        result.push(entry);
                    }
                }
                *entries = result;
            }
            Value::Object(entries) => {
                for entry in entries.values_mut() {
                    replace(entry, servers);
                }
            }
            Value::String(value) if is_system(value) => {
                *value = servers
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "rcode://refused".into());
            }
            _ => {}
        }
    }

    fn patch_dns(dns: &mut Value, servers: &[String]) {
        for field in [
            "nameserver",
            "fallback",
            "default-nameserver",
            "proxy-server-nameserver",
            "direct-nameserver",
            "nameserver-policy",
        ] {
            if let Some(value) = dns.get_mut(field) {
                replace(value, servers);
            }
        }
    }

    if let Some(dns) = document.get_mut("dns") {
        patch_dns(dns, servers);
    }
    if let Some(modules) = document
        .get_mut("profile-modules")
        .and_then(Value::as_array_mut)
    {
        for dns in modules
            .iter_mut()
            .filter_map(|module| module.get_mut("dns"))
        {
            patch_dns(dns, servers);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_system_tokens_in_dns_and_profile_modules() {
        let mut doc = json!({
            "dns": {
                "nameserver": ["system", "https://1.1.1.1/dns-query"],
                "default-nameserver": "dhcp://system",
                "nameserver-policy": {
                    "+.lan": ["system://"]
                }
            },
            "profile-modules": [
                {
                    "dns": {
                        "direct-nameserver": ["system"]
                    }
                }
            ]
        });
        let servers = vec![
            "udp://192.0.2.53:53".into(),
            "udp://[2001:db8::53]:53".into(),
        ];
        patch_system_dns_with(&mut doc, &servers);
        assert_eq!(
            doc["dns"]["nameserver"],
            json!([
                "udp://192.0.2.53:53",
                "udp://[2001:db8::53]:53",
                "https://1.1.1.1/dns-query"
            ])
        );
        assert_eq!(doc["dns"]["default-nameserver"], "udp://192.0.2.53:53");
        assert_eq!(
            doc["dns"]["nameserver-policy"]["+.lan"],
            json!(["udp://192.0.2.53:53", "udp://[2001:db8::53]:53"])
        );
        assert_eq!(
            doc["profile-modules"][0]["dns"]["direct-nameserver"],
            json!(["udp://192.0.2.53:53", "udp://[2001:db8::53]:53"])
        );
    }

    #[test]
    fn empty_system_dns_refuses_instead_of_leaving_unresolved_tokens() {
        let mut doc = json!({
            "dns": {
                "nameserver": ["system"],
                "fallback": "system://"
            }
        });
        patch_system_dns_with(&mut doc, &[]);
        assert_eq!(doc["dns"]["nameserver"], json!(["rcode://refused"]));
        assert_eq!(doc["dns"]["fallback"], "rcode://refused");
    }

    #[test]
    fn set_system_dns_deduplicates_and_formats_v4_and_v6() {
        set_system_dns("192.0.2.53, invalid, 2001:db8::53, 192.0.2.53");
        let mut doc = json!({
            "dns": {
                "nameserver": ["system"]
            }
        });
        patch_system_dns(&mut doc);
        assert_eq!(
            doc["dns"]["nameserver"],
            json!(["udp://192.0.2.53:53", "udp://[2001:db8::53]:53"])
        );
    }
}
