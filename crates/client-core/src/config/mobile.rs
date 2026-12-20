use anyhow::{Context, Result};
use yaml_serde::Value;

/// OS routing belongs to the mobile VPN service. Keep the core DNS on loopback.
pub fn mobile_safe_config(raw: &str) -> Result<String> {
    mobile_safe_config_with_exclusions(raw, &[])
}

pub fn mobile_safe_config_with_exclusions(raw: &str, exclusions: &[String]) -> Result<String> {
    let managed = raw.starts_with(super::rule_sets::MANAGED_HEADER);
    let mut value: Value = if managed {
        super::rule_sets::parse_managed_yaml(raw)?
    } else {
        yaml_serde::from_str(raw)?
    };
    let tun = value["tun"].as_mapping_mut().context("TUN 配置无效")?;
    tun.clear();
    tun.insert("enable".into(), false.into());
    if !exclusions.is_empty() {
        tun.insert(
            "route-exclude-address".into(),
            yaml_serde::to_value(exclusions)?,
        );
    }
    // The VPN provides a DNS endpoint to the OS. Keep the resolver available
    // while honoring the subscription upstreams when DNS override is off.
    let dns = value["dns"].as_mapping_mut().context("DNS 配置无效")?;
    dns.insert("enable".into(), true.into());
    dns.insert("listen".into(), "127.0.0.1:0".into());
    if dns
        .get("nameserver")
        .is_none_or(|v| v.is_null() || v.as_sequence().is_some_and(Vec::is_empty))
    {
        dns.insert(
            "nameserver".into(),
            yaml_serde::to_value(super::DEFAULT_DNS_NAMESERVERS)?,
        );
    }
    value["profile"]["store-selected"] = true.into();
    value["profile"]["store-fake-ip"] = true.into();
    if managed {
        super::rule_sets::emit_managed_payload(
            value.as_mapping().context("Invalid runtime mapping")?,
        )
    } else {
        Ok(yaml_serde::to_string(&value)?)
    }
}
