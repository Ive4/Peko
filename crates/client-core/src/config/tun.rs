use super::{Mapping, Value};
use anyhow::{Context, Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_VPN_ROUTES: usize = 1024;
const VPN_DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const VPN_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2);

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Override {
    pub(super) route_exclude_address: Vec<String>,
    pub(super) mtu: Option<u16>,
    pub(super) stack: Option<String>,
    pub(super) auto_route: Option<String>,
    pub(super) outbound_interface: Option<String>,
    pub(super) endpoint_independent_nat: Option<bool>,
}

fn valid_outbound_interface(interface: &str) -> bool {
    !interface.trim().is_empty()
        && interface.chars().count() <= 128
        && !interface
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\0' | '#' | '&'))
}

// Compare network prefixes, including equivalent IPv6 spelling and host bits.
pub(super) fn prefix(value: &str) -> Option<(IpAddr, u8)> {
    let (address, length) = value.split_once('/')?;
    if length.is_empty()
        || !length.bytes().all(|b| b.is_ascii_digit())
        || (length.starts_with('0') && length.len() > 1)
    {
        return None;
    }
    let length = length.parse::<u8>().ok()?;
    let network = match address.parse().ok()? {
        IpAddr::V4(ip) if length <= 32 => {
            let mask = !(u32::MAX.checked_shr(length.into()).unwrap_or(0));
            IpAddr::V4((ip.to_bits() & mask).into())
        }
        IpAddr::V6(ip) if length <= 128 => {
            let mask = !(u128::MAX.checked_shr(length.into()).unwrap_or(0));
            IpAddr::V6((ip.to_bits() & mask).into())
        }
        _ => return None,
    };
    Some((network, length))
}

pub(super) fn prefix_overlaps(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    let len = a.1.min(b.1);
    match (a.0, b.0) {
        (IpAddr::V4(ip_a), IpAddr::V4(ip_b)) => {
            let mask = !(u32::MAX.checked_shr(len.into()).unwrap_or(0));
            (ip_a.to_bits() & mask) == (ip_b.to_bits() & mask)
        }
        (IpAddr::V6(ip_a), IpAddr::V6(ip_b)) => {
            let mask = !(u128::MAX.checked_shr(len.into()).unwrap_or(0));
            (ip_a.to_bits() & mask) == (ip_b.to_bits() & mask)
        }
        _ => false,
    }
}

fn subtract_interval<T>(intervals: Vec<(T, T)>, start: T, end: T) -> Vec<(T, T)>
where
    T: Copy + Ord + std::ops::Add<Output = T> + std::ops::Sub<Output = T> + From<u8>,
{
    let one = T::from(1u8);
    let mut remaining = Vec::with_capacity(intervals.len() + 1);
    for (a, b) in intervals {
        if end < a || start > b {
            remaining.push((a, b));
            continue;
        }
        if a < start {
            remaining.push((a, start - one));
        }
        if b > end {
            remaining.push((end + one, b));
        }
    }
    remaining
}

fn contains_addr<T: Ord>(intervals: &[(T, T)], addr: T) -> bool {
    intervals.iter().any(|(a, b)| *a <= addr && addr <= *b)
}

fn append_prefixes_v4(mut start: u32, end: u32, out: &mut Vec<String>) -> bool {
    loop {
        let trailing = if start == 0 {
            32
        } else {
            start.trailing_zeros()
        };
        let remaining = end - start;
        let max_size_bits = if remaining == u32::MAX {
            32
        } else {
            31 - (remaining + 1).leading_zeros()
        };
        let host_bits = trailing.min(max_size_bits);
        let prefix_len = 32 - host_bits;
        out.push(format!("{}/{prefix_len}", Ipv4Addr::from(start)));
        if out.len() > MAX_VPN_ROUTES {
            return false;
        }
        let step = if host_bits == 32 {
            u32::MAX
        } else {
            (1u32 << host_bits) - 1
        };
        let block_end = start + step;
        if block_end == end {
            break;
        }
        start = block_end + 1;
    }
    true
}

fn append_prefixes_v6(mut start: u128, end: u128, out: &mut Vec<String>) -> bool {
    loop {
        let trailing = if start == 0 {
            128
        } else {
            start.trailing_zeros()
        };
        let remaining = end - start;
        let max_size_bits = if remaining == u128::MAX {
            128
        } else {
            127 - (remaining + 1).leading_zeros()
        };
        let host_bits = trailing.min(max_size_bits);
        let prefix_len = 128 - host_bits;
        out.push(format!("{}/{prefix_len}", Ipv6Addr::from(start)));
        if out.len() > MAX_VPN_ROUTES {
            return false;
        }
        let step = if host_bits == 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        let block_end = start + step;
        if block_end == end {
            break;
        }
        start = block_end + 1;
    }
    true
}

/// Returns positive routes for Android VpnService after subtracting
/// `tun.route-exclude-address`, including on Android versions without
/// `Builder.excludeRoute`. An empty string keeps the default routes.
pub fn vpn_route_plan(raw: &str, ipv6: bool) -> Result<String> {
    if !raw.contains("route-exclude-address") {
        return Ok(String::new());
    }
    #[derive(Default, serde::Deserialize)]
    struct Config {
        #[serde(default)]
        tun: TunSection,
    }
    #[derive(Default, serde::Deserialize)]
    struct TunSection {
        #[serde(default, rename = "route-exclude-address")]
        exclusions: Vec<String>,
    }
    let config: Config = yaml_serde::from_str(raw)
        .map_err(|_| anyhow::anyhow!("invalid VPN routing configuration"))?;
    let mut v4 = vec![(0u32, u32::MAX)];
    let mut v6 = if ipv6 {
        vec![(0u128, u128::MAX)]
    } else {
        Vec::new()
    };
    let mut changed = false;
    for entry in &config.tun.exclusions {
        let (addr, length) =
            prefix(entry).ok_or_else(|| anyhow::anyhow!("invalid VPN route exclusion"))?;
        match addr {
            IpAddr::V4(ip) => {
                let mask = !(u32::MAX.checked_shr(length.into()).unwrap_or(0));
                let start = ip.to_bits() & mask;
                let end = start | !mask;
                v4 = subtract_interval(v4, start, end);
                changed = true;
            }
            IpAddr::V6(ip) if ipv6 => {
                let mask = !(u128::MAX.checked_shr(length.into()).unwrap_or(0));
                let start = ip.to_bits() & mask;
                let end = start | !mask;
                v6 = subtract_interval(v6, start, end);
                changed = true;
            }
            IpAddr::V6(_) => {}
        }
    }
    if !changed {
        return Ok(String::new());
    }
    ensure!(
        contains_addr(&v4, VPN_DNS_V4.to_bits())
            && (!ipv6 || contains_addr(&v6, VPN_DNS_V6.to_bits())),
        "VPN route exclusions overlap the VPN DNS server"
    );
    let mut prefixes = Vec::new();
    for (start, end) in v4 {
        if !append_prefixes_v4(start, end, &mut prefixes) {
            bail!("VPN route exclusions require more than 1024 routes");
        }
    }
    for (start, end) in v6 {
        if !append_prefixes_v6(start, end, &mut prefixes) {
            bail!("VPN route exclusions require more than 1024 routes");
        }
    }
    Ok(prefixes.join(","))
}

#[cfg(test)]
fn cidr_contains(cidr: &str, addr: IpAddr) -> bool {
    let (network, length) = prefix(cidr).unwrap();
    match (network, addr) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let mask = !(u32::MAX.checked_shr(length.into()).unwrap_or(0));
            (ip.to_bits() & mask) == net.to_bits()
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let mask = !(u128::MAX.checked_shr(length.into()).unwrap_or(0));
            (ip.to_bits() & mask) == net.to_bits()
        }
        _ => false,
    }
}

impl Override {
    pub(super) fn has_stack(&self) -> bool {
        self.stack.is_some()
    }

    pub(super) fn has_auto_route(&self) -> bool {
        self.auto_route.is_some()
    }

    pub(super) fn validate(&self) -> Result<()> {
        for (i, address) in self.route_exclude_address.iter().enumerate() {
            ensure!(
                prefix(address).is_some(),
                "tun.route-exclude-address 第 {} 项需要 IPv4 或 IPv6 CIDR",
                i + 1
            );
        }
        if let Some(mtu) = self.mtu {
            ensure!(
                (1280..=65535).contains(&mtu),
                "tun.mtu 需要在 1280 到 65535 之间"
            );
        }
        if let Some(stack) = &self.stack {
            ensure!(
                matches!(stack.as_str(), "lwip" | "system" | "gvisor" | "mixed"),
                "tun.stack 仅支持 lwip、system、gvisor 或 mixed"
            );
        }
        if let Some(auto_route) = &self.auto_route {
            ensure!(
                matches!(auto_route.as_str(), "global" | "fake-ip"),
                "tun.auto-route 仅支持 global 或 fake-ip"
            );
        }
        if let Some(interface) = &self.outbound_interface {
            ensure!(
                valid_outbound_interface(interface),
                "tun.outbound-interface 接口名称无效"
            );
        }
        Ok(())
    }

    pub(super) fn merge(&self, map: &mut Mapping) -> Result<()> {
        if self.route_exclude_address.is_empty()
            && self.mtu.is_none()
            && self.stack.is_none()
            && self.auto_route.is_none()
            && self.outbound_interface.is_none()
            && self.endpoint_independent_nat.is_none()
        {
            return Ok(());
        }
        let tun = map
            .entry("tun".into())
            .or_insert(Value::Mapping(Mapping::new()));
        if tun.is_null() {
            *tun = Value::Mapping(Mapping::new());
        }
        let tun = tun.as_mapping_mut().context("tun 必须是配置对象")?;
        if !self.route_exclude_address.is_empty() {
            let routes = tun
                .entry("route-exclude-address".into())
                .or_insert(Value::Sequence(Vec::new()));
            if routes.is_null() {
                *routes = Value::Sequence(Vec::new());
            }
            let routes = routes
                .as_sequence_mut()
                .context("tun.route-exclude-address 必须是列表")?;
            let mut seen: std::collections::BTreeSet<_> =
                routes.iter().filter_map(|v| prefix(v.as_str()?)).collect();
            for entry in &self.route_exclude_address {
                let network = prefix(entry).context("tun.route-exclude-address 需要 CIDR")?;
                if seen.insert(network) {
                    routes.push(Value::from(entry.clone()));
                }
            }
        }
        if let Some(mtu) = self.mtu {
            tun.insert(Value::from("mtu"), Value::from(mtu));
        }
        if let Some(stack) = &self.stack {
            tun.insert(Value::from("stack"), Value::from(stack.clone()));
        }
        if let Some(auto_route) = &self.auto_route {
            tun.insert(Value::from("auto-route"), Value::from(auto_route.clone()));
        }
        if let Some(interface) = &self.outbound_interface {
            tun.insert(
                Value::from("outbound-interface"),
                Value::from(interface.clone()),
            );
        }
        if let Some(endpoint_independent_nat) = self.endpoint_independent_nat {
            tun.insert(
                Value::from("endpoint-independent-nat"),
                Value::from(endpoint_independent_nat),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Settings, overrides::GlobalOverride, runtime_config_with_override};
    use std::str::FromStr;

    #[test]
    fn merge_preserves_subscription_exclusions_and_ignores_builtin() {
        let raw = "proxies: []\ntun: {mtu: 1400, route-exclude-address: ['10.0.0.0/8', 'fd7a:115c:a1e0::/48']}\n";
        let overlay = GlobalOverride::parse("tun:\n  route-exclude-address: ['fd7a:115c:a1e0:0::/48', '100.64.0.0/10', '100.64.0.0/10', '2001:db8::/32']").unwrap();
        for (builtin, enabled) in [(false, false), (false, true), (true, true)] {
            let rendered = runtime_config_with_override(
                raw,
                &Settings::default(),
                None,
                builtin,
                enabled.then_some(&overlay),
            )
            .unwrap();
            let parsed: Value = yaml_serde::from_str(&rendered).unwrap();
            let tun = &parsed["tun"];
            let mut expected = vec!["10.0.0.0/8", "fd7a:115c:a1e0::/48"];
            if enabled && !builtin {
                expected.extend(["100.64.0.0/10", "2001:db8::/32"]);
            }
            assert_eq!(
                tun["route-exclude-address"],
                yaml_serde::to_value(expected).unwrap()
            );
            assert!(tun.get("route-address").is_none());
            assert_eq!(tun["mtu"], 1400);
            assert_eq!(tun["auto-route"], true);
            assert_eq!(tun["enable"], false);
            assert!(parsed.get("rules").is_none());
        }
    }

    #[test]
    fn empty_override_preserves_defaults_and_explicit_routes_are_optional() {
        let settings = Settings::default();
        for source in [
            "proxies: []",
            "proxies: []\ntun: null",
            "proxies: []\ntun: {route-exclude-address: null}",
        ] {
            let render = |text| {
                let overlay = GlobalOverride::parse(text).unwrap();
                let raw =
                    runtime_config_with_override(source, &settings, None, false, Some(&overlay))
                        .unwrap();
                yaml_serde::from_str::<Value>(&raw).unwrap()
            };
            let defaults = render("");
            assert!(defaults["tun"]["route-address"].is_null());
            assert!(defaults["tun"]["route-exclude-address"].is_null());
            let custom = render("tun: {route-exclude-address: ['192.0.2.0/24']}");
            assert_eq!(custom["tun"]["route-exclude-address"][0], "192.0.2.0/24");
        }
    }

    #[test]
    fn rejects_invalid_exclusions_and_unmanaged_tun_keys() {
        let error = GlobalOverride::parse("tun: {route-exclude-address: ['192.0.2.0/24', 'bad']}")
            .err()
            .unwrap();
        assert!(
            crate::error_message::localize(&error.to_string(), crate::config::Language::English)
                .contains("entry 2")
        );
        for input in [
            "enable: true",
            "file-descriptor: 4",
            "route-exclude-address: 42",
            "route-exclude-address: [example.org]",
            "route-exclude-address: ['10.0.0.0/33']",
            "route-exclude-address: ['fd00::/129']",
            "mtu: 1279",
            "mtu: 575",
            "mtu: 0",
            "mtu: 70000",
            "stack: mips",
            "stack: invalid",
            "auto-route: true",
            "auto-route: false",
            "auto-route: off",
            "auto-route: invalid",
            "outbound-interface: ''",
            "outbound-interface: '   '",
            "outbound-interface: 'eth#0'",
            "outbound-interface: 'eth&0'",
            "outbound-interface: \"eth\\n0\"",
            "endpoint-independent-nat: 'yes'",
        ] {
            assert!(
                GlobalOverride::parse(&format!("tun:\n  {input}")).is_err(),
                "{input}"
            );
        }
        let too_long = format!("tun:\n  outbound-interface: '{}'", "a".repeat(129));
        assert!(GlobalOverride::parse(&too_long).is_err());
    }

    #[test]
    fn merges_tun_auto_route_and_outbound_interface_override() {
        let source = "proxies: []\ntun: {mtu: 1400}\n";
        let settings = Settings::default();
        for mode in ["global", "fake-ip"] {
            let overlay = GlobalOverride::parse(&format!(
                "tun:\n  auto-route: {mode}\n  outbound-interface: 'Ethernet 2'\n"
            ))
            .unwrap();
            let rendered: Value = yaml_serde::from_str(
                &runtime_config_with_override(source, &settings, None, false, Some(&overlay))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(rendered["tun"]["auto-route"], mode);
            assert_eq!(rendered["tun"]["outbound-interface"], "Ethernet 2");
            let builtin: Value = yaml_serde::from_str(
                &runtime_config_with_override(source, &settings, None, true, Some(&overlay))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(builtin["tun"]["auto-route"], true);
            assert!(builtin["tun"].get("outbound-interface").is_none());
        }
        let eim_overlay =
            GlobalOverride::parse("tun:\n  endpoint-independent-nat: true\n").unwrap();
        let rendered: Value = yaml_serde::from_str(
            &runtime_config_with_override(source, &settings, None, false, Some(&eim_overlay))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rendered["tun"]["endpoint-independent-nat"], true);
        let eim_off = GlobalOverride::parse("tun:\n  endpoint-independent-nat: false\n").unwrap();
        let rendered_off: Value = yaml_serde::from_str(
            &runtime_config_with_override(
                "proxies: []\ntun: {endpoint-independent-nat: true}\n",
                &settings,
                None,
                false,
                Some(&eim_off),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rendered_off["tun"]["endpoint-independent-nat"], false);
        let builtin: Value = yaml_serde::from_str(
            &runtime_config_with_override(source, &settings, None, true, Some(&eim_overlay))
                .unwrap(),
        )
        .unwrap();
        assert!(builtin["tun"].get("endpoint-independent-nat").is_none());
    }

    #[test]
    fn merges_tun_mtu_and_stack_override_while_preserving_default_stack_otherwise() {
        let source = "proxies: []\ntun: {mtu: 1400, stack: gvisor}\n";
        let settings = Settings::default();
        let no_stack = GlobalOverride::parse("tun: {mtu: 1280}").unwrap();
        let rendered: Value = yaml_serde::from_str(
            &runtime_config_with_override(source, &settings, None, false, Some(&no_stack)).unwrap(),
        )
        .unwrap();
        assert_eq!(rendered["tun"]["mtu"], 1280);
        assert_eq!(rendered["tun"]["stack"], "lwip");

        for stack in ["lwip", "system", "gvisor", "mixed"] {
            let overlay =
                GlobalOverride::parse(&format!("tun: {{mtu: 1350, stack: {stack}}}")).unwrap();
            let rendered: Value = yaml_serde::from_str(
                &runtime_config_with_override(source, &settings, None, false, Some(&overlay))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(rendered["tun"]["mtu"], 1350);
            assert_eq!(rendered["tun"]["stack"], stack);
            let builtin: Value = yaml_serde::from_str(
                &runtime_config_with_override(source, &settings, None, true, Some(&overlay))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(builtin["tun"]["mtu"], 1400);
            assert_eq!(builtin["tun"]["stack"], "lwip");
        }
    }

    #[test]
    fn vpn_route_plan_bounds_expansion() {
        let exclusions: Vec<String> = (0..12).map(|i| format!("'2001:{i:x}::1/128'")).collect();
        let raw = format!("tun: {{route-exclude-address: [{}]}}", exclusions.join(","));
        let error = vpn_route_plan(&raw, true).unwrap_err().to_string();
        assert!(error.contains("1024"), "{error}");
    }

    #[test]
    fn vpn_route_plan_subtracts_exclusions_and_guards_dns() {
        for raw in [
            "tun: {enable: false}",
            "tun: {route-exclude-address: []}",
            "tun: {route-exclude-address: ['2001:db8::/32']}",
        ] {
            assert_eq!(vpn_route_plan(raw, false).unwrap(), "", "{raw}");
        }
        let raw = "tun: {route-exclude-address: ['192.0.2.1/24', '192.0.2.0/25', '2001:db8::/32']}";
        for ipv6 in [false, true] {
            let plan = vpn_route_plan(raw, ipv6).unwrap();
            let routes: Vec<&str> = plan.split(',').collect();
            for (addr, want) in [
                ("192.0.2.0", false),
                ("192.0.2.255", false),
                ("192.0.1.255", true),
                ("192.0.3.0", true),
                ("198.18.0.2", true),
                ("2001:db8::1", false),
                ("2001:db9::1", ipv6),
                ("fdfe:dcba:9876::2", ipv6),
            ] {
                let ip = IpAddr::from_str(addr).unwrap();
                let mut got = false;
                for route in &routes {
                    let (network, _) = prefix(route).unwrap();
                    if !ipv6 && network.is_ipv6() {
                        panic!("unexpected IPv6 route: {route}");
                    }
                    got |= cidr_contains(route, ip);
                }
                assert_eq!(got, want, "IPv6 {ipv6}: route to {addr}");
            }
        }
        for invalid in [
            "invalid",
            "0.0.0.0/0",
            "198.18.0.2/32",
            "fdfe:dcba:9876::/64",
        ] {
            assert!(
                vpn_route_plan(
                    &format!("tun: {{route-exclude-address: ['{invalid}']}}"),
                    true
                )
                .is_err(),
                "accepted {invalid}"
            );
        }
    }
}
