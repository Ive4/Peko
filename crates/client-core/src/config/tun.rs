use super::{Mapping, Value};
use anyhow::{Context, Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_VPN_ROUTES: usize = 1024;
const VPN_DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const VPN_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2);

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Override {
    pub(super) route_exclude_address: Vec<String>,
}

// Compare network prefixes, including equivalent IPv6 spelling and host bits.
fn prefix(value: &str) -> Option<(IpAddr, u8)> {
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
    pub(super) fn validate(&self) -> Result<()> {
        for (i, address) in self.route_exclude_address.iter().enumerate() {
            ensure!(
                prefix(address).is_some(),
                "tun.route-exclude-address 第 {} 项需要 IPv4 或 IPv6 CIDR",
                i + 1
            );
        }
        Ok(())
    }

    pub(super) fn merge(&self, map: &mut Mapping) -> Result<()> {
        if self.route_exclude_address.is_empty() {
            return Ok(());
        }
        let tun = map
            .entry("tun".into())
            .or_insert(Value::Mapping(Mapping::new()));
        if tun.is_null() {
            *tun = Value::Mapping(Mapping::new());
        }
        let tun = tun.as_mapping_mut().context("tun 必须是配置对象")?;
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
        ] {
            assert!(
                GlobalOverride::parse(&format!("tun:\n  {input}")).is_err(),
                "{input}"
            );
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
