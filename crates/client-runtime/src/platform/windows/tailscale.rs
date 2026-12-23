//! Windows Tailscale coexistence discovery (Wintun adapter, routes, NRPT).
//!
//! Pure classification runs on all platforms under test; Win32/registry reads
//! are compiled only on Windows and fail open at the engine boundary.
use peko_client_core::config::{TailscaleCoexistence, valid_coexistence_interface};
use peko_client_core::protection::SplitDns;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IF_TYPE_PROP_VIRTUAL_ID: u32 = 53;
const TAILSCALE_V4_BASE: u32 = u32::from_be_bytes([100, 64, 0, 0]);
const TAILSCALE_V4_PREFIX: u8 = 10;
const TAILSCALE_V6_BASE: u128 = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0).to_bits();
const TAILSCALE_V6_PREFIX: u8 = 48;
const TAILSCALE_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const TAILSCALE_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x0053);
const FAKE_IP_V4_BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const FAKE_IP_V4_PREFIX: u8 = 16;
const MAX_SPLIT_DNS_ENTRIES: usize = 128;
const MAX_SPLIT_DNS_SERVERS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawAdapter {
    pub alias: String,
    pub description: String,
    pub luid: u64,
    pub if_type: u32,
    pub oper_up: bool,
    pub unicast_ips: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_suffix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawRoute {
    pub luid: u64,
    pub destination: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawNrptPolicy {
    pub subkey_name: String,
    pub name_list: Vec<String>,
    pub generic_dns_servers: Vec<IpAddr>,
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

fn v4_contains(base: u32, prefix_len: u8, ip: Ipv4Addr) -> bool {
    let mask = v4_mask(prefix_len);
    (u32::from(ip) & mask) == (base & mask)
}

fn v6_contains(base: u128, prefix_len: u8, ip: Ipv6Addr) -> bool {
    let mask = v6_mask(prefix_len);
    (ip.to_bits() & mask) == (base & mask)
}

fn v4_overlap(a_base: u32, a_prefix: u8, b_base: u32, b_prefix: u8) -> bool {
    let mask = v4_mask(a_prefix.min(b_prefix));
    (a_base & mask) == (b_base & mask)
}

fn v6_overlap(a_base: u128, a_prefix: u8, b_base: u128, b_prefix: u8) -> bool {
    let mask = v6_mask(a_prefix.min(b_prefix));
    (a_base & mask) == (b_base & mask)
}

fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_contains(TAILSCALE_V4_BASE, TAILSCALE_V4_PREFIX, v4),
        IpAddr::V6(v6) => v6_contains(TAILSCALE_V6_BASE, TAILSCALE_V6_PREFIX, v6),
    }
}

fn is_tailscale_dns(ip: IpAddr) -> bool {
    ip == IpAddr::V4(TAILSCALE_DNS_V4) || ip == IpAddr::V6(TAILSCALE_DNS_V6)
}

fn is_active_tailscale_adapter(adapter: &RawAdapter) -> bool {
    let looks_like_tailscale = adapter.if_type == IF_TYPE_PROP_VIRTUAL_ID
        || contains_ascii_case_insensitive(&adapter.description, "tailscale");
    let has_tailscale_ip = adapter.unicast_ips.iter().copied().any(is_tailscale_ip);
    let has_tailscale_dns = adapter.dns_servers.iter().copied().any(is_tailscale_dns);
    adapter.oper_up && looks_like_tailscale && (has_tailscale_ip || has_tailscale_dns)
}

fn canonical_route_exclusion(destination: IpAddr, prefix_len: u8) -> Option<String> {
    if prefix_len == 0 {
        return None;
    }
    match destination {
        IpAddr::V4(ip) if prefix_len <= 32 => {
            let base = u32::from(ip) & v4_mask(prefix_len);
            // Exclude loopback, link-local, multicast, unspecified, default
            // fake-IP pool, and limited broadcast; skip prefixes already
            // covered by 100.64.0.0/10.
            let excluded = v4_overlap(base, prefix_len, u32::from_be_bytes([0, 0, 0, 0]), 8)
                || v4_overlap(base, prefix_len, u32::from_be_bytes([127, 0, 0, 0]), 8)
                || v4_overlap(base, prefix_len, u32::from_be_bytes([169, 254, 0, 0]), 16)
                || v4_overlap(base, prefix_len, u32::from_be_bytes([224, 0, 0, 0]), 4)
                || v4_overlap(base, prefix_len, FAKE_IP_V4_BASE, FAKE_IP_V4_PREFIX)
                || (prefix_len == 32 && base == u32::MAX);
            let covered_by_cgnat = prefix_len >= TAILSCALE_V4_PREFIX
                && (base & v4_mask(TAILSCALE_V4_PREFIX)) == TAILSCALE_V4_BASE;
            if excluded || covered_by_cgnat {
                None
            } else {
                Some(format!("{}/{prefix_len}", Ipv4Addr::from(base)))
            }
        }
        IpAddr::V6(ip) if prefix_len <= 128 => {
            let base = ip.to_bits() & v6_mask(prefix_len);
            let loopback = Ipv6Addr::LOCALHOST.to_bits();
            let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0).to_bits();
            let multicast = Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0).to_bits();
            let excluded = v6_overlap(base, prefix_len, loopback, 128)
                || v6_overlap(base, prefix_len, link_local, 10)
                || v6_overlap(base, prefix_len, multicast, 8)
                || (prefix_len == 128 && base == 0);
            let covered_by_ula = prefix_len >= TAILSCALE_V6_PREFIX
                && (base & v6_mask(TAILSCALE_V6_PREFIX)) == TAILSCALE_V6_BASE;
            if excluded || covered_by_ula {
                None
            } else {
                Some(format!("{}/{prefix_len}", Ipv6Addr::from_bits(base)))
            }
        }
        _ => None,
    }
}

fn normalize_split_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let valid = trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    });
    valid.then(|| trimmed.to_ascii_lowercase())
}

fn dedup_dns_servers(servers: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for ip in servers.iter().copied() {
        if ip.is_unspecified() || ip.is_multicast() || out.contains(&ip) {
            continue;
        }
        out.push(ip);
        if out.len() >= MAX_SPLIT_DNS_SERVERS {
            break;
        }
    }
    out
}

fn is_tailscale_nrpt_policy(policy: &RawNrptPolicy) -> bool {
    contains_ascii_case_insensitive(&policy.subkey_name, "tailscale")
        || policy
            .generic_dns_servers
            .iter()
            .copied()
            .any(is_tailscale_dns)
}

#[cfg(any(windows, test))]
fn split_reg_tokens(raw: &str) -> Vec<String> {
    raw.split(['\n', '\r', ';', ',', ' ', '\t', '\0'])
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn analyze(
    adapters: &[RawAdapter],
    routes: &[RawRoute],
    nrpt: &[RawNrptPolicy],
) -> Option<TailscaleCoexistence> {
    let adapter = adapters
        .iter()
        .find(|candidate| {
            is_active_tailscale_adapter(candidate)
                && contains_ascii_case_insensitive(&candidate.description, "tailscale")
        })
        .or_else(|| {
            adapters
                .iter()
                .find(|candidate| is_active_tailscale_adapter(candidate))
        })?;

    let alias = adapter.alias.trim();
    let interface_alias = valid_coexistence_interface(alias).then(|| alias.to_owned());

    let mut exit_node_active = false;
    let mut extra_exclusions = BTreeSet::new();
    for route in routes {
        if route.luid != adapter.luid {
            continue;
        }
        if route.prefix_len == 0 {
            exit_node_active = true;
            continue;
        }
        if let Some(cidr) = canonical_route_exclusion(route.destination, route.prefix_len) {
            extra_exclusions.insert(cidr);
        }
    }
    let mut route_exclusions = vec!["100.64.0.0/10".to_owned(), "fd7a:115c:a1e0::/48".to_owned()];
    route_exclusions.extend(extra_exclusions);

    let mut global_nrpt_override = false;
    let mut split_map = BTreeMap::<String, SplitDns>::new();

    for policy in nrpt {
        if !is_tailscale_nrpt_policy(policy) {
            continue;
        }
        let mut servers = dedup_dns_servers(&policy.generic_dns_servers);
        if servers.is_empty() {
            servers.push(IpAddr::V4(TAILSCALE_DNS_V4));
        }
        let interface = servers
            .iter()
            .copied()
            .any(is_tailscale_dns)
            .then(|| interface_alias.clone())
            .flatten();

        for raw_name in &policy.name_list {
            let trimmed = raw_name.trim();
            if trimmed == "." {
                global_nrpt_override = true;
                continue;
            }
            let Some(domain) = normalize_split_domain(trimmed) else {
                continue;
            };
            let entry = SplitDns {
                domain: domain.clone(),
                servers: servers.clone(),
                interface: interface.clone(),
            };
            split_map
                .entry(domain)
                .and_modify(|existing| {
                    if existing.interface.is_none() && entry.interface.is_some() {
                        *existing = entry.clone();
                    }
                })
                .or_insert(entry);
        }
    }

    let mut adapter_ts_dns: Vec<IpAddr> = adapter
        .dns_servers
        .iter()
        .copied()
        .filter(|ip| is_tailscale_dns(*ip))
        .collect();
    adapter_ts_dns = dedup_dns_servers(&adapter_ts_dns);
    if adapter_ts_dns.is_empty() {
        adapter_ts_dns.push(IpAddr::V4(TAILSCALE_DNS_V4));
    }

    if let Some(suffix) = normalize_split_domain(&adapter.dns_suffix) {
        split_map.entry(suffix.clone()).or_insert_with(|| SplitDns {
            domain: suffix,
            servers: adapter_ts_dns.clone(),
            interface: interface_alias.clone(),
        });
    }

    split_map
        .entry("ts.net".to_owned())
        .or_insert_with(|| SplitDns {
            domain: "ts.net".to_owned(),
            servers: vec![IpAddr::V4(TAILSCALE_DNS_V4)],
            interface: interface_alias.clone(),
        });

    let mut split_dns: Vec<SplitDns> = split_map.into_values().collect();
    if split_dns.len() > MAX_SPLIT_DNS_ENTRIES {
        let ts_net = split_dns
            .iter()
            .position(|entry| entry.domain == "ts.net")
            .map(|idx| split_dns.remove(idx));
        split_dns.truncate(MAX_SPLIT_DNS_ENTRIES.saturating_sub(usize::from(ts_net.is_some())));
        if let Some(entry) = ts_net {
            split_dns.push(entry);
        }
    }

    Some(TailscaleCoexistence {
        interface_alias,
        route_exclusions,
        split_dns,
        global_nrpt_override,
        exit_node_active,
    })
}

#[cfg(windows)]
pub(crate) fn snapshot() -> anyhow::Result<Option<TailscaleCoexistence>> {
    let adapters = read_adapters()?;
    let routes = read_routes()?;
    let nrpt = read_nrpt_policies();
    Ok(analyze(&adapters, &routes, &nrpt))
}

#[cfg(windows)]
mod native {
    use super::*;
    use anyhow::{Result, ensure};
    use std::{ffi::c_void, ptr};
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{
            IpHelper::{
                FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
                GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
                MIB_IPFORWARD_TABLE2,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
        },
    };
    use winreg::{
        RegKey,
        enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
    };

    const NRPT_KEY: &str =
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
    const MAX_ADAPTER_BUFFER_BYTES: u32 = 16 * 1024 * 1024;
    const MAX_ADAPTERS: usize = 1024;
    const MAX_ADDRESSES_PER_ADAPTER: usize = 256;
    const MAX_ROUTES: usize = 65536;
    const MAX_WIDE_CHARS: usize = 1024;

    struct RouteTable(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for RouteTable {
        fn drop(&mut self) {
            // SAFETY: self.0 is a non-null buffer allocated by GetIpForwardTable2
            // and is freed exactly once when RouteTable drops.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }

    fn sockaddr_to_ip(socket: *const SOCKADDR) -> Option<IpAddr> {
        if socket.is_null() {
            return None;
        }
        // SAFETY: socket is checked non-null and points into the live
        // GetAdaptersAddresses buffer. sa_family identifies the initialized
        // SOCKADDR_IN or SOCKADDR_IN6 layout; read_unaligned avoids assuming
        // stricter alignment than the buffer guarantees.
        match unsafe { (*socket).sa_family } {
            AF_INET => {
                // SAFETY: sa_family == AF_INET guarantees a valid SOCKADDR_IN.
                let addr = unsafe { ptr::read_unaligned(socket.cast::<SOCKADDR_IN>()) };
                // SAFETY: IN_ADDR::S_un.S_addr is a plain u32 in network byte order.
                Some(IpAddr::V4(Ipv4Addr::from(
                    unsafe { addr.sin_addr.S_un.S_addr }.to_ne_bytes(),
                )))
            }
            AF_INET6 => {
                // SAFETY: sa_family == AF_INET6 guarantees a valid SOCKADDR_IN6.
                let addr = unsafe { ptr::read_unaligned(socket.cast::<SOCKADDR_IN6>()) };
                // SAFETY: IN6_ADDR::u.Byte is a plain 16-byte array.
                Some(IpAddr::V6(Ipv6Addr::from(unsafe { addr.sin6_addr.u.Byte })))
            }
            _ => None,
        }
    }

    fn sockaddr_inet_to_ip(value: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: Only the union arm matching si_family populated by
        // GetIpForwardTable2 is accessed.
        unsafe {
            match value.si_family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                    value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ))),
                AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(value.Ipv6.sin6_addr.u.Byte))),
                _ => None,
            }
        }
    }

    fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0;
        while len < MAX_WIDE_CHARS {
            // SAFETY: ptr is checked non-null and points to a NUL-terminated
            // UTF-16 string inside the live GetAdaptersAddresses buffer; we stop
            // at the first NUL or MAX_WIDE_CHARS.
            let unit = unsafe { ptr.add(len).read() };
            if unit == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: The preceding loop verified `len` initialized u16 elements
        // starting at `ptr` within the live adapter buffer.
        let units = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(units)
    }

    pub(super) fn read_adapters() -> Result<Vec<RawAdapter>> {
        let mut size = 16 * 1024_u32;
        let mut buffer: Vec<u64> = Vec::new();
        let mut status = ERROR_BUFFER_OVERFLOW;
        for _ in 0..4 {
            ensure!(
                size <= MAX_ADAPTER_BUFFER_BYTES,
                "读取网卡信息所需缓冲区过大：{size}"
            );
            buffer.resize((size as usize).div_ceil(8).max(1), 0);
            // SAFETY: buffer is Vec<u64> (8-byte aligned, matching
            // IP_ADAPTER_ADDRESSES_LH) with byte length >= size; reserved is null
            // per GetAdaptersAddresses contract; &mut size is valid for read/write.
            status = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                    ptr::null::<c_void>(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            if status != ERROR_BUFFER_OVERFLOW {
                break;
            }
        }
        ensure!(status == 0, "读取网卡信息失败：{status}");

        let mut result = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut visited = 0;
        while !adapter.is_null() && visited < MAX_ADAPTERS {
            visited += 1;
            // SAFETY: adapter is non-null and points to an IP_ADAPTER_ADDRESSES_LH
            // element within the live `buffer` returned by GetAdaptersAddresses;
            // `visited` bounds traversal against malformed cycles.
            let entry = unsafe { &*adapter };
            adapter = entry.Next;

            let mut unicast_ips = Vec::new();
            let mut unicast = entry.FirstUnicastAddress;
            let mut seen_unicast = 0;
            while !unicast.is_null() && seen_unicast < MAX_ADDRESSES_PER_ADAPTER {
                seen_unicast += 1;
                // SAFETY: unicast is non-null within `buffer`, bounded by seen_unicast.
                let item = unsafe { &*unicast };
                if let Some(ip) = sockaddr_to_ip(item.Address.lpSockaddr) {
                    unicast_ips.push(ip);
                }
                unicast = item.Next;
            }

            let mut dns_servers = Vec::new();
            let mut server = entry.FirstDnsServerAddress;
            let mut seen_dns = 0;
            while !server.is_null() && seen_dns < MAX_ADDRESSES_PER_ADAPTER {
                seen_dns += 1;
                // SAFETY: server is non-null within `buffer`, bounded by seen_dns.
                let item = unsafe { &*server };
                if let Some(ip) = sockaddr_to_ip(item.Address.lpSockaddr) {
                    dns_servers.push(ip);
                }
                server = item.Next;
            }

            // SAFETY: NET_LUID_LH::Value is a u64 valid for any bit pattern
            // written by GetAdaptersAddresses.
            let luid = unsafe { entry.Luid.Value };
            result.push(RawAdapter {
                alias: pwstr_to_string(entry.FriendlyName),
                description: pwstr_to_string(entry.Description),
                luid,
                if_type: entry.IfType,
                oper_up: entry.OperStatus == IfOperStatusUp,
                unicast_ips,
                dns_servers,
                dns_suffix: pwstr_to_string(entry.DnsSuffix),
            });
        }
        Ok(result)
    }

    pub(super) fn read_routes() -> Result<Vec<RawRoute>> {
        let mut table = ptr::null_mut();
        // SAFETY: &mut table receives a newly allocated MIB_IPFORWARD_TABLE2
        // from IP Helper, wrapped in RouteTable to guarantee FreeMibTable runs.
        let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        ensure!(status == 0, "读取系统路由表失败：{status}");
        ensure!(!table.is_null(), "系统路由表为空指针");
        let table = RouteTable(table);
        // SAFETY: table.0 is non-null and initialized by GetIpForwardTable2.
        let count = unsafe { (*table.0).NumEntries as usize };
        ensure!(count <= MAX_ROUTES, "系统路由表过大");
        // SAFETY: Table holds NumEntries contiguous MIB_IPFORWARD_ROW2 entries
        // inside the live allocation owned by `table`. addr_of! avoids forming
        // an intermediate &[MIB_IPFORWARD_ROW2; 1] reference when count > 1.
        let rows = unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
                count,
            )
        };

        let mut result = Vec::with_capacity(count);
        for row in rows {
            let Some(destination) = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            // SAFETY: NET_LUID_LH::Value is a u64 valid for any bit pattern
            // written by GetIpForwardTable2.
            let luid = unsafe { row.InterfaceLuid.Value };
            result.push(RawRoute {
                luid,
                destination,
                prefix_len: row.DestinationPrefix.PrefixLength,
            });
        }
        Ok(result)
    }

    pub(super) fn read_nrpt_policies() -> Vec<RawNrptPolicy> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let root = match hklm.open_subkey_with_flags(NRPT_KEY, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => key,
            Err(_) => return Vec::new(),
        };
        let mut policies = Vec::new();
        for subkey_name in root.enum_keys().flatten() {
            let Ok(subkey) = root.open_subkey_with_flags(&subkey_name, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            let name_list = subkey
                .get_value::<String, _>("Name")
                .map(|raw| split_reg_tokens(&raw))
                .unwrap_or_default();
            let generic_dns_servers = subkey
                .get_value::<String, _>("GenericDNSServers")
                .map(|raw| {
                    split_reg_tokens(&raw)
                        .into_iter()
                        .filter_map(|token| token.parse::<IpAddr>().ok())
                        .collect()
                })
                .unwrap_or_default();
            policies.push(RawNrptPolicy {
                subkey_name,
                name_list,
                generic_dns_servers,
            });
        }
        policies
    }
}

#[cfg(windows)]
use native::{read_adapters, read_nrpt_policies, read_routes};

#[cfg(test)]
mod tests {
    use super::*;

    fn tailscale_adapter(alias: &str, luid: u64) -> RawAdapter {
        RawAdapter {
            alias: alias.to_owned(),
            description: "Tailscale Tunnel".to_owned(),
            luid,
            if_type: 53,
            oper_up: true,
            unicast_ips: vec![
                "100.64.0.42".parse().unwrap(),
                "fd7a:115c:a1e0::42".parse().unwrap(),
            ],
            dns_servers: vec![
                "100.100.100.100".parse().unwrap(),
                "fd7a:115c:a1e0::53".parse().unwrap(),
            ],
            dns_suffix: "tail1234.ts.net".to_owned(),
        }
    }

    #[test]
    fn returns_none_when_tailscale_is_absent_or_inactive() {
        let physical = RawAdapter {
            alias: "Ethernet".to_owned(),
            description: "Intel Ethernet".to_owned(),
            luid: 1,
            if_type: 6,
            oper_up: true,
            unicast_ips: vec!["192.168.1.10".parse().unwrap()],
            dns_servers: vec!["192.168.1.1".parse().unwrap()],
            dns_suffix: "lan".to_owned(),
        };
        let mut down_ts = tailscale_adapter("Tailscale", 2);
        down_ts.oper_up = false;
        let unrelated_wintun = RawAdapter {
            alias: "WireGuard".to_owned(),
            description: "WireGuard Tunnel".to_owned(),
            luid: 3,
            if_type: 53,
            oper_up: true,
            unicast_ips: vec!["10.8.0.2".parse().unwrap()],
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            dns_suffix: String::new(),
        };
        assert_eq!(
            analyze(&[physical, down_ts, unrelated_wintun], &[], &[]),
            None
        );
    }

    #[test]
    fn collects_magic_dns_suffix_and_subnet_router_routes() {
        let adapter = tailscale_adapter("Tailscale 2", 42);
        let routes = vec![
            RawRoute {
                luid: 42,
                destination: "100.100.100.100".parse().unwrap(),
                prefix_len: 32,
            },
            RawRoute {
                luid: 42,
                destination: "10.20.30.99".parse().unwrap(),
                prefix_len: 24,
            },
            RawRoute {
                luid: 42,
                destination: "fd00:abcd::5".parse().unwrap(),
                prefix_len: 48,
            },
            RawRoute {
                luid: 99,
                destination: "172.16.0.0".parse().unwrap(),
                prefix_len: 12,
            },
        ];
        let result = analyze(&[adapter], &routes, &[]).expect("active tailscale");
        assert_eq!(result.interface_alias.as_deref(), Some("Tailscale 2"));
        assert!(!result.exit_node_active);
        assert!(!result.global_nrpt_override);
        assert_eq!(
            result.route_exclusions,
            vec![
                "100.64.0.0/10",
                "fd7a:115c:a1e0::/48",
                "10.20.30.0/24",
                "fd00:abcd::/48",
            ]
        );
        assert_eq!(result.split_dns.len(), 2);
        let suffix = result
            .split_dns
            .iter()
            .find(|entry| entry.domain == "tail1234.ts.net")
            .unwrap();
        assert_eq!(suffix.interface.as_deref(), Some("Tailscale 2"));
        assert_eq!(
            suffix.servers,
            vec![
                "100.100.100.100".parse::<IpAddr>().unwrap(),
                "fd7a:115c:a1e0::53".parse::<IpAddr>().unwrap(),
            ]
        );
        let ts_net = result
            .split_dns
            .iter()
            .find(|entry| entry.domain == "ts.net")
            .unwrap();
        assert_eq!(ts_net.interface.as_deref(), Some("Tailscale 2"));
        assert_eq!(
            ts_net.servers,
            vec!["100.100.100.100".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn detects_exit_node_for_v4_and_v6_default_routes() {
        let adapter = tailscale_adapter("Tailscale", 7);
        let v4_default = vec![RawRoute {
            luid: 7,
            destination: "0.0.0.0".parse().unwrap(),
            prefix_len: 0,
        }];
        let res_v4 = analyze(std::slice::from_ref(&adapter), &v4_default, &[]).unwrap();
        assert!(res_v4.exit_node_active);
        assert_eq!(
            res_v4.route_exclusions,
            vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        );

        let v6_default = vec![RawRoute {
            luid: 7,
            destination: "::".parse().unwrap(),
            prefix_len: 0,
        }];
        let res_v6 = analyze(&[adapter], &v6_default, &[]).unwrap();
        assert!(res_v6.exit_node_active);
    }

    #[test]
    fn parses_global_nrpt_override_and_domain_scoped_split_rules() {
        let adapter = tailscale_adapter("Tailscale", 11);
        let nrpt = vec![
            RawNrptPolicy {
                subkey_name: "{tailscale-global}".to_owned(),
                name_list: vec![".".to_owned()],
                generic_dns_servers: vec!["100.100.100.100".parse().unwrap()],
            },
            RawNrptPolicy {
                subkey_name: "{guid-1}".to_owned(),
                name_list: vec![".corp.internal.".to_owned()],
                generic_dns_servers: vec!["100.100.100.100".parse().unwrap()],
            },
            RawNrptPolicy {
                subkey_name: "Tailscale-Custom".to_owned(),
                name_list: vec![".private.example".to_owned()],
                generic_dns_servers: vec!["10.20.0.53".parse().unwrap()],
            },
            RawNrptPolicy {
                subkey_name: "Tailscale-EmptyServers".to_owned(),
                name_list: vec![".fallback.internal".to_owned()],
                generic_dns_servers: vec![],
            },
            RawNrptPolicy {
                subkey_name: "{other-vpn}".to_owned(),
                name_list: vec![".".to_owned(), ".other.example".to_owned()],
                generic_dns_servers: vec!["10.99.0.1".parse().unwrap()],
            },
        ];
        let result = analyze(&[adapter], &[], &nrpt).unwrap();
        assert!(result.global_nrpt_override);
        let corp = result
            .split_dns
            .iter()
            .find(|entry| entry.domain == "corp.internal")
            .unwrap();
        assert_eq!(corp.interface.as_deref(), Some("Tailscale"));
        let custom = result
            .split_dns
            .iter()
            .find(|entry| entry.domain == "private.example")
            .unwrap();
        assert_eq!(custom.interface, None);
        assert_eq!(
            custom.servers,
            vec!["10.20.0.53".parse::<IpAddr>().unwrap()]
        );
        let fallback = result
            .split_dns
            .iter()
            .find(|entry| entry.domain == "fallback.internal")
            .unwrap();
        assert_eq!(fallback.interface.as_deref(), Some("Tailscale"));
        assert_eq!(
            fallback.servers,
            vec!["100.100.100.100".parse::<IpAddr>().unwrap()]
        );
        assert!(
            result
                .split_dns
                .iter()
                .all(|entry| entry.domain != "other.example" && entry.domain != ".")
        );
    }

    #[test]
    fn excludes_loopback_link_local_multicast_unspecified_and_fake_ip() {
        let adapter = tailscale_adapter("Tailscale", 5);
        let routes = vec![
            RawRoute {
                luid: 5,
                destination: "127.0.0.0".parse().unwrap(),
                prefix_len: 8,
            },
            RawRoute {
                luid: 5,
                destination: "169.254.0.0".parse().unwrap(),
                prefix_len: 16,
            },
            RawRoute {
                luid: 5,
                destination: "224.0.0.0".parse().unwrap(),
                prefix_len: 4,
            },
            RawRoute {
                luid: 5,
                destination: "198.18.0.0".parse().unwrap(),
                prefix_len: 16,
            },
            RawRoute {
                luid: 5,
                destination: "198.18.10.0".parse().unwrap(),
                prefix_len: 24,
            },
            RawRoute {
                luid: 5,
                destination: "198.18.0.0".parse().unwrap(),
                prefix_len: 15,
            },
            RawRoute {
                luid: 5,
                destination: "0.0.0.0".parse().unwrap(),
                prefix_len: 8,
            },
            RawRoute {
                luid: 5,
                destination: "255.255.255.255".parse().unwrap(),
                prefix_len: 32,
            },
            RawRoute {
                luid: 5,
                destination: "::1".parse().unwrap(),
                prefix_len: 128,
            },
            RawRoute {
                luid: 5,
                destination: "fe80::".parse().unwrap(),
                prefix_len: 10,
            },
            RawRoute {
                luid: 5,
                destination: "ff00::".parse().unwrap(),
                prefix_len: 8,
            },
            RawRoute {
                luid: 5,
                destination: "::".parse().unwrap(),
                prefix_len: 128,
            },
            RawRoute {
                luid: 5,
                destination: "192.168.50.0".parse().unwrap(),
                prefix_len: 24,
            },
        ];
        let result = analyze(&[adapter], &routes, &[]).unwrap();
        assert_eq!(
            result.route_exclusions,
            vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48", "192.168.50.0/24",]
        );
    }

    #[test]
    fn splits_registry_sz_and_multi_sz_tokens() {
        assert_eq!(
            split_reg_tokens(".tail1234.ts.net\n.corp.internal\0"),
            vec![".tail1234.ts.net", ".corp.internal"]
        );
        assert_eq!(
            split_reg_tokens("100.100.100.100; fd7a:115c:a1e0::53"),
            vec!["100.100.100.100", "fd7a:115c:a1e0::53"]
        );
    }
}
