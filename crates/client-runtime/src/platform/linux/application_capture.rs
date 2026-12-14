//! Privileged Linux capture policy for freshly launched application cohorts.
//!
//! The fixed supervisor owns the root cgroups and the private TUN queues. A
//! user-delegated cgroup or a PID moved after launch cannot attest a socket.
use anyhow::{Context, Result, bail, ensure};
use peko_client_core::capture_wire::{
    UNIX_CAPTURE_WIRE_CONTRACT, UnixTransportContract, encode_activate, encode_control_hello,
    encode_flow_header,
};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::FileTypeExt, fs::MetadataExt, fs::OpenOptionsExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const IP: &str = "/usr/sbin/ip";
const NFT: &str = "/usr/sbin/nft";
const FAMILIES: [(&str, &str); 2] = [("-4", "ip"), ("-6", "ip6")];
// Included in exact route and rule removal selectors.
const ROUTE_PROTOCOL: &str = "186";

/// Linux native capture remains disabled until OS-native isolation verification
/// signs off on an executable bundle.
#[allow(dead_code)]
pub(crate) const QUALIFIED: bool = false;

/// Shared `CWP1`/`ACT1`/`MAF1` Unix socket wire contract aligned with Meow's
/// `MEOW_CLASH_CAPTURE_SOCKET` / `MEOW_CLASH_CAPTURE_PEER_PID` ingress bridge.
#[allow(dead_code)]
pub(crate) const WIRE_CONTRACT: UnixTransportContract = UNIX_CAPTURE_WIRE_CONTRACT;

#[allow(dead_code)]
pub(crate) fn verify_peer_credentials(
    stream: &UnixStream,
    expected_pid: u32,
    expected_uid: u32,
) -> Result<()> {
    // SAFETY: `libc::ucred` is plain-old-data and receives SO_PEERCRED bytes
    // synchronously while `stream` stays alive.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    ensure!(
        status == 0
            && length as usize == std::mem::size_of::<libc::ucred>()
            && credentials.pid > 0
            && credentials.pid as u32 == expected_pid
            && credentials.uid == expected_uid,
        "Unverified Linux capture peer"
    );
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn encode_cohort_control_hello(generation: Uuid, restricted: bool) -> [u8; 21] {
    encode_control_hello(generation, restricted)
}

#[allow(dead_code)]
pub(crate) const fn encode_cohort_activate() -> [u8; 4] {
    encode_activate()
}

#[allow(dead_code)]
pub(crate) fn encode_cohort_flow(
    generation: Uuid,
    protocol: u8,
    source: std::net::SocketAddr,
    destination: std::net::SocketAddr,
    image: Option<&str>,
) -> Result<Vec<u8>> {
    encode_flow_header(generation, protocol, source, destination, image)
}

pub(crate) struct Cohort {
    application: PathBuf,
    executable: File,
    cgroup: PathBuf,
    device: String,
    tunnel: Option<File>,
    index: u32,
    mark: String,
    verified_mark: String,
    table: String,
    priority: String,
    uid: u32,
    routes: [bool; 2],
    rules: [bool; 2],
    owns_cgroup: bool,
}

impl Cohort {
    fn prepare(application: &Path, uid: u32) -> Result<Self> {
        ensure!(
            uid != 0,
            "Linux capture requires a non-root application UID"
        );
        let executable = exact_application(application)?;
        let id = Uuid::new_v4().simple().to_string();
        let slot = u32::from_str_radix(&id[..5], 16)?;
        let mut cohort = Self {
            application: application.to_owned(),
            executable,
            cgroup: Path::new(CGROUP_ROOT).join(format!("cor_app_{id}")),
            device: format!("ca{}", &id[..12]),
            tunnel: None,
            index: 0,
            mark: format!("0x{:08x}", 0xca00_0000 | slot),
            verified_mark: format!("0x{:08x}", 0xcb00_0000 | slot),
            table: (0x4400_0000 | slot).to_string(),
            priority: (10_000 + (slot & 0x3fff)).to_string(),
            uid,
            routes: [false; 2],
            rules: [false; 2],
            owns_cgroup: false,
        };
        cohort.check_reservation()?;
        fs::create_dir(&cohort.cgroup).context("Cannot create a private application cgroup")?;
        cohort.owns_cgroup = true;
        for entry in ["cgroup.procs", "cgroup.threads", "cgroup.kill"] {
            let metadata = fs::metadata(cohort.cgroup.join(entry))?;
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "Application cgroup has delegated writers"
            );
        }
        let directory = cohort.cgroup.metadata()?;
        ensure!(
            directory.uid() == 0 && directory.mode() & 0o022 == 0,
            "Application cgroup has a delegated directory"
        );
        cohort.tunnel = Some(open_tun(&cohort.device)?);
        let device = CString::new(cohort.device.as_str())?;
        // SAFETY: device is a live, NUL-terminated interface name in this network namespace.
        cohort.index = unsafe { libc::if_nametoindex(device.as_ptr()) };
        ensure!(cohort.index != 0, "Private capture TUN disappeared");
        ip(&["link", "set", "dev", &cohort.device, "addrgenmode", "none"])?;
        ip(&["link", "set", "dev", &cohort.device, "up"])?;
        Ok(cohort)
    }

    pub(crate) fn application(&self) -> &Path {
        &self.application
    }

    // The launch supervisor must exec this descriptor after entering the
    // cohort and dropping credentials. A re-open by pathname can race an update.
    pub(crate) fn executable(&self) -> &File {
        &self.executable
    }

    pub(crate) fn cgroup(&self) -> &Path {
        &self.cgroup
    }

    pub(crate) fn tunnel(&self) -> &File {
        self.tunnel.as_ref().expect("prepared capture TUN")
    }

    fn reserved_marks(&self) -> String {
        format!("{{ {}, {} }}", self.mark, self.verified_mark)
    }

    fn check_reservation(&self) -> Result<()> {
        let mark = u32::from_str_radix(&self.mark[2..], 16)?;
        let verified = u32::from_str_radix(&self.verified_mark[2..], 16)?;
        for (family, _) in FAMILIES {
            let routes = ip_rows(&[family, "route", "show", "table", "all"])?;
            ensure!(
                !routes
                    .iter()
                    .any(|row| value_is(&row["table"], &self.table)),
                "Linux capture policy routing table is in use"
            );
            for row in ip_rows(&[family, "rule", "show"])? {
                ensure!(
                    !value_is(&row["table"], &self.table)
                        && !value_is(&row["priority"], &self.priority),
                    "Linux capture policy routing selector is in use"
                );
                if let Some(value) = row.get("fwmark") {
                    let value = mark_value(value)?;
                    let mask = row
                        .get("fwmask")
                        .map(mark_value)
                        .transpose()?
                        .unwrap_or(u32::MAX);
                    ensure!(
                        mark & mask != value & mask && verified & mask != value & mask,
                        "Linux capture mark is in use"
                    );
                }
            }
        }
        Ok(())
    }

    fn route(&self, family: &str, operation: &str) -> Result<()> {
        ip(&[
            family,
            "route",
            operation,
            "table",
            &self.table,
            "default",
            "dev",
            &self.device,
            "protocol",
            ROUTE_PROTOCOL,
        ])?;
        Ok(())
    }

    fn rule(&self, family: &str, operation: &str) -> Result<()> {
        let mark = format!("{}/0xffffffff", self.mark);
        let uid = format!("{}-{}", self.uid, self.uid);
        let mut args = vec![
            family,
            "rule",
            operation,
            "pref",
            &self.priority,
            "fwmark",
            &mark,
        ];
        // IPv4 netfilter rerouting can lose the socket UID. The packet's
        // original socket UID and cgroup are still verified in LOCAL_OUT.
        if family == "-6" {
            args.extend(["uidrange", &uid]);
        }
        args.extend(["lookup", &self.table, "protocol", ROUTE_PROTOCOL]);
        ip(&args)?;
        Ok(())
    }

    fn close_routes(&mut self, failure: &mut Option<anyhow::Error>) {
        for (i, (family, _)) in FAMILIES.into_iter().enumerate() {
            if self.rules[i] {
                record_cleanup(self.rule(family, "del"), failure, &mut self.rules[i]);
            }
            if self.routes[i] {
                record_cleanup(self.route(family, "del"), failure, &mut self.routes[i]);
            }
        }
    }

    fn close_cgroup(&mut self) -> Result<()> {
        if !self.owns_cgroup {
            return Ok(());
        }
        if self.remove_empty_cgroup()? {
            return Ok(());
        }
        // Only descendants of launches admitted by the supervisor can enter
        // this root-owned subtree. Revoke just this fresh cohort.
        fs::write(self.cgroup.join("cgroup.kill"), b"1")?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !self.remove_empty_cgroup()? {
            ensure!(
                Instant::now() < deadline,
                "Application cohort did not empty after revocation"
            );
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn remove_empty_cgroup(&mut self) -> Result<bool> {
        match fs::remove_dir(&self.cgroup) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => return Ok(false),
            Err(error) => return Err(error).context("Cannot release the application cgroup"),
        }
        self.owns_cgroup = false;
        Ok(true)
    }
}

impl Drop for Cohort {
    fn drop(&mut self) {
        self.close_routes(&mut None);
        let _ = self.close_cgroup();
    }
}

pub(crate) struct Capture {
    table: String,
    cohorts: Vec<Cohort>,
    armed: bool,
    attempted: bool,
}

impl Capture {
    pub(crate) fn prepare(generation: Uuid, applications: &[PathBuf], uid: u32) -> Result<Self> {
        // SAFETY: geteuid has no arguments or preconditions.
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "Linux capture requires a fixed privileged supervisor"
        );
        ensure!(
            !generation.is_nil() && !applications.is_empty(),
            "Application capture scope is empty"
        );
        ensure!(
            Path::new(CGROUP_ROOT).canonicalize()? == Path::new(CGROUP_ROOT)
                && Path::new(CGROUP_ROOT).join("cgroup.controllers").is_file(),
            "Unified cgroup v2 is unavailable"
        );
        let mut capture = Self {
            table: format!("cor_{}", generation.simple()),
            cohorts: Vec::with_capacity(applications.len()),
            armed: false,
            attempted: false,
        };
        for application in applications {
            ensure!(
                !capture
                    .cohorts
                    .iter()
                    .any(|cohort| cohort.application() == application),
                "Duplicate Linux capture application identity"
            );
            capture.cohorts.push(Cohort::prepare(application, uid)?);
        }
        Ok(capture)
    }

    pub(crate) fn cohorts(&self) -> &[Cohort] {
        &self.cohorts
    }

    pub(crate) fn activate(&mut self) -> Result<()> {
        ensure!(
            !self.attempted,
            "Application capture generation already used"
        );
        self.attempted = true;
        if let Err(activation) = self.install() {
            self.revoke()
                .with_context(|| format!("Linux capture rollback failed after {activation:#}"))?;
            return Err(activation);
        }
        Ok(())
    }

    fn install(&mut self) -> Result<()> {
        for cohort in &mut self.cohorts {
            cohort.check_reservation()?;
            for (i, (family, _)) in FAMILIES.into_iter().enumerate() {
                cohort.route(family, "add")?;
                cohort.routes[i] = true;
                cohort.rule(family, "add")?;
                cohort.rules[i] = true;
            }
        }
        nft(&self.nft_program())?;
        self.armed = true;
        Ok(())
    }

    fn nft_program(&self) -> String {
        use std::fmt::Write as _;

        let table = &self.table;
        let mut script = String::new();
        for (_, family) in FAMILIES {
            let target = format!("{family} {table}");
            // Both families are created in one transaction. Existing tables
            // with the same name must fail instead of becoming our property.
            let _ = writeln!(script, "create table {target}");
            let _ = writeln!(
                script,
                "add chain {target} classify {{ type route hook output priority mangle; policy accept; }}"
            );
            let _ = writeln!(
                script,
                "add chain {target} verify {{ type filter hook output priority filter; policy accept; }}"
            );
            let _ = writeln!(
                script,
                "add chain {target} egress {{ type filter hook postrouting priority filter; policy accept; }}"
            );
            let _ = writeln!(
                script,
                "add chain {target} forward {{ type filter hook forward priority filter; policy accept; }}"
            );
            for cohort in &self.cohorts {
                let reserved = cohort.reserved_marks();
                let _ = writeln!(
                    script,
                    "add rule {target} classify meta mark {reserved} drop"
                );
            }
            let _ = writeln!(
                script,
                "add rule {target} classify meta l4proto != {{ tcp, udp }} return"
            );
            let _ = writeln!(
                script,
                "add rule {target} classify fib daddr type {{ local, broadcast, multicast }} return"
            );
            let link_local = if family == "ip" {
                "169.254.0.0/16"
            } else {
                "fe80::/10"
            };
            let _ = writeln!(
                script,
                "add rule {target} classify {family} daddr {link_local} return"
            );
            for cohort in &self.cohorts {
                let group = cohort.cgroup.file_name().unwrap().to_str().unwrap();
                let uid = cohort.uid;
                let mark = &cohort.mark;
                let verified = &cohort.verified_mark;
                let reserved = cohort.reserved_marks();
                let index = cohort.index;
                let owner = format!("meta skuid {uid} socket cgroupv2 level 1 \"{group}\"");
                let _ = writeln!(
                    script,
                    "add rule {target} classify {owner} meta mark set {mark}"
                );
                // LOCAL_OUT's interface is from before rerouting. Check the
                // socket here and the actual output device in POSTROUTING.
                let _ = writeln!(
                    script,
                    "add rule {target} verify meta mark {mark} {owner} meta l4proto {{ tcp, udp }} meta mark set {verified} accept"
                );
                let _ = writeln!(script, "add rule {target} verify meta mark {reserved} drop");
                let _ = writeln!(
                    script,
                    "add rule {target} egress oif {index} meta mark {verified} accept"
                );
                let _ = writeln!(script, "add rule {target} egress oif {index} drop");
                let _ = writeln!(script, "add rule {target} egress meta mark {reserved} drop");
                let _ = writeln!(script, "add rule {target} forward oif {index} drop");
            }
        }
        script
    }

    // The daemon keeps the other end of the private lease stream. EOF, an
    // explicit stop, or a broken peer all enter the same recovery path.
    pub(crate) fn wait_for_revocation(mut self, mut lease: UnixStream) -> Result<()> {
        let read = loop {
            match lease.read(&mut [0]) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result,
            }
        };
        self.revoke()?;
        read.context("Linux capture owner lease failed")?;
        Ok(())
    }

    pub(crate) fn revoke(&mut self) -> Result<()> {
        let mut failure = None;
        if self.armed {
            let mut fence = String::new();
            for (_, family) in FAMILIES {
                let target = format!("{family} {}", self.table);
                fence.push_str(&format!("flush chain {target} verify\n"));
                fence.push_str(&format!("flush chain {target} egress\n"));
                for cohort in &self.cohorts {
                    let index = cohort.index;
                    let reserved = cohort.reserved_marks();
                    fence.push_str(&format!(
                        "add rule {target} verify meta mark {reserved} drop\n"
                    ));
                    fence.push_str(&format!("add rule {target} egress oif {index} drop\n"));
                    fence.push_str(&format!(
                        "add rule {target} egress meta mark {reserved} drop\n"
                    ));
                }
            }
            if let Err(error) = nft(&fence) {
                failure = Some(error);
            }
        }
        for cohort in &mut self.cohorts {
            if let Err(error) = cohort.close_cgroup() {
                failure.get_or_insert(error);
            }
            cohort.close_routes(&mut failure);
        }
        // Keep the owned fail-closed fence if a capture cohort still exists.
        if self.cohorts.iter().any(|cohort| cohort.owns_cgroup) {
            return Err(
                failure.unwrap_or_else(|| anyhow::anyhow!("Linux capture cohort was not released"))
            );
        }
        if self.armed {
            let mut removal = String::new();
            for (_, family) in FAMILIES {
                removal.push_str(&format!("delete table {family} {}\n", self.table));
            }
            record_cleanup(nft(&removal), &mut failure, &mut self.armed);
        }
        if let Some(error) = failure {
            return Err(error);
        }
        self.cohorts.clear();
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}

fn exact_application(path: &Path) -> Result<File> {
    ensure!(
        path.is_absolute() && path.canonicalize()?.as_os_str() == path.as_os_str(),
        "Linux capture requires an exact absolute executable path"
    );
    let mut executable = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = executable.metadata()?;
    ensure!(
        metadata.is_file() && metadata.mode() & 0o111 != 0 && metadata.mode() & 0o6000 == 0,
        "Linux capture requires an ordinary executable"
    );
    let mut magic = [0; 4];
    executable.read_exact(&mut magic)?;
    ensure!(&magic == b"\x7fELF", "Linux capture requires an ELF image");
    ensure!(
        fs::read_link(format!("/proc/self/fd/{}", executable.as_raw_fd()))? == path,
        "Linux capture executable changed during verification"
    );
    Ok(executable)
}

fn open_tun(name: &str) -> Result<File> {
    ensure!(
        name.len() < libc::IFNAMSIZ && name.is_ascii(),
        "Invalid capture TUN name"
    );
    // SAFETY: the ifreq C struct contains only integer, pointer and byte-array
    // fields, all of which permit zero. TUNSETIFF uses the name and flags.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dest, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dest = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags =
        (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    let tunnel = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    let metadata = tunnel.metadata()?;
    ensure!(
        metadata.file_type().is_char_device()
            && libc::major(metadata.rdev()) == 10
            && libc::minor(metadata.rdev()) == 200,
        "Invalid kernel TUN device"
    );
    // SAFETY: request is an initialized ifreq with a NUL-terminated name, and
    // tunnel stays open while the kernel reads and writes the ifreq.
    if unsafe { libc::ioctl(tunnel.as_raw_fd(), libc::TUNSETIFF, &mut request) } != 0 {
        return Err(io::Error::last_os_error())
            .context("Cannot create private application capture TUN");
    }
    Ok(tunnel)
}

fn value_is(value: &Value, numeric: &str) -> bool {
    value.as_str() == Some(numeric) || value.as_u64().is_some_and(|n| n.to_string() == numeric)
}

fn mark_value(value: &Value) -> Result<u32> {
    if let Some(numeric) = value.as_u64() {
        return Ok(numeric.try_into()?);
    }
    let text = value
        .as_str()
        .context("Unknown policy routing mark format")?;
    if let Some(hex) = text.strip_prefix("0x") {
        Ok(u32::from_str_radix(hex, 16)?)
    } else {
        Ok(text.parse()?)
    }
}

fn record_cleanup(result: Result<()>, failure: &mut Option<anyhow::Error>, owned: &mut bool) {
    match result {
        Ok(()) => *owned = false,
        Err(error) => {
            failure.get_or_insert(error);
        }
    }
}

fn ip(args: &[&str]) -> Result<Vec<u8>> {
    fixed_command(IP, args, None)
}

fn ip_rows(args: &[&str]) -> Result<Vec<Value>> {
    let args = ["-j", "-N"]
        .into_iter()
        .chain(args.iter().copied())
        .collect::<Vec<_>>();
    serde_json::from_slice(&ip(&args)?).context("Cannot read kernel policy routing ownership")
}

fn nft(script: &str) -> Result<()> {
    fixed_command(NFT, &["-f", "-"], Some(script)).map(|_| ())
}

fn fixed_command(path: &str, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Cannot invoke {path}"))?;
    if let Some(input) = input {
        let mut stdin = child
            .stdin
            .take()
            .context("Missing rule transaction input")?;
        let sent = stdin.write_all(input.as_bytes());
        drop(stdin);
        if let Err(error) = sent {
            let _ = child.wait();
            return Err(error).context("Cannot submit application capture rules");
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("{path}: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(output.stdout)
}

#[cfg(test)]
#[path = "application_capture_tests.rs"]
pub(crate) mod tests;
