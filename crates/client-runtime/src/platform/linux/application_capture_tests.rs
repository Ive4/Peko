use super::*;
use std::{
    io::{BufRead, BufReader},
    net::UdpSocket,
    os::{fd::OwnedFd, unix::fs::symlink},
    process::{Child, ChildStdin},
};

pub(crate) fn application_capture_linux() {
    assert_unix_wire_readiness();
    let executable = Path::new("/proc/self/exe").canonicalize().unwrap();
    assert_eq!(
        exact_application(&executable)
            .unwrap()
            .metadata()
            .unwrap()
            .ino(),
        executable.metadata().unwrap().ino()
    );
    let alias = std::env::temp_dir().join(format!("peko-capture-alias-{}", Uuid::new_v4()));
    symlink(&executable, &alias).unwrap();
    assert!(exact_application(&alias).is_err());
    fs::remove_file(&alias).unwrap();
    assert!(exact_application(Path::new("relative")).is_err());

    if let Some(uid) = std::env::var_os("PEKO_D2_LINUX_GUEST_UID") {
        let uid = uid.to_str().unwrap().parse().unwrap();
        native_capture(uid);
    }
}

fn native_capture(uid: u32) {
    let marker = Path::new("/etc/peko-compatibility-vm");
    let metadata = marker.metadata().unwrap();
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.mode() & 0o777, 0o444);
    assert_eq!(
        fs::read_to_string(marker).unwrap().trim(),
        "peko disposable compatibility guest v1"
    );
    let lab_id = std::env::var("PEKO_D2_LINUX_GUEST_ID").expect("verified Noble guest ID");
    assert!(lab_id.len() == 32 && lab_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let lab_marker = Path::new("/etc/peko-sdd-lab-id");
    let metadata = lab_marker.metadata().unwrap();
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.mode() & 0o777, 0o444);
    assert_eq!(fs::read_to_string(lab_marker).unwrap().trim(), lab_id);
    let virtualization = fixed_command("/usr/bin/systemd-detect-virt", &["--vm"], None).unwrap();
    // The owned QEMU guest reports the hypervisor vendor under WHPX.
    let qemu_on_whpx = virtualization == b"microsoft\n"
        && fs::read_to_string("/sys/class/dmi/id/sys_vendor")
            .is_ok_and(|name| name.trim() == "QEMU")
        && fs::read_to_string("/sys/class/dmi/id/product_name")
            .is_ok_and(|name| name.trim() == "Standard PC (Q35 + ICH9, 2009)");
    assert!(matches!(virtualization.as_slice(), b"qemu\n" | b"kvm\n") || qemu_on_whpx);
    assert_ne!(
        fs::read_link("/proc/1/ns/net").unwrap(),
        fs::read_link("/proc/self/ns/net").unwrap(),
        "native capture requires a private network namespace"
    );
    assert_ne!(uid, 0);
    let root = std::env::temp_dir().join(format!("cor-app-fixture-{}", Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let _fixture = Fixture(root.clone());
    let a = root.join("one/bin");
    let b = root.join("two/bin");
    let python = Path::new("/usr/bin/python3").canonicalize().unwrap();
    for path in [&a, &b] {
        fs::create_dir(path.parent().unwrap()).unwrap();
        fs::copy(&python, path).unwrap();
    }

    ip(&["link", "set", "lo", "up"]).unwrap();
    add_uplink("first", "198.18.0.1/24", "fd20:305::1/64");
    let occupied = Uuid::new_v4();
    let occupied_table = format!("ip cor_{}", occupied.simple());
    nft(&format!("create table {occupied_table}\n")).unwrap();
    let occupied_state = snapshot();
    let mut rejected = Capture::prepare(occupied, std::slice::from_ref(&a), uid).unwrap();
    let rejected_group = rejected.cohorts()[0].cgroup().to_owned();
    assert!(rejected.activate().is_err());
    assert!(!rejected_group.exists());
    assert_eq!(snapshot(), occupied_state);

    let initial = snapshot();
    let mut capture = Capture::prepare(Uuid::new_v4(), std::slice::from_ref(&a), uid).unwrap();
    capture.activate().unwrap();
    let group = capture.cohorts()[0].cgroup();
    assert_eq!(capture.cohorts()[0].application(), &a);
    assert_eq!(
        capture.cohorts()[0].executable().metadata().unwrap().ino(),
        a.metadata().unwrap().ino()
    );

    let dns = UdpSocket::bind(("127.0.0.53", 53)).unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut bypass = Peer::start(&b, uid, None);
    bypass.send();
    assert!(read_packets(capture.cohorts()[0].tunnel(), Duration::from_millis(250)).is_empty());
    let mut buffer = [0; 64];
    let (length, _) = dns.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"fixture-dns");

    // The unrelated socket has the right UID. Try a forged proof before
    // classification and the routing mark both before and after verification.
    let cohort = &capture.cohorts()[0];
    let mark = &cohort.mark;
    let verified = &cohort.verified_mark;
    nft(&format!(
        "create table ip fixture_outside\n\
         add chain ip fixture_outside early {{ type route hook output priority -155; policy accept; }}\n\
         add chain ip fixture_outside middle {{ type route hook output priority -145; policy accept; }}\n\
         add chain ip fixture_outside late {{ type route hook output priority 5; policy accept; }}\n\
         add rule ip fixture_outside early meta skuid {uid} udp dport 32052 meta mark set {verified}\n\
         add rule ip fixture_outside middle meta skuid {uid} udp dport 32053 meta mark set {mark}\n\
         add rule ip fixture_outside late meta skuid {uid} udp dport 32054 meta mark set {mark}\n"
    ))
    .unwrap();
    for port in 32052..=32054 {
        bypass.command(&format!("tagged {port}"));
        let result = bypass.line();
        let packets = read_packets(cohort.tunnel(), Duration::from_millis(100));
        assert_eq!(
            (result.as_str(), packets.is_empty()),
            ("denied:1", true),
            "tagged unrelated UDP on port {port}"
        );
    }
    nft("delete table ip fixture_outside\n").unwrap();

    // Characterize the old-socket limit with the same effective UID on both
    // old and new sockets. Only this test can migrate a running process.
    fs::write(group.join("cgroup.procs"), bypass.child.id().to_string()).unwrap();
    bypass.command("old");
    assert!(read_packets(capture.cohorts()[0].tunnel(), Duration::from_millis(250)).is_empty());
    bypass.command("new");
    let packets = read_packets(capture.cohorts()[0].tunnel(), Duration::from_millis(400));
    assert!(contains(&packets, b"new-socket"), "{packets:?}");
    // Remove this test-only migrated process before exercising cohort ownership.
    drop(bypass);

    let mut selected = Peer::start(&a, uid, Some(group));
    selected.send();
    let packets = read_packets(capture.cohorts()[0].tunnel(), Duration::from_millis(500));
    assert_packets(&packets);
    let (length, _) = dns.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"fixture-dns");

    // A verified socket must fail closed if its route resolves to the uplink.
    cohort.rule("-4", "del").unwrap();
    selected.command("tagged 32055");
    let wrong_egress = selected.line();
    cohort.rule("-4", "add").unwrap();
    assert_eq!(wrong_egress, "denied:1");

    selected.command("move");
    assert_eq!(selected.line(), "blocked");
    selected.command("fork");
    assert_eq!(selected.line(), "child");
    let packets = read_packets(capture.cohorts()[0].tunnel(), Duration::from_millis(400));
    assert!(contains(&packets, b"child-socket"));
    let mut unrelated = Peer::start(&b, uid, None);

    ip(&["link", "del", "first"]).unwrap();
    add_uplink("second", "198.18.0.2/24", "fd20:305::2/64");
    selected.send();
    let packets = read_packets(capture.cohorts()[0].tunnel(), Duration::from_millis(500));
    assert_packets(&packets);
    let (length, _) = dns.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"fixture-dns");
    ip(&["link", "del", "second"]).unwrap();
    add_uplink("first", "198.18.0.1/24", "fd20:305::1/64");

    let group = group.to_owned();
    let (owner, supervisor) = UnixStream::pair().unwrap();
    let mut owner = Command::new("/usr/bin/sleep")
        .arg("60")
        .stdin(Stdio::from(OwnedFd::from(owner)))
        .spawn()
        .unwrap();
    let watch = thread::spawn(move || capture.wait_for_revocation(supervisor));
    owner.kill().unwrap();
    owner.wait().unwrap();
    watch.join().unwrap().unwrap();
    assert!(!group.exists());
    assert!(!selected.child.wait().unwrap().success());
    assert_eq!(snapshot(), initial);
    unrelated.send();
    let (length, _) = dns.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"fixture-dns");
    nft(&format!("delete table {occupied_table}\n")).unwrap();
    println!(
        "Linux private TUN: same-UID bypass, tagged outsider rejected, old/new sockets, child, IPv4/IPv6 TCP/UDP, local DNS, uplink replacement, collision rollback and owner-death cleanup"
    );
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn add_uplink(name: &str, v4: &str, v6: &str) {
    ip(&["link", "add", name, "type", "dummy"]).unwrap();
    // Link replacement creates a new random MAC. Keep IPv6 address setup
    // deterministic so the fixture compares the rules and routes it owns.
    ip(&["link", "set", name, "addrgenmode", "none"]).unwrap();
    ip(&["link", "set", name, "up"]).unwrap();
    ip(&["addr", "add", v4, "dev", name]).unwrap();
    ip(&["-6", "addr", "add", v6, "dev", name, "nodad"]).unwrap();
    ip(&["-4", "route", "add", "default", "dev", name]).unwrap();
    ip(&["-6", "route", "add", "default", "dev", name]).unwrap();
}

fn snapshot() -> Vec<Vec<u8>> {
    let mut state = vec![fixed_command(NFT, &["list", "ruleset"], None).unwrap()];
    for (family, _) in FAMILIES {
        state.push(ip(&[family, "rule", "show"]).unwrap());
        state.push(ip(&[family, "route", "show", "table", "all"]).unwrap());
    }
    state
}

fn read_packets(mut tunnel: &File, wait: Duration) -> Vec<Vec<u8>> {
    let deadline = Instant::now() + wait;
    let mut packets = Vec::new();
    while Instant::now() < deadline {
        let mut packet = [0; 2048];
        match tunnel.read(&mut packet) {
            Ok(length) => packets.push(packet[..length].to_vec()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("private TUN receive: {error}"),
        }
    }
    packets
}

fn contains(packets: &[Vec<u8>], payload: &[u8]) -> bool {
    packets.iter().any(|packet| packet.ends_with(payload))
}

fn assert_packets(packets: &[Vec<u8>]) {
    assert!(contains(packets, b"fixture-v4"));
    assert!(contains(packets, b"fixture-v6"));
    assert!(
        packets
            .iter()
            .any(|p| p.len() >= 40 && p[0] >> 4 == 4 && p[9] == 6)
    );
    assert!(
        packets
            .iter()
            .any(|p| p.len() >= 60 && p[0] >> 4 == 6 && p[6] == 6)
    );
    assert!(!contains(packets, b"fixture-dns"));
}

struct Peer {
    child: Child,
    commands: ChildStdin,
    lines: BufReader<std::process::ChildStdout>,
}

impl Peer {
    fn start(executable: &Path, uid: u32, group: Option<&Path>) -> Self {
        // Test-only launcher moves itself while privileged, then drops UID
        // before it opens the first socket. The product consumes no PID API.
        let script = r#"
import os, signal, socket, sys
uid = int(sys.argv[1])
group = sys.argv[2]
if group:
    with open(group + '/cgroup.procs', 'w') as procs:
        procs.write(str(os.getpid()))
os.setgroups([])
os.setgid(uid)
os.setuid(uid)
v4 = ('198.18.0.23', 32051)
v6 = ('fd20:305::23', 32051)
def udp(addr, payload):
    with socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(payload, addr)
def tcp(addr):
    with socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setblocking(False)
        s.connect_ex(addr)
old = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print('ready', flush=True)
for cmd in sys.stdin:
    cmd = cmd.strip()
    if cmd == 'send':
        udp(v4, b'fixture-v4')
        udp(v6, b'fixture-v6')
        tcp(v4)
        tcp(v6)
        udp(('127.0.0.53', 53), b'fixture-dns')
    elif cmd == 'old':
        old.sendto(b'old-socket', v4)
    elif cmd == 'new':
        udp(v4, b'new-socket')
    elif cmd.startswith('tagged '):
        try:
            udp((v4[0], int(cmd.split()[1])), b'tagged-outside')
        except PermissionError as error:
            print(f'denied:{error.errno}', flush=True)
        else:
            print('sent', flush=True)
    elif cmd == 'fork':
        if os.fork() == 0:
            udp(v4, b'child-socket')
            signal.pause()
        print('child', flush=True)
    elif cmd == 'move':
        try:
            with open('/sys/fs/cgroup/cgroup.procs', 'w') as procs:
                procs.write(str(os.getpid()))
        except PermissionError:
            print('blocked', flush=True)
        else:
            print('escaped', flush=True)
"#;
        let mut child = Command::new(executable)
            .args(["-I", "-c", script, &uid.to_string()])
            .arg(group.unwrap_or_else(|| Path::new("")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let commands = child.stdin.take().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap());
        let mut peer = Self {
            child,
            commands,
            lines,
        };
        assert_eq!(peer.line(), "ready");
        peer
    }

    fn command(&mut self, command: &str) {
        writeln!(self.commands, "{command}").unwrap();
    }

    fn send(&mut self) {
        self.command("send");
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.lines.read_line(&mut line).unwrap();
        line.trim().to_owned()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn assert_unix_wire_readiness() {
    use peko_client_core::capture_wire::{
        ENV_UNIX_CAPTURE_PEER_PID, ENV_UNIX_CAPTURE_SOCKET, PROTO_TCP, decode_flow_header,
    };

    const { assert!(!QUALIFIED) };
    assert_eq!(WIRE_CONTRACT, UNIX_CAPTURE_WIRE_CONTRACT);
    assert_eq!(WIRE_CONTRACT.socket_env, ENV_UNIX_CAPTURE_SOCKET);
    assert_eq!(WIRE_CONTRACT.peer_pid_env, ENV_UNIX_CAPTURE_PEER_PID);
    let (a, _b) = UnixStream::pair().unwrap();
    let pid = std::process::id();
    // SAFETY: geteuid takes no pointers and always succeeds.
    let uid = unsafe { libc::geteuid() };
    assert!(verify_peer_credentials(&a, pid, uid).is_ok());
    assert!(verify_peer_credentials(&a, pid.wrapping_add(1), uid).is_err());
    assert!(verify_peer_credentials(&a, pid, uid.wrapping_add(1)).is_err());

    let generation = Uuid::new_v4();
    let hello = encode_cohort_control_hello(generation, true);
    assert_eq!(&hello[..4], b"CWP1");
    assert_eq!(&hello[4..20], generation.as_bytes());
    assert_eq!(hello[20], 1);
    assert_eq!(&encode_cohort_activate(), b"ACT1");
    let header = encode_cohort_flow(
        generation,
        PROTO_TCP,
        "127.0.0.1:41234".parse().unwrap(),
        "93.184.216.34:443".parse().unwrap(),
        Some("/usr/bin/curl"),
    )
    .unwrap();
    let decoded = decode_flow_header(&header).unwrap();
    assert_eq!(decoded.generation, generation);
    assert_eq!(decoded.image.as_deref(), Some("/usr/bin/curl"));
}

#[test]
fn application_capture_linux_unix_wire_readiness() {
    assert_unix_wire_readiness();
}
