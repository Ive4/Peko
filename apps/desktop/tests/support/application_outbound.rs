use super::{Engine, LogLevel, Scope, Settings, Store, free_port, test_resources};
use futures_util::FutureExt;
use peko::{
    api::Connections,
    control::{
        self, Command as Control, DesktopApplicationRulesChange, DesktopApplicationRulesStatus,
        Owner, Remote, browser::BrowserInspectReply, browser::BrowserRuleMutationReply,
    },
    engine::ProxyMode,
    rule_manager::{PolicyBlock, RoutingPipelineOrder, SiteRuleScope},
    site_routing::SiteMatchType,
};
use peko_client_core::{
    application_rules::{Target, TargetKind},
    desktop_application_rules::{RouteMode, Rule},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
};
use yaml_serde::Value;

const PORT: u16 = 31997;
const V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 31);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 31);
const DEADLINE: Duration = Duration::from_secs(8);

fn require_guest() {
    assert_eq!(std::env::var("CLASH_PROXY_SMOKE").as_deref(), Ok("1"));
    #[cfg(target_os = "linux")]
    assert_eq!(
        std::env::var("CLASH_TUN_TEST_NAMESPACE").as_deref(),
        Ok("1")
    );
    #[cfg(windows)]
    {
        assert_eq!(std::env::var("CLASH_EXPECT_UNELEVATED").as_deref(), Ok("1"));
        assert!(!peko::platform::is_elevated());
    }
}

enum SocksTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

async fn read_socks_target(socket: &mut TcpStream, kind: u8) -> SocksTarget {
    match kind {
        1 => {
            let addr = IpAddr::from(Ipv4Addr::from(socket.read_u32().await.unwrap()));
            let port = socket.read_u16().await.unwrap();
            SocksTarget::Ip(SocketAddr::new(addr, port))
        }
        3 => {
            let len = usize::from(socket.read_u8().await.unwrap());
            let mut host = vec![0; len];
            socket.read_exact(&mut host).await.unwrap();
            let host = String::from_utf8(host).unwrap();
            let port = socket.read_u16().await.unwrap();
            SocksTarget::Domain(host, port)
        }
        4 => {
            let addr = IpAddr::from(Ipv6Addr::from(socket.read_u128().await.unwrap()));
            let port = socket.read_u16().await.unwrap();
            SocksTarget::Ip(SocketAddr::new(addr, port))
        }
        other => panic!("unexpected SOCKS address type {other}"),
    }
}

fn assert_destination(destination: SocketAddr) {
    assert!(destination.ip() == IpAddr::from(V4) || destination.ip() == IpAddr::from(V6));
    assert_eq!(destination.port(), PORT);
}

fn assert_loopback_target(target: &SocksTarget) {
    match target {
        SocksTarget::Ip(destination) => assert_destination(*destination),
        SocksTarget::Domain(host, port) => {
            assert!(
                host.ends_with(".test"),
                "unexpected loopback target domain {host}"
            );
            assert_eq!(*port, PORT);
        }
    }
}

// Each upstream terminates the SOCKS request locally and returns its own
// marker. The documentation IP never needs an origin or public connectivity.
async fn respond(control: TcpStream, marker: &'static str) {
    respond_with(control, marker, false).await;
}

async fn respond_with(mut control: TcpStream, marker: &'static str, allow_domains: bool) {
    let mut header = [0; 2];
    if control.read_exact(&mut header).await.is_err() {
        return;
    }
    assert_eq!(header[0], 5);
    let mut methods = vec![0; usize::from(header[1])];
    control.read_exact(&mut methods).await.unwrap();
    assert!(methods.contains(&0));
    control.write_all(&[5, 0]).await.unwrap();

    let mut request = [0; 4];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!([request[0], request[2]], [5, 0]);
    let target = read_socks_target(&mut control, request[3]).await;
    match request[1] {
        1 => {
            if allow_domains {
                assert_loopback_target(&target);
            } else {
                let SocksTarget::Ip(destination) = target else {
                    panic!("unexpected domain destination in IP-only fixture");
                };
                assert_destination(destination);
            }
            control
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let Ok(byte) = control.read_u8().await else {
                    return;
                };
                request.push(byte);
                assert!(request.len() < 8192);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}",
                marker.len()
            );
            let _ = control.write_all(response.as_bytes()).await;
            let _ = control.flush().await;
            let _ = control.shutdown().await;
        }
        3 => {
            assert!(!allow_domains, "unexpected SOCKS UDP in loopback test");
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let [high, low] = relay.local_addr().unwrap().port().to_be_bytes();
            control
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, high, low])
                .await
                .unwrap();
            let mut bytes = [0; 512];
            loop {
                let received = tokio::select! {
                    packet = relay.recv_from(&mut bytes) => packet.unwrap(),
                    closed = control.read_u8() => {
                        assert!(closed.is_err());
                        break;
                    }
                };
                let (len, peer) = received;
                assert_eq!(&bytes[..3], &[0, 0, 0]);
                let (address, header) = match bytes[3] {
                    1 => (IpAddr::from(<[u8; 4]>::try_from(&bytes[4..8]).unwrap()), 10),
                    4 => (
                        IpAddr::from(<[u8; 16]>::try_from(&bytes[4..20]).unwrap()),
                        22,
                    ),
                    kind => panic!("unexpected SOCKS UDP address type {kind}"),
                };
                let port = u16::from_be_bytes(bytes[header - 2..header].try_into().unwrap());
                assert_destination(SocketAddr::new(address, port));
                assert_eq!(&bytes[header..len], b"outbound-probe");
                let mut response = bytes[..header].to_vec();
                response.extend_from_slice(marker.as_bytes());
                relay.send_to(&response, peer).await.unwrap();
            }
        }
        command => panic!("unexpected SOCKS command {command}"),
    }
}

async fn listen(marker: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(respond(stream, marker));
        }
    });
    (address, task)
}

async fn listen_loopback(marker: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(respond_with(stream, marker, true));
        }
    });
    (address, task)
}

fn copy_client(root: &Path, directory: &str, name: &str) -> PathBuf {
    let directory = root.join(directory);
    std::fs::create_dir_all(&directory).unwrap();
    let image = directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(std::env::current_exe().unwrap(), &image).unwrap();
    let image = image.canonicalize().unwrap();
    // QueryFullProcessImageNameW returns DOS paths for local drive letters.
    #[cfg(windows)]
    if let Some(path) = image.to_str().and_then(|path| path.strip_prefix(r"\\?\")) {
        return PathBuf::from(path);
    }
    image
}

fn path_rule(path: &Path) -> String {
    let literal = regex::escape(path.to_str().unwrap()).replace(',', r"\x2c");
    format!(r"AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,(?-i:\A{literal}\z))),APP")
}

async fn run_client(
    image: &Path,
    inbound: &str,
    ip: impl Into<IpAddr>,
    proxy_port: u16,
    source_port: u16,
    expected: &str,
) -> u16 {
    let destination = SocketAddr::new(ip.into(), PORT);
    let output = tokio::time::timeout(
        DEADLINE + Duration::from_secs(2),
        Command::new(image)
            .args([
                "application_outbound_client",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("COR_OUTBOUND_CLIENT", inbound)
            .env("COR_OUTBOUND_DESTINATION", destination.to_string())
            .env("COR_OUTBOUND_PROXY_PORT", proxy_port.to_string())
            .env("COR_OUTBOUND_SOURCE_PORT", source_port.to_string())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{image:?} {inbound} {destination}: {stdout}{stderr}"
    );
    let answer = stdout
        .lines()
        .find_map(|line| line.strip_prefix("OUTBOUND_REPLY "))
        .unwrap();
    let (reply, port) = answer.split_once(' ').unwrap();
    assert_eq!(reply, expected, "{image:?} {inbound} {destination}");
    println!("PASS: {image:?} {inbound} {destination} -> {reply}");
    port.parse().unwrap()
}

async fn check_tcp_and_udp(bound: &Path, same_name: &Path, proxy_port: u16, legacy_lookup: bool) {
    for ip in [IpAddr::from(V4), IpAddr::from(V6)] {
        for transport in ["tcp", "udp"] {
            run_client(bound, transport, ip, proxy_port, 0, "application").await;
            // Only the ordinary Strict control uses the legacy socket table cache.
            if legacy_lookup {
                tokio::time::sleep(Duration::from_millis(125)).await;
            }
            run_client(same_name, transport, ip, proxy_port, 0, "fallback").await;
            if legacy_lookup {
                tokio::time::sleep(Duration::from_millis(125)).await;
            }
        }
    }
}

pub async fn client() {
    if std::env::var("COR_OUTBOUND_LOOPBACK").as_deref() == Ok("1") {
        loopback_client().await;
        return;
    }
    require_guest();
    let inbound = std::env::var("COR_OUTBOUND_CLIENT").unwrap();
    let destination: SocketAddr = std::env::var("COR_OUTBOUND_DESTINATION")
        .unwrap()
        .parse()
        .unwrap();
    assert_destination(destination);
    let proxy_port = std::env::var("COR_OUTBOUND_PROXY_PORT").unwrap();
    let source_port = std::env::var("COR_OUTBOUND_SOURCE_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let (marker, port) = if inbound == "udp" {
        let ip = if destination.is_ipv6() {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(ip, source_port))
            .await
            .unwrap();
        socket.connect(destination).await.unwrap();
        socket.send(b"outbound-probe").await.unwrap();
        let mut data = [0; 32];
        let len = tokio::time::timeout(DEADLINE, socket.recv(&mut data))
            .await
            .unwrap()
            .unwrap();
        (
            String::from_utf8(data[..len].to_vec()).unwrap(),
            socket.local_addr().unwrap().port(),
        )
    } else {
        let mut builder = reqwest::Client::builder().no_proxy().timeout(DEADLINE);
        if matches!(inbound.as_str(), "http" | "socks5h") {
            let proxy = reqwest::Proxy::all(format!("{inbound}://127.0.0.1:{proxy_port}")).unwrap();
            builder = builder.proxy(proxy);
        } else {
            assert_eq!(inbound, "tcp");
        }
        let marker = builder
            .build()
            .unwrap()
            .get(format!("http://{destination}/outbound-probe"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        (marker, 0)
    };
    println!("OUTBOUND_REPLY {marker} {port}");
}

pub async fn check() {
    use peko::engine::ProxyMode;

    require_guest();
    let temporary = tempfile::tempdir().unwrap();
    let bound = copy_client(temporary.path(), "应用, Suite", "client");
    let same_name = copy_client(temporary.path(), "应用, Suite sibling", "client");
    let nested = copy_client(temporary.path(), "应用, Suite/child", "client");
    let helper = copy_client(temporary.path(), "应用, Suite", "helper");
    let (application, application_task) = listen("application").await;
    let (fallback, fallback_task) = listen("fallback").await;
    // The matrix uses numeric destinations. Reserve a local DNS endpoint so
    // startup never reaches the core's public DNS defaults.
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns.local_addr().unwrap();

    let store = Store::at(temporary.path().join("data")).unwrap();
    store
        .save_settings(&Settings {
            controller_port: free_port(),
            mixed_port: free_port(),
            ipv6: true,
            dns_override: false,
            ..Default::default()
        })
        .unwrap();
    let mut engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
    let profile = temporary.path().join("outbound.yaml");
    let tun_routes = if cfg!(target_os = "linux") {
        // Inside the isolated namespace, the normal readiness probes must enter TUN.
        ""
    } else {
        "  route-address: ['203.0.113.0/24', '2001:db8:2::/64']\n"
    };
    std::fs::write(&profile, format!(
        "proxies:\n  - {{name: APP, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n  - {{name: FALLBACK, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\nrules: ['MATCH,FALLBACK']\ndns: {{enable: true, enhanced-mode: redir-host, nameserver: ['{dns_address}'], default-nameserver: ['{dns_address}']}}\ntun:\n  stack: system\n{tun_routes}  dns-hijack: []\n",
        application.port(), fallback.port()
    )).unwrap();
    engine
        .import(
            "Application outbound".into(),
            profile.display().to_string(),
            None,
        )
        .await
        .unwrap();
    engine
        .activate(engine.profiles.last().unwrap().id.clone())
        .await
        .unwrap();
    if let Err(error) = engine.start().await {
        let logs = engine.log_snapshot();
        panic!("Outbound fixture core startup failed: {error:#}\nCore logs: {logs:#?}");
    }
    if let Err(error) = engine.select_proxy_mode(ProxyMode::Tun).await {
        let logs = engine.log_snapshot();
        panic!("Outbound fixture TUN startup failed: {error:#}\nCore logs: {logs:#?}");
    }
    assert!(engine.poll(super::Scope::Home).await.unwrap().tun);
    let version: serde_json::Value = engine.api.get("version").await.unwrap();
    println!("Core version: {version}");
    let proxy_port = engine.settings.mixed_port;
    let mut base: Value = yaml_serde::from_str(
        &std::fs::read_to_string(store.runtime().join("config.yaml")).unwrap(),
    )
    .unwrap();
    // Some hosts enable TUN with a controller PATCH after writing the startup config.
    base["tun"]["enable"] = Value::Bool(true);
    let rule = Value::from(path_rule(&bound));
    let fallback_rule = Value::from("MATCH,FALLBACK");

    let mut control = base.clone();
    control["rules"] = Value::Sequence(vec![rule.clone(), fallback_rule]);
    control["find-process-mode"] = Value::from("off");
    engine
        .api
        .reload(&yaml_serde::to_string(&control).unwrap())
        .await
        .unwrap();
    println!("Ordinary rules with find-process-mode off");
    run_client(&bound, "tcp", V4, proxy_port, 0, "fallback").await;

    control["find-process-mode"] = Value::from("strict");
    engine
        .api
        .reload(&yaml_serde::to_string(&control).unwrap())
        .await
        .unwrap();
    println!("Ordinary rules with find-process-mode strict");
    check_tcp_and_udp(&bound, &same_name, proxy_port, true).await;
    for inbound in ["http", "socks5h"] {
        run_client(&bound, inbound, V4, proxy_port, 0, "fallback").await;
    }
    for image in [&nested, &helper] {
        run_client(image, "tcp", V4, proxy_port, 0, "fallback").await;
        tokio::time::sleep(Duration::from_millis(125)).await;
    }

    let mut managed = base.clone();
    managed["find-process-mode"] = Value::from("off");
    managed["local-application-rules"] = Value::Sequence(vec![rule.clone()]);
    engine
        .api
        .reload(&yaml_serde::to_string(&managed).unwrap())
        .await
        .unwrap();
    println!("Managed application rules with ordinary process lookup off");
    check_tcp_and_udp(&bound, &same_name, proxy_port, false).await;
    for inbound in ["http", "socks5h"] {
        run_client(&bound, inbound, V4, proxy_port, 0, "fallback").await;
    }
    for image in [&nested, &helper] {
        run_client(image, "tcp", V4, proxy_port, 0, "fallback").await;
    }
    let port = run_client(&bound, "udp", V4, proxy_port, 0, "application").await;
    let reused_port = run_client(&same_name, "udp", V4, proxy_port, port, "fallback").await;
    assert_eq!(reused_port, port);

    managed["local-application-rules"] =
        Value::Sequence(vec![rule, Value::from(path_rule(&helper))]);
    engine
        .api
        .reload(&yaml_serde::to_string(&managed).unwrap())
        .await
        .unwrap();
    run_client(&helper, "tcp", V4, proxy_port, 0, "application").await;

    engine
        .api
        .reload(&yaml_serde::to_string(&base).unwrap())
        .await
        .unwrap();
    run_client(&bound, "tcp", V4, proxy_port, 0, "fallback").await;

    engine.stop().await.unwrap();
    application_task.abort();
    fallback_task.abort();
}

async fn send_http_connect_probe(
    destination: &str,
    proxy_port: u16,
    hold_until_stdin_eof: bool,
) -> String {
    let mut stream = tokio::time::timeout(DEADLINE, TcpStream::connect(("127.0.0.1", proxy_port)))
        .await
        .unwrap()
        .unwrap();
    let connect_req = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
    tokio::time::timeout(DEADLINE, stream.write_all(connect_req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let mut head = Vec::new();
    tokio::time::timeout(DEADLINE, async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() < 8192);
        }
    })
    .await
    .unwrap();
    let head_text = String::from_utf8_lossy(&head);
    let status_line = head_text.lines().next().unwrap_or("");
    assert!(
        status_line.contains(" 200 "),
        "unexpected CONNECT response: {head_text}"
    );
    if hold_until_stdin_eof {
        use std::io::{Read, Write};
        println!("CONNECT_READY");
        std::io::stdout().flush().unwrap();
        tokio::task::spawn_blocking(|| {
            let mut sink = Vec::new();
            std::io::stdin().read_to_end(&mut sink).unwrap();
        })
        .await
        .unwrap();
    }
    let http_req =
        format!("GET /outbound-probe HTTP/1.1\r\nHost: {destination}\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(DEADLINE, stream.write_all(http_req.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(DEADLINE, stream.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let resp_text = String::from_utf8(resp).unwrap();
    let (resp_head, resp_body) = resp_text
        .split_once("\r\n\r\n")
        .expect("HTTP response inside CONNECT tunnel must include header separator");
    assert!(
        resp_head.starts_with("HTTP/1.1 200 OK"),
        "unexpected tunnel HTTP response: {resp_text}"
    );
    resp_body.to_owned()
}

async fn loopback_client() {
    let inbound = std::env::var("COR_OUTBOUND_CLIENT").unwrap();
    let destination = std::env::var("COR_OUTBOUND_DESTINATION").unwrap();
    let proxy_port: u16 = std::env::var("COR_OUTBOUND_PROXY_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let marker = match inbound.as_str() {
        "http" => {
            let proxy = reqwest::Proxy::http(format!("http://127.0.0.1:{proxy_port}")).unwrap();
            reqwest::Client::builder()
                .no_proxy()
                .timeout(DEADLINE)
                .proxy(proxy)
                .build()
                .unwrap()
                .get(format!("http://{destination}/outbound-probe"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .text()
                .await
                .unwrap()
        }
        "socks5h" => {
            let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{proxy_port}")).unwrap();
            reqwest::Client::builder()
                .no_proxy()
                .timeout(DEADLINE)
                .proxy(proxy)
                .build()
                .unwrap()
                .get(format!("http://{destination}/outbound-probe"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .text()
                .await
                .unwrap()
        }
        "http-connect" => send_http_connect_probe(&destination, proxy_port, false).await,
        "http-connect-hold" => send_http_connect_probe(&destination, proxy_port, true).await,
        other => panic!("unexpected loopback client inbound mode {other}"),
    };
    println!("OUTBOUND_REPLY {marker} 0");
}

async fn run_loopback_client(
    image: &Path,
    inbound: &str,
    destination: &str,
    proxy_port: u16,
    expected: &str,
) {
    let output = tokio::time::timeout(
        DEADLINE + Duration::from_secs(2),
        Command::new(image)
            .args([
                "application_outbound_client",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("COR_OUTBOUND_LOOPBACK", "1")
            .env("COR_OUTBOUND_CLIENT", inbound)
            .env("COR_OUTBOUND_DESTINATION", destination)
            .env("COR_OUTBOUND_PROXY_PORT", proxy_port.to_string())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{image:?} {inbound} {destination}: {stdout}{stderr}"
    );
    let answer = stdout
        .lines()
        .find_map(|line| line.strip_prefix("OUTBOUND_REPLY "))
        .unwrap_or_else(|| panic!("missing OUTBOUND_REPLY in {stdout}"));
    let (reply, _) = answer.split_once(' ').unwrap();
    assert_eq!(reply, expected, "{image:?} {inbound} {destination}");
    println!("PASS [loopback]: {image:?} {inbound} {destination} -> {reply}");
}

async fn assert_all_loopback_protocols(
    image: &Path,
    destination: &str,
    proxy_port: u16,
    expected: &str,
) {
    for inbound in ["http", "http-connect", "socks5h"] {
        run_loopback_client(image, inbound, destination, proxy_port, expected).await;
    }
}

async fn check_held_connect_privacy(
    engine: &std::sync::Arc<tokio::sync::Mutex<Engine>>,
    image: &Path,
    destination: &str,
    proxy_port: u16,
    expected_outbound: &str,
    expected_chain: &str,
) {
    let mut child = Command::new(image)
        .args([
            "application_outbound_client",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("COR_OUTBOUND_LOOPBACK", "1")
        .env("COR_OUTBOUND_CLIENT", "http-connect-hold")
        .env("COR_OUTBOUND_DESTINATION", destination)
        .env("COR_OUTBOUND_PROXY_PORT", proxy_port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::time::timeout(DEADLINE, async {
        while let Some(line) = stdout.next_line().await.unwrap() {
            if line == "CONNECT_READY" {
                return;
            }
        }
        panic!("held CONNECT child exited before signaling CONNECT_READY");
    })
    .await
    .unwrap();

    let host_only = destination
        .rsplit_once(':')
        .map_or(destination, |(host, _)| host);
    let api = engine.lock().await.api.clone();
    let mut observed = false;
    for _ in 0..80 {
        let conns: Connections = api.get("connections").await.unwrap();
        if let Some(conn) = conns
            .connections
            .iter()
            .find(|c| c.metadata.host.as_ref() == host_only)
        {
            assert!(
                conn.metadata.process.is_empty() && conn.metadata.process_path.is_empty(),
                "find-process-mode: off must not leak process metadata onto /connections: {:?}",
                conn.metadata
            );
            assert!(
                conn.chains
                    .iter()
                    .any(|chain| chain.as_str() == expected_chain),
                "expected active connection chain {expected_chain}, got {:?}",
                conn.chains
            );
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed,
        "did not observe active CONNECT connection for {host_only} in /connections"
    );

    drop(stdin);
    let status = tokio::time::timeout(DEADLINE, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "held CONNECT child failed: {status}");
    let mut reply = None;
    while let Some(line) = stdout.next_line().await.unwrap() {
        if let Some(answer) = line.strip_prefix("OUTBOUND_REPLY ") {
            reply = Some(answer.split_once(' ').unwrap().0.to_owned());
        }
    }
    assert_eq!(reply.as_deref(), Some(expected_outbound));
    println!(
        "PASS [loopback-privacy]: find-process-mode=off kept /connections metadata private while routing to {expected_chain}"
    );
}

fn find_node_target(targets: &[Target], name: &str) -> Target {
    targets
        .iter()
        .find(|target| target.kind == TargetKind::Node && target.name == name)
        .cloned()
        .unwrap_or_else(|| panic!("missing node target {name} in {targets:?}"))
}

pub async fn check_loopback() {
    let temporary = tempfile::tempdir().unwrap();
    let bound = copy_client(temporary.path(), "应用, Suite", "client");
    let same_name = copy_client(temporary.path(), "应用, Suite sibling", "client");
    let other = copy_client(temporary.path(), "应用, Suite", "other");
    let bound_app_name = bound.file_name().unwrap().to_str().unwrap().to_owned();

    let (outbound_a, outbound_a_task) = listen_loopback("outbound-a").await;
    let (outbound_b, outbound_b_task) = listen_loopback("outbound-b").await;
    let (outbound_c, outbound_c_task) = listen_loopback("outbound-c").await;

    // Reserve a local DNS endpoint so startup never reaches public DNS defaults.
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns.local_addr().unwrap();

    let controller_port = free_port();
    let mut mixed_port = free_port();
    while mixed_port == controller_port {
        mixed_port = free_port();
    }
    let store = Store::at(temporary.path().join("data")).unwrap();
    store
        .save_settings(&Settings {
            controller_port,
            mixed_port,
            ipv6: true,
            dns_override: false,
            proxy_mode: ProxyMode::Off,
            log_level: LogLevel::Debug,
            ..Default::default()
        })
        .unwrap();

    let mut engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
    let profile = temporary.path().join("loopback.yaml");
    let bound_regex = regex::escape(bound.to_str().unwrap()).replace(',', r"\x{2c}");
    std::fs::write(
        &profile,
        format!(
            "proxies:\n  - {{name: OUTBOUND-A, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n  - {{name: OUTBOUND-B, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n  - {{name: OUTBOUND-C, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\nrules:\n  - 'PROCESS-PATH-REGEX,(?-i:\\A{bound_regex}\\z),OUTBOUND-C'\n  - 'DOMAIN,sub-only.test,OUTBOUND-C'\n  - 'MATCH,OUTBOUND-A'\ndns: {{enable: true, enhanced-mode: redir-host, nameserver: ['{dns_address}'], default-nameserver: ['{dns_address}']}}\n",
            outbound_a.port(),
            outbound_b.port(),
            outbound_c.port(),
        ),
    )
    .unwrap();
    engine
        .import(
            "Loopback application outbound".into(),
            profile.display().to_string(),
            None,
        )
        .await
        .unwrap();
    let profile_id = engine.profiles.last().unwrap().id.clone();
    engine.activate(profile_id.clone()).await.unwrap();
    if let Err(error) = engine.start().await {
        let logs = engine.log_snapshot();
        panic!("Loopback fixture core startup failed: {error:#}\nCore logs: {logs:#?}");
    }

    let engine = std::sync::Arc::new(tokio::sync::Mutex::new(engine));
    let outcome = std::panic::AssertUnwindSafe(async {
        control::serve(&engine, Owner::Daemon).await.unwrap();
        let remote = Remote::discover(&store, Duration::from_secs(15))
            .unwrap()
            .unwrap();

        let state = engine.lock().await.poll(Scope::Home).await.unwrap();
        assert!(state.running && !state.tun && !state.system_proxy);
        let proxy_port = engine.lock().await.settings.mixed_port;

        let initial_cfg: Value = yaml_serde::from_str(
            &std::fs::read_to_string(store.runtime().join("config.yaml")).unwrap(),
        )
        .unwrap();
        assert_eq!(initial_cfg["tun"]["enable"], Value::Bool(false));
        assert_eq!(initial_cfg["find-process-mode"], Value::from("off"));

        let doc: control::DesktopApplicationRulesDocument = remote
            .request(Control::DesktopApplicationRulesDocument {
                profile: profile_id.clone(),
            })
            .await
            .unwrap();
        assert!(
            doc.loopback_ingress_supported,
            "MEOW_TEST_RESOURCES candidate binary must advertise local-app-loopback-ingress"
        );
        assert_eq!(doc.status, DesktopApplicationRulesStatus::NoRules);
        assert_eq!(doc.routing_pipeline_order, RoutingPipelineOrder::Default);

        let target_a = find_node_target(&doc.targets, "OUTBOUND-A");
        let target_b = find_node_target(&doc.targets, "OUTBOUND-B");
        let target_c = find_node_target(&doc.targets, "OUTBOUND-C");

        // 1. Bind `bound` exact path -> OUTBOUND-B (ForceOutbound) with TUN off.
        let mut bound_rule = Rule::exact(bound.to_str().unwrap(), target_b.clone(), true);
        bound_rule.route_mode = RouteMode::ForceOutbound;
        let receipt: Option<control::DesktopApplicationRulesReceipt> = remote
            .request(Control::DesktopApplicationRules {
                change: DesktopApplicationRulesChange {
                    profile: profile_id.clone(),
                    expected_source_digest: doc.source_digest.clone(),
                    expected_rules_revision: doc.rules_revision.clone(),
                    rules: vec![bound_rule.clone()],
                    default_target: Default::default(),
                    default_reject_missing: true,
                    default_route_mode: RouteMode::FollowRules,
                    close_connections: true,
                },
            })
            .await
            .unwrap();
        let receipt = receipt.expect("saving application rules must return receipt");

        let applied_doc: control::DesktopApplicationRulesDocument = remote
            .request(Control::DesktopApplicationRulesDocument {
                profile: profile_id.clone(),
            })
            .await
            .unwrap();
        assert_eq!(applied_doc.status, DesktopApplicationRulesStatus::Applied);

        let runtime_cfg: Value = yaml_serde::from_str(
            &std::fs::read_to_string(store.runtime().join("config.yaml")).unwrap(),
        )
        .unwrap();
        assert_eq!(runtime_cfg["tun"]["enable"], Value::Bool(false));
        assert_eq!(runtime_cfg["find-process-mode"], Value::from("off"));
        let local_rules_yaml =
            yaml_serde::to_string(&runtime_cfg["local-application-rules"]).unwrap();
        assert!(local_rules_yaml.contains("IN-TYPE,HTTP"));
        assert!(local_rules_yaml.contains("IN-TYPE,SOCKS5"));

        // Plain HTTP, HTTP CONNECT, and SOCKS5 from `bound` all route to OUTBOUND-B.
        let ip_dest = format!("{V4}:{PORT}");
        let default_domain_dest = format!("app-default.test:{PORT}");
        let layered_dest = format!("layered.test:{PORT}");
        let sub_only_dest = format!("sub-only.test:{PORT}");

        assert_all_loopback_protocols(&bound, &ip_dest, proxy_port, "outbound-b").await;
        assert_all_loopback_protocols(&bound, &default_domain_dest, proxy_port, "outbound-b").await;

        // Verify find-process-mode=off does not leak process fields onto /connections.
        check_held_connect_privacy(
            &engine,
            &bound,
            &default_domain_dest,
            proxy_port,
            "outbound-b",
            "OUTBOUND-B",
        )
        .await;

        // Sibling with identical file name (different path) and independent process fall back to Subscription.
        assert_all_loopback_protocols(&same_name, &default_domain_dest, proxy_port, "outbound-a")
            .await;
        assert_all_loopback_protocols(&other, &default_domain_dest, proxy_port, "outbound-a").await;
        assert_all_loopback_protocols(&other, &sub_only_dest, proxy_port, "outbound-c").await;
        assert_all_loopback_protocols(&bound, &sub_only_dest, proxy_port, "outbound-b").await;

        // 2. Unified 5-layer routing pipeline:
        //    Default order: Pinned > AppSite > GlobalSite > AppDefault > Subscription
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-b").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-a").await;

        // 2a. GlobalSite (OUTBOUND-C) overrides AppDefault (OUTBOUND-B) and Subscription (OUTBOUND-A).
        let global_reply: BrowserRuleMutationReply = remote
            .request(Control::BrowserSiteRuleSet {
                match_type: SiteMatchType::Domain,
                payload: "layered.test".into(),
                policy: String::new(),
                target: Some(target_c.clone()),
                close_connections: true,
                scope: Some(SiteRuleScope::Global),
                caller_app: None,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-c").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-c").await;
        assert_all_loopback_protocols(&bound, &default_domain_dest, proxy_port, "outbound-b").await;

        // 2b. AppDefaultBeforeGlobalSite lets bound's AppDefault (OUTBOUND-B) beat GlobalSite (OUTBOUND-C).
        let _: serde_json::Value = remote
            .request(Control::SetRoutingPipelineOrder {
                order: RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-b").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-c").await;

        let _: serde_json::Value = remote
            .request(Control::SetRoutingPipelineOrder {
                order: RoutingPipelineOrder::Default,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-c").await;

        // 2c. AppSite (OUTBOUND-A) for `bound` overrides GlobalSite (OUTBOUND-C) and AppDefault (OUTBOUND-B).
        let app_site_reply: BrowserRuleMutationReply = remote
            .request(Control::BrowserSiteRuleSet {
                match_type: SiteMatchType::Domain,
                payload: "layered.test".into(),
                policy: String::new(),
                target: Some(target_a.clone()),
                close_connections: true,
                scope: Some(SiteRuleScope::App {
                    app: bound_app_name.clone(),
                }),
                caller_app: Some(bound_app_name.clone()),
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-a").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-c").await;
        assert_all_loopback_protocols(&bound, &default_domain_dest, proxy_port, "outbound-b").await;

        // 2d. GlobalSiteBeforeAppSite lets GlobalSite (OUTBOUND-C) beat AppSite (OUTBOUND-A).
        let _: serde_json::Value = remote
            .request(Control::SetRoutingPipelineOrder {
                order: RoutingPipelineOrder::GlobalSiteBeforeAppSite,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-c").await;

        let _: serde_json::Value = remote
            .request(Control::SetRoutingPipelineOrder {
                order: RoutingPipelineOrder::Default,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-a").await;

        // 2e. Pinned (OUTBOUND-B) overrides AppSite (OUTBOUND-A), GlobalSite (OUTBOUND-C), AppDefault, and Subscription.
        let pinned_reply: BrowserRuleMutationReply = remote
            .request(Control::BrowserSiteRuleSet {
                match_type: SiteMatchType::Domain,
                payload: "layered.test".into(),
                policy: String::new(),
                target: Some(target_b.clone()),
                close_connections: true,
                scope: Some(SiteRuleScope::Pinned),
                caller_app: None,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-b").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-b").await;

        let inspect: BrowserInspectReply = remote
            .request(Control::BrowserInspect {
                host: Some("layered.test".into()),
                url: None,
                sub_hosts: vec![],
                caller_app: Some(bound_app_name.clone()),
            })
            .await
            .unwrap();
        assert_eq!(
            inspect.routing_pipeline_order,
            RoutingPipelineOrder::Default
        );
        let site = inspect
            .site
            .expect("BrowserInspect must include site report");
        assert_eq!(site.rule_layer, Some(PolicyBlock::Pinned));
        assert_eq!(site.matched_scope, Some(SiteRuleScope::Pinned));

        // 3. Revoke top layers step-by-step and confirm fallback down the 5-layer chain.
        let _: BrowserRuleMutationReply = remote
            .request(Control::BrowserSiteRuleRemove {
                rule_id: pinned_reply.rule_id,
                close_connections: true,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-a").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-c").await;

        let _: BrowserRuleMutationReply = remote
            .request(Control::BrowserSiteRuleRemove {
                rule_id: app_site_reply.rule_id,
                close_connections: true,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-c").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-c").await;

        let _: BrowserRuleMutationReply = remote
            .request(Control::BrowserSiteRuleRemove {
                rule_id: global_reply.rule_id,
                close_connections: true,
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-b").await;
        assert_all_loopback_protocols(&other, &layered_dest, proxy_port, "outbound-a").await;

        // 4. Clear AppDefault -> bound falls back to Subscription (OUTBOUND-A), never matching
        //    ordinary PROCESS-PATH-REGEX in `rules:` while find-process-mode=off.
        let _: Option<control::DesktopApplicationRulesReceipt> = remote
            .request(Control::DesktopApplicationRules {
                change: DesktopApplicationRulesChange {
                    profile: profile_id,
                    expected_source_digest: receipt.source_digest,
                    expected_rules_revision: receipt.rules_revision,
                    rules: vec![],
                    default_target: Default::default(),
                    default_reject_missing: true,
                    default_route_mode: RouteMode::FollowRules,
                    close_connections: true,
                },
            })
            .await
            .unwrap();
        assert_all_loopback_protocols(&bound, &layered_dest, proxy_port, "outbound-a").await;

        let _: serde_json::Value = remote.request(Control::Shutdown).await.unwrap();
        assert!(!engine.lock().await.running());
    })
    .catch_unwind()
    .await;

    if outcome.is_err() {
        let logs = engine.lock().await.log_snapshot();
        eprintln!("Loopback E2E failure core logs:\n{logs:#?}");
    }
    let _ = engine.lock().await.stop().await;
    outbound_a_task.abort();
    outbound_b_task.abort();
    outbound_c_task.abort();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}
