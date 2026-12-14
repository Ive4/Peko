use super::{Engine, Settings, Store, free_port, test_resources};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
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

async fn read_socks_address(socket: &mut TcpStream, kind: u8) -> SocketAddr {
    let addr = match kind {
        1 => IpAddr::from(Ipv4Addr::from(socket.read_u32().await.unwrap())),
        4 => IpAddr::from(Ipv6Addr::from(socket.read_u128().await.unwrap())),
        other => panic!("unexpected SOCKS address type {other}"),
    };
    SocketAddr::new(addr, socket.read_u16().await.unwrap())
}

fn assert_destination(destination: SocketAddr) {
    assert!(destination.ip() == IpAddr::from(V4) || destination.ip() == IpAddr::from(V6));
    assert_eq!(destination.port(), PORT);
}

// Each upstream terminates the SOCKS request locally and returns its own
// marker. The documentation IP never needs an origin or public connectivity.
async fn respond(mut control: TcpStream, marker: &'static str) {
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    control.write_all(&[5, 0]).await.unwrap();

    let mut request = [0; 4];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!([request[0], request[2]], [5, 0]);
    let destination = read_socks_address(&mut control, request[3]).await;
    match request[1] {
        1 => {
            assert_destination(destination);
            control
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(control.read_u8().await.unwrap());
                assert!(request.len() < 8192);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}",
                marker.len()
            );
            control.write_all(response.as_bytes()).await.unwrap();
        }
        3 => {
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
