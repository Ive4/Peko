use peko::{
    config::Store,
    engine::{
        Engine, PacEffective, PacSource, refresh_pac, refresh_pac_with_loopback_ca, set_pac_source,
    },
};
use peko_client_core::{
    file_hash,
    pac_rules::{Decision, Rules},
};
use reqwest::{Certificate, Client, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::Mutex,
    time::timeout,
};

const INITIAL_RULES: &[u8] = b"[AutoProxy 0.2.9]\n||proxy.example.test\n|https://path.example.test/private/*\n@@||direct.proxy.example.test";
const TIMEOUT: Duration = Duration::from_secs(5);

fn pac_http_proxy(endpoint: &str) -> reqwest::Proxy {
    reqwest::Proxy::all(format!("http://{endpoint}")).unwrap()
}

#[tokio::test]
async fn pac_proxy_uses_connect_for_https_targets() {
    let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target = origin.local_addr().unwrap();
    let client = Client::builder()
        .no_proxy()
        .proxy(pac_http_proxy(&proxy.local_addr().unwrap().to_string()))
        .timeout(TIMEOUT)
        .build()
        .unwrap();
    let request =
        tokio::spawn(async move { client.get(format!("https://{target}/")).send().await });

    let request_line = timeout(TIMEOUT, async {
        let (connection, _) = proxy.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(connection)
            .read_line(&mut line)
            .await
            .unwrap();
        line
    })
    .await
    .expect("the selected PAC proxy did not receive the HTTPS request");

    request.abort();
    let _ = request.await;
    assert_eq!(request_line, format!("CONNECT {target} HTTP/1.1\r\n"));
}

#[derive(Deserialize)]
struct Fixture {
    urls: [String; 2],
    pac_rules_url: String,
    certificate: PathBuf,
    node: Option<PathBuf>,
}

impl Fixture {
    fn load() -> Self {
        let path = std::env::var_os("CLASH_PAC_SMOKE_FIXTURE")
            .expect("the disposable native wrapper must supply the PAC fixture");
        let fixture: Self = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        for (url, scheme) in [
            (&fixture.urls[0], "http"),
            (&fixture.urls[1], "https"),
            (&fixture.pac_rules_url, "https"),
        ] {
            let url = Url::parse(url).unwrap();
            assert_eq!(url.scheme(), scheme);
            assert_eq!(url.host_str(), Some("127.0.0.1"));
            assert!(url.port().is_some());
        }
        fixture
    }
}

fn read_url(store: &Store) -> String {
    let contents = fs::read(store.root.join("system-proxy.json")).unwrap();
    let journal: serde_json::Value = serde_json::from_slice(&contents).unwrap();
    let url = journal["pac_url"].as_str().unwrap();
    assert!(url.starts_with("http://127.0.0.1:"));
    url.to_owned()
}

async fn read_script(client: &Client, url: &str) -> String {
    let response = client
        .get(url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        response.headers()["content-type"],
        "application/x-ns-proxy-autoconfig"
    );
    response.text().await.unwrap()
}

async fn evaluate_script(node: &Path, script: &str, targets: &[String]) -> Vec<String> {
    const EVALUATE: &str = r#"
const fs = require('node:fs');
const vm = require('node:vm');
const { script, targets } = JSON.parse(fs.readFileSync(0, 'utf8'));
const inputs = targets.map(url => [url, new URL(url).hostname]);
const result = vm.runInNewContext(script + '\ninputs.map(([url, host]) => FindProxyForURL(url, host))',
    { inputs }, { timeout: 1000 });
process.stdout.write(JSON.stringify(result));
"#;
    let input =
        serde_json::to_vec(&serde_json::json!({"script":script, "targets":targets})).unwrap();
    let mut child = tokio::process::Command::new(node)
        .args(["-e", EVALUATE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let output = tokio::time::timeout(TIMEOUT, async move {
        child.stdin.take().unwrap().write_all(&input).await.unwrap();
        child.wait_with_output().await.unwrap()
    })
    .await
    .expect("served PAC script evaluation timed out");
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn check_egress(
    fixture: &Fixture,
    owner: &Engine,
    certificate: &Certificate,
    script: &str,
    mixed_port: u16,
) {
    let [http, https] = fixture
        .urls
        .each_ref()
        .map(|url| Url::parse(url).unwrap().join("/pac-probe").unwrap());
    let cases = [
        (&http, "proxy.pac.example.test", Decision::Proxy),
        (&https, "secure.pac.example.test", Decision::Proxy),
        (&http, "direct.proxy.pac.example.test", Decision::Direct),
    ];
    let targets: Vec<String> = cases
        .iter()
        .map(|(url, host, _)| {
            let mut target = (*url).clone();
            target.set_host(Some(host)).unwrap();
            target.into()
        })
        .collect();
    let proxy = format!("PROXY 127.0.0.1:{mixed_port}");
    let preview_routes: Vec<_> = cases
        .iter()
        .zip(&targets)
        .map(|((_, _, expected), target)| {
            let decision = owner.preview_pac(target).unwrap().decision;
            assert_eq!(decision, *expected, "{target}");
            match decision {
                Decision::Direct => "DIRECT".to_owned(),
                Decision::Proxy => proxy.clone(),
            }
        })
        .collect();
    let (routes, evaluator) = if let Some(node) = &fixture.node {
        let routes = evaluate_script(node, script, &targets).await;
        assert_eq!(routes, preview_routes);
        (routes, "served PAC JavaScript")
    } else {
        (
            preview_routes,
            "effective owner preview (JavaScript runtime unavailable)",
        )
    };

    for (((origin, _, _), target), route) in cases.into_iter().zip(targets).zip(routes) {
        // The test resolver maps every synthetic PAC host to its loopback origin after evaluation.
        let client = Client::builder()
            .no_proxy()
            .tls_certs_only([certificate.clone()])
            .timeout(TIMEOUT);
        let (client, port) = if let Some(endpoint) = route.strip_prefix("PROXY ") {
            (client.proxy(pac_http_proxy(endpoint)), mixed_port)
        } else {
            assert_eq!(route, "DIRECT");
            (client, origin.port().unwrap())
        };
        let response = client
            .build()
            .unwrap()
            .get(origin.clone())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let peer = response
            .remote_addr()
            .expect("PAC client did not report its connected peer");
        assert_eq!(peer, ([127, 0, 0, 1], port).into(), "{target}");
        assert_eq!(response.text().await.unwrap(), "peko-pac-loopback\n");
        println!("PASS: {evaluator} chose {route} for {target}, connected peer {peer}");
    }
}

pub async fn check(store: &Store, mixed_port: u16) -> Engine {
    let fixture = Fixture::load();
    let certificate = Certificate::from_pem(&fs::read(&fixture.certificate).unwrap()).unwrap();
    let client = Client::builder()
        .no_proxy()
        .tls_certs_only([certificate.clone()])
        .timeout(TIMEOUT)
        .build()
        .unwrap();
    let initial_revision = file_hash::hex(Sha256::digest(INITIAL_RULES));
    let cache = store.root.join("pac-cache").join(&initial_revision);
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("pac-rules.txt"), INITIAL_RULES).unwrap();
    let source = PacSource::subscription(fixture.pac_rules_url.as_str(), false).unwrap();
    fs::write(
        store.root.join("pac-source.json"),
        serde_json::to_vec(&serde_json::json!({
            "source": source, "revision": initial_revision, "last_success_unix": 1_700_000_000,
        }))
        .unwrap(),
    )
    .unwrap();

    let mut engine = Engine::with_resources(store.clone(), super::test_resources()).unwrap();
    assert_eq!(engine.pac_status().effective, PacEffective::Cached);
    engine.start_with_proxy_mode().await.unwrap();
    let initial = engine.pac_status();
    assert_eq!(initial.effective, PacEffective::Active);
    assert_eq!(initial.revision.as_deref(), Some(initial_revision.as_str()));
    assert_eq!((initial.rules, initial.exceptions), (3, 1));
    let initial_url = read_url(store);
    let initial_script = read_script(&client, &initial_url).await;
    assert_eq!(
        initial_script,
        Rules::parse(INITIAL_RULES)
            .unwrap()
            .render(mixed_port)
            .unwrap()
    );
    for (target, decision) in [
        ("http://proxy.example.test/", Decision::Proxy),
        ("https://path.example.test/private/task", Decision::Proxy),
        ("https://path.example.test/", Decision::Direct),
        ("http://direct.proxy.example.test/", Decision::Direct),
    ] {
        let preview = engine.preview_pac(target).unwrap();
        assert_eq!(preview.decision, decision, "{target}");
        assert_eq!(preview.revision, initial.revision);
    }

    let bytes = client
        .get(fixture.pac_rules_url.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let candidate_revision = file_hash::hex(Sha256::digest(&bytes));
    assert_ne!(candidate_revision, initial_revision);
    let owner = Arc::new(Mutex::new(engine));
    let refreshed = refresh_pac_with_loopback_ca(&owner, certificate.clone())
        .await
        .unwrap();
    assert_eq!(refreshed.source, source);
    assert_eq!(refreshed.effective, PacEffective::Active);
    assert_eq!(
        refreshed.revision.as_deref(),
        Some(candidate_revision.as_str())
    );
    assert_eq!((refreshed.rules, refreshed.exceptions), (3, 1));
    assert!(refreshed.last_success_unix > initial.last_success_unix);
    assert!(refreshed.last_error.is_none());
    let refreshed_url = read_url(store);
    assert_ne!(refreshed_url, initial_url);
    assert!(client.get(&initial_url).send().await.is_err());
    let refreshed_script = read_script(&client, &refreshed_url).await;
    assert_eq!(
        refreshed_script,
        Rules::parse(&bytes).unwrap().render(mixed_port).unwrap()
    );
    assert_ne!(refreshed_script, initial_script);
    println!(
        "PASS: HTTPS PAC refresh replaced native revision {initial_revision} with {candidate_revision}"
    );
    {
        let engine = owner.lock().await;
        check_egress(
            &fixture,
            &engine,
            &certificate,
            &refreshed_script,
            mixed_port,
        )
        .await;
    }

    // The normal refresh trusts the shipped public roots and rejects the fixture CA.
    assert!(refresh_pac(&owner).await.is_err());
    let retained = owner.lock().await.pac_status();
    assert_eq!(retained.effective, PacEffective::Active);
    assert_eq!(retained.revision, refreshed.revision);
    assert_eq!(retained.last_success_unix, refreshed.last_success_unix);
    assert!(retained.last_error.is_some());
    assert_eq!(read_url(store), refreshed_url);
    assert_eq!(read_script(&client, &refreshed_url).await, refreshed_script);

    let builtin = set_pac_source(&owner, PacSource::Builtin, retained.view_revision)
        .await
        .unwrap();
    assert_eq!(builtin.effective, PacEffective::Active);
    assert_eq!(builtin.source, PacSource::Builtin);
    let builtin_url = read_url(store);
    assert_ne!(builtin_url, refreshed_url);
    assert!(client.get(&refreshed_url).send().await.is_err());
    let builtin_script = read_script(&client, &builtin_url).await;
    assert!(builtin_script.contains(&format!("PROXY 127.0.0.1:{mixed_port}")));
    assert_ne!(builtin_script, refreshed_script);
    println!(
        "PASS: native PAC retained its latest revision after TLS failure and switched to a new built-in URL"
    );
    Arc::try_unwrap(owner).ok().unwrap().into_inner()
}
