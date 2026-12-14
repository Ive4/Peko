//! The console entry point must stay usable without a display or installed core.
use std::process::Command;
fn peko_cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_peko-cli"));
    command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
    command
}
#[test]
fn help_version_completion_and_usage_do_not_initialize_a_backend() {
    let root = tempfile::tempdir().unwrap();
    for arguments in [
        vec![],
        vec!["help"],
        vec!["help", "rule", "add"],
        vec!["help", "config", "override"],
        vec!["profile", "source", "--help"],
        vec!["guide"],
        vec!["node", "help"],
        vec!["--json", "version"],
        vec!["completion", "bash"],
        vec!["__complete", "config", "set", "theme_mode", ""],
    ] {
        let result = peko_cli()
            .args(arguments)
            .env("PEKO_DATA_DIR", root.path().join("unused"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!result.stdout.is_empty());
        assert!(!root.path().join("unused").exists());
    }
    for arguments in [
        vec!["unknown"],
        vec!["mode", "rule", "extra"],
        vec!["node", "list", "--typo"],
        vec!["config", "override", "apply"],
    ] {
        let result = peko_cli().args(arguments).output().unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn help_uses_the_saved_language_and_accepts_a_read_only_override() {
    let root = tempfile::tempdir().unwrap();
    let settings = root.path().join("settings.json");
    let contents = r#"{"language":"zh-CN"}"#;
    std::fs::write(&settings, contents).unwrap();

    for (options, heading) in [
        (&[][..], "用法：peko-cli "),
        (&["--lang=en"][..], "Usage: peko-cli "),
    ] {
        let result = peko_cli()
            .args(["help", "profile", "add", "--data-dir"])
            .arg(root.path())
            .args(options)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8(result.stdout).unwrap().contains(heading));
    }
    assert_eq!(std::fs::read_to_string(settings).unwrap(), contents);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn agent_guide_is_discoverable_localized_and_available_offline() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("unused");
    let run = |arguments: &[&str]| {
        let result = peko_cli()
            .args(arguments)
            .arg("--resources")
            .arg(root.path().join("missing-resources"))
            .env("PEKO_DATA_DIR", &data)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
        assert!(result.stderr.is_empty(), "{:?}", result.stderr);
        assert!(!data.exists());
        String::from_utf8(result.stdout).unwrap()
    };

    for (language, heading) in [("en", "Agent Guide"), ("zh-CN", "Agent 指南")] {
        for arguments in [
            vec!["help"],
            vec!["help", "all"],
            vec!["agent", "guide", "--help"],
        ] {
            let arguments: Vec<_> = [vec!["--lang", language], arguments].concat();
            assert!(run(&arguments).contains("agent guide"));
        }
        let markdown = run(&["--lang", language, "agent", "guide"]);
        assert!(markdown.starts_with(&format!("# Peko · {heading}\n")));
        assert!(markdown.contains("https://github.com/Ive4/Peko/blob/main/docs/README.md"));
        for format in ["--json", "--jsonl"] {
            let json = run(&["agent", "guide", format, "--lang", language]);
            let envelope: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(envelope["schema"], 1);
            assert_eq!(envelope["command"], "agent guide");
            assert_eq!(envelope["data"]["markdown"], markdown);
        }
    }
    let completion = peko_cli()
        .args(["__complete", "agent", "g"])
        .output()
        .unwrap();
    assert!(completion.status.success());
    assert_eq!(completion.stdout, b"guide\n");
}

#[tokio::test]
async fn dns_uses_only_the_controller_and_preserves_machine_output() {
    use peko_client_core::config::atomic_write;
    use peko_client_runtime::control::PROTOCOL;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let root = tempfile::tempdir().unwrap();
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let controller = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token = "a".repeat(64);
    let endpoint = json!({
        "protocol": PROTOCOL, "port": backend.local_addr().unwrap().port(),
        "pid": std::process::id(), "owner": "daemon", "token": token,
    });
    atomic_write(
        &root.path().join("control.json"),
        &serde_json::to_vec(&endpoint).unwrap(),
    )
    .unwrap();
    let meta = json!({
        "profiles": [], "running": true, "version": "test", "owner": "daemon", "executable": "",
        "geo": {"version": "test", "updated": 0, "files": []},
        "settings": {
            "controller_port": controller.local_addr().unwrap().port(),
            "mixed_port": mixed.local_addr().unwrap().port(),
        },
    });
    let backend = tokio::spawn(async move {
        loop {
            let (mut stream, _) = backend.accept().await.unwrap();
            let size = stream.read_u32().await.unwrap();
            let mut request = vec![0; size as usize];
            stream.read_exact(&mut request).await.unwrap();
            let request: Value = serde_json::from_slice(&request).unwrap();
            assert!(request["token"] == token);
            let result = match request["operation"]["command"].as_str() {
                Some("meta") => &meta,
                Some("start") => &Value::Null,
                _ => panic!("unexpected backend command"),
            };
            let response = serde_json::to_vec(&json!({"result": result})).unwrap();
            stream.write_u32(response.len() as u32).await.unwrap();
            stream.write_all(&response).await.unwrap();
        }
    });
    let controller = tokio::spawn(async move {
        for index in 0..4 {
            let (mut stream, _) = controller.accept().await.unwrap();
            let mut request = [0; 4096];
            let size = stream.read(&mut request).await.unwrap();
            assert!(request[..size].starts_with(b"GET /dns/query?name=fixture.test&type="));
            let (status, body) = if index < 2 {
                ("503 Service Unavailable", "")
            } else {
                (
                    "200 OK",
                    r#"{"Status":0,"Answer":[{"type":1,"data":"203.0.113.5"}]}"#,
                )
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    for expected_success in [false, true] {
        let mut command = tokio::process::Command::from(peko_cli());
        command
            .args(["--json", "dns", "fixture.test", "--timeout=2", "--data-dir"])
            .arg(root.path())
            .kill_on_drop(true);
        let output = tokio::select! {
            output = tokio::time::timeout(std::time::Duration::from_secs(5), command.output()) => output.unwrap().unwrap(),
            _ = mixed.accept() => panic!("peko-cli dns contacted the mixed port"),
        };
        assert_eq!(output.status.success(), expected_success);
        if expected_success {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report,
                json!({
                    "schema": 1,
                    "command": "dns",
                    "data": {"source": "core/proxy", "answers": ["203.0.113.5"]},
                })
            );
        } else {
            assert!(output.stdout.is_empty());
        }
    }
    controller.await.unwrap();
    backend.abort();
}

#[tokio::test]
async fn logs_localize_human_output_and_search_but_preserve_raw_records() {
    use peko_client_core::config::atomic_write;
    use peko_client_runtime::control::PROTOCOL;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token = "a".repeat(64);
    let endpoint = json!({
        "protocol": PROTOCOL, "port": listener.local_addr().unwrap().port(),
        "pid": std::process::id(), "owner": "daemon", "token": token,
    });
    atomic_write(
        &root.path().join("control.json"),
        &serde_json::to_vec(&endpoint).unwrap(),
    )
    .unwrap();
    let client = "[客户端] 配置已导入/更新";
    let core = "[内核] 配置已导入/更新";
    let warning = "[warn] 连接失败 level=error";
    let info = "[info] 连接失败 level=error";
    let guarded = "[内核] [客户端] 操作失败：level=error";
    let translated = "[Client] Configuration imported or updated";
    let records = [
        (client, "info"),
        (core, "info"),
        (warning, "warning"),
        (info, "info"),
        (guarded, "info"),
    ];
    let raw = records.map(|(message, _)| message);
    let meta = serde_json::to_vec(&json!({"result": {
        "profiles": [], "running": false, "version": "test", "owner": "daemon", "executable": "",
        "geo": {"version": "test", "updated": 0, "files": []},
        "settings": {"secret": "fixture-export-secret"},
    }}))
    .unwrap();
    let logs = serde_json::to_vec(&json!({"result": raw})).unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = stream.read_u32().await.unwrap();
            let mut request = vec![0; size as usize];
            stream.read_exact(&mut request).await.unwrap();
            let request: Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(request["protocol"], PROTOCOL);
            assert_eq!(request["token"], token);
            let response = match request["operation"]["command"].as_str() {
                Some("meta") => &meta,
                Some("logs") => {
                    assert_eq!(request["operation"]["clear"], false);
                    &logs
                }
                command => panic!("unexpected backend command {command:?}"),
            };
            stream.write_u32(response.len() as u32).await.unwrap();
            stream.write_all(response).await.unwrap();
        }
    });
    let run = |language: &str, options: &[&str]| {
        let mut command = tokio::process::Command::from(peko_cli());
        command
            .arg("logs")
            .args(options)
            .args(["--lang", language, "--timeout=2", "--data-dir"])
            .arg(root.path())
            .kill_on_drop(true);
        async move {
            let output = tokio::time::timeout(std::time::Duration::from_secs(10), command.output())
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        }
    };

    let expected = records.map(|(message, level)| {
        json!({"schema": 1, "command": "logs", "data": {"level": level, "message": message}})
    });
    for (language, displayed_client) in [("en", translated), ("zh-CN", client)] {
        let text = run(language, &[]).await;
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [displayed_client, core, warning, info, guarded]
        );
        for format in ["--json", "--jsonl"] {
            let text = run(language, &[format]).await;
            let actual: Vec<Value> = text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(actual, expected, "{language} {format}");
        }
        let export = root.path().join(format!("logs-{language}.txt"));
        let text = run(language, &["export", "--output", export.to_str().unwrap()]).await;
        assert!(text.is_empty());
        assert_eq!(std::fs::read(export).unwrap(), raw.join("\n").as_bytes());
    }
    let filtered = run("en", &["--level", "warning"]).await;
    assert_eq!(filtered.lines().collect::<Vec<_>>(), [warning]);
    let filtered = run("en", &["--level", "info"]).await;
    assert_eq!(
        filtered.lines().collect::<Vec<_>>(),
        [translated, core, info, guarded]
    );
    assert!(run("en", &["--level", "error"]).await.is_empty());
    let filtered = run("en", &["--filter", "cOnFiGuRaTiOn ImPoRtEd"]).await;
    assert_eq!(filtered.lines().collect::<Vec<_>>(), [translated]);
    let filtered = run("en", &["--filter", "配置已导入"]).await;
    assert_eq!(filtered.lines().collect::<Vec<_>>(), [translated, core]);
    assert!(!root.path().join("daemon.log").exists());
    server.abort();
}

#[tokio::test]
async fn profile_list_localizes_human_output_and_preserves_machine_output() {
    use chrono::{DateTime, Local};
    use peko_client_core::config::atomic_write;
    use peko_client_runtime::control::PROTOCOL;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = "a".repeat(64);
    let endpoint = json!({
        "protocol": PROTOCOL, "port": port, "pid": std::process::id(),
        "owner": "daemon", "token": token,
    });
    atomic_write(
        &root.path().join("control.json"),
        &serde_json::to_vec(&endpoint).unwrap(),
    )
    .unwrap();
    let expiry_timestamp = 1813147200;
    let no_expiry = "upload=1048576; download=2147483648; total=3221225472; expire=0";
    let dated = format!("upload=1048576; total=3221225472; expire={expiry_timestamp}");
    let rows = [
        ("builtin", "默认直连", "/resources/default.yaml", true, None),
        (
            "imported",
            "默认直连",
            "/imports/default.yaml",
            false,
            Some(no_expiry),
        ),
        (
            "custom",
            "旅行节点",
            "https://travel.example.test/",
            false,
            Some(no_expiry),
        ),
        (
            "renamed",
            "自定义直连",
            "https://builtin.example.test/",
            true,
            None,
        ),
        (
            "dated",
            "限期订阅",
            "https://dated.example.test/",
            false,
            Some(dated.as_str()),
        ),
        (
            "missing",
            "备用订阅",
            "https://backup.example.test/",
            false,
            None,
        ),
    ];
    let expected_rows: Vec<_> = rows
        .iter()
        .map(|(id, name, source, _, usage)| {
            json!({"id": id, "name": name, "active": *id == "builtin", "source": source,
                "updated": 0, "usage": usage})
        })
        .collect();
    let profiles: Vec<_> = expected_rows
        .iter()
        .zip(rows)
        .map(|(row, (_, _, _, builtin, _))| {
            let mut profile = row.clone();
            profile["builtin"] = json!(builtin);
            profile
        })
        .collect();
    let profiles_path = root.path().join("profiles.json");
    let stored_profiles = serde_json::to_vec_pretty(&profiles).unwrap();
    atomic_write(&profiles_path, &stored_profiles).unwrap();
    let reply = serde_json::to_vec(&json!({"result": {
        "profiles": profiles, "settings": {"active_profile": "builtin"}, "running": false,
        "geo": {"version": "test", "updated": 0, "files": []},
        "version": "test", "owner": "daemon", "executable": ""
    }}))
    .unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = stream.read_u32().await.unwrap();
            let mut request = vec![0; size as usize];
            stream.read_exact(&mut request).await.unwrap();
            let request: Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(request["token"], token);
            assert_eq!(request["operation"]["command"], "meta");
            stream.write_u32(reply.len() as u32).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        }
    });
    let list = |options: &[&str]| {
        let mut command = peko_cli();
        command
            .args(["profile", "list", "--timeout=2", "--data-dir"])
            .arg(root.path())
            .args(options);
        async move {
            let result = tokio::process::Command::from(command)
                .output()
                .await
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stdout).unwrap()
        }
    };
    let export = root.path().join("profiles-export.json");
    let export = export.to_str().unwrap();
    let english = list(&["--lang=en"]).await;
    assert!(
        english.starts_with("[Current] Default direct\n"),
        "{english}"
    );
    for name in ["默认直连", "旅行节点", "自定义直连"] {
        assert!(english.lines().any(|line| line == name), "{english}");
    }
    let chinese = list(&["--lang=zh-CN"]).await;
    assert!(chinese.starts_with("[当前] 默认直连\n"), "{chinese}");
    let expiry_date = DateTime::from_timestamp(expiry_timestamp, 0)
        .unwrap()
        .with_timezone(&Local)
        .format("%Y-%m-%d");
    for (text, id_label, summaries) in [
        (
            &english,
            "  ID: ",
            [
                "Used 2/3 GiB · No expiry".into(),
                format!("Upload 1 MiB · Total 3 GiB · Expires {expiry_date}"),
                "Usage and expiry unavailable".into(),
            ],
        ),
        (
            &chinese,
            "  ID：",
            [
                "已用 2/3 GiB · 不限期".into(),
                format!("上传 1 MiB · 总量 3 GiB · 到期 {expiry_date}"),
                "未提供用量与到期".into(),
            ],
        ),
    ] {
        let entry_for = |id| {
            let id_line = format!("{id_label}{id}");
            text.split("\n\n")
                .find(|entry| entry.lines().any(|line| line == id_line))
                .unwrap_or_else(|| panic!("missing {id}: {text}"))
        };
        for (id, summary) in ["custom", "dated", "missing"].into_iter().zip(summaries) {
            let summary_line = format!("  {summary}");
            let entry = entry_for(id);
            assert!(entry.lines().any(|line| line == summary_line), "{entry}");
        }
        for id in ["builtin", "imported", "renamed"] {
            let entry = entry_for(id);
            assert_eq!(entry.lines().count(), 4, "{entry}");
        }
        for raw_key in ["upload=", "download=", "total=", "expire="] {
            assert!(!text.contains(raw_key), "{text}");
        }
    }
    let expected = json!({"schema": 1, "command": "profile list", "data": expected_rows});
    let expected_stdout = format!("{expected}\n");
    for language in ["--lang=en", "--lang=zh-CN"] {
        for format in ["--json", "--jsonl"] {
            let text = list(&[language, format]).await;
            assert_eq!(text, expected_stdout, "{language} {format}");
        }
    }
    assert!(list(&["--lang=en", "--output", export]).await.is_empty());
    assert_eq!(
        std::fs::read(export).unwrap(),
        serde_json::to_vec_pretty(&expected).unwrap()
    );

    let by_display_name = list(&["--lang=en", "--filter=dEfAuLt DiReCt"]).await;
    assert!(by_display_name.contains("ID: builtin"), "{by_display_name}");
    assert!(
        !by_display_name.contains("ID: imported"),
        "{by_display_name}"
    );
    let by_original_name = list(&["--lang=en", "--filter=默认直连"]).await;
    assert!(
        by_original_name.contains("ID: builtin"),
        "{by_original_name}"
    );
    assert!(
        by_original_name.contains("ID: imported"),
        "{by_original_name}"
    );
    let filtered = list(&["--lang=en", "--json", "--filter=默认直连"]).await;
    assert_eq!(
        serde_json::from_str::<Value>(&filtered).unwrap()["data"],
        json!(expected_rows[..2])
    );
    for format in ["--json", "--jsonl"] {
        let text = list(&["--lang=en", format, "--filter=Default direct"]).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap()["data"],
            json!([])
        );
    }
    assert!(
        list(&["--lang=en", "--output", export, "--filter=Default direct"])
            .await
            .is_empty()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(export).unwrap()).unwrap()["data"],
        json!([])
    );
    assert_eq!(std::fs::read(profiles_path).unwrap(), stored_profiles);
    server.abort();
}

async fn mock_control_backend(
    root: &std::path::Path,
    mut respond: impl FnMut(&serde_json::Value) -> serde_json::Value + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    use peko_client_core::config::atomic_write;
    use peko_client_runtime::control::PROTOCOL;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let token = "a".repeat(64);
    let endpoint = json!({
        "protocol": PROTOCOL, "port": listener.local_addr().unwrap().port(),
        "pid": std::process::id(), "owner": "daemon", "token": token,
    });
    atomic_write(
        &root.join("control.json"),
        &serde_json::to_vec(&endpoint).unwrap(),
    )
    .unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = stream.read_u32().await.unwrap();
            let mut request = vec![0; size as usize];
            stream.read_exact(&mut request).await.unwrap();
            let request: Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(request["token"], token);
            let response = serde_json::to_vec(&respond(&request["operation"])).unwrap();
            stream.write_u32(response.len() as u32).await.unwrap();
            stream.write_all(&response).await.unwrap();
        }
    })
}

#[tokio::test]
async fn profile_extension_cli_requires_confirmation_and_applies_the_reviewed_candidate() {
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    let root = tempfile::tempdir().unwrap();
    let policy = root.path().join("extension.yaml");
    std::fs::write(
        &policy,
        "mode: standard\nstandard:\n  include: '^Example'\n",
    )
    .unwrap();
    let saved_url = "https://example.invalid/check?token=sample-fixture-secret";
    let sha = "b".repeat(64);
    let operations = Arc::new(Mutex::new(Vec::new()));
    let server = mock_control_backend(root.path(), {
        let sha = sha.clone();
        let operations = Arc::clone(&operations);
        move |operation| {
            let command = operation["command"].as_str().unwrap();
            if command.starts_with("profile-extension-") {
                operations.lock().unwrap().push(command.to_owned());
            }
            if command != "meta" && command != "profile-extension-cancel" {
                assert_eq!(operation["profile_id"], "fixture");
            }
            match command {
                "meta" => json!({"result": {
                    "profiles": [{"id": "fixture", "name": "Test subscription", "source": "/fixture.yaml",
                        "updated": 0, "usage": null, "builtin": false}],
                    "settings": {}, "running": false,
                    "geo": {"version": "test", "updated": 0, "files": []},
                    "version": "test", "owner": "daemon", "executable": "",
                }}),
                "profile-extension-show" => json!({"result": {
                    "draft": {"mode": "standard", "standard": {"groups": [{"name": "Test", "kind": "url-test",
                        "health_check": {"url": saved_url, "interval_seconds": 60}}]}},
                    "base_revision": 19, "editable": true,
                }}),
                "profile-extension-preview" => {
                    assert_eq!(operation["expected"], 19);
                    assert_eq!(operation["draft"]["standard"]["include"], "^Example");
                    json!({"result": {"base_revision": 19, "sha256": sha,
                        "diff": {"added": [], "removed": [], "changed": ["proxies[1]"]}}})
                }
                "profile-extension-apply" => {
                    assert_eq!(operation["expected"], 19);
                    assert_eq!(operation["preview_sha256"], sha);
                    assert_eq!(operation["draft"]["standard"]["include"], "^Example");
                    json!({"result": {}})
                }
                "profile-extension-cancel" => {
                    assert_eq!(operation["preview_sha256"], sha);
                    json!({"result": {}})
                }
                other => panic!("unexpected operation {other}"),
            }
        }
    }).await;

    let invoke = |subcommand: &str| {
        let mut command = tokio::process::Command::from(peko_cli());
        command
            .args(["--json", "--timeout=2", "--data-dir"])
            .arg(root.path());
        command.args(["profile", "extension", subcommand, "Test subscription"]);
        if subcommand != "show" {
            command.arg(&policy);
        }
        command
    };
    let shown = invoke("show").output().await.unwrap();
    assert!(
        shown.status.success(),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    let result: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(
        result["data"]["draft"]["standard"]["groups"][0]["health_check"]["url"],
        "[redacted]"
    );
    let preview = invoke("preview").output().await.unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let result: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(result["data"]["sha256"], sha);
    assert_eq!(result["data"]["diff"]["changed"][0], "proxies[1]");

    let denied = invoke("apply").output().await.unwrap();
    assert!(!denied.status.success());
    assert!(
        !operations
            .lock()
            .unwrap()
            .iter()
            .any(|operation| operation == "profile-extension-apply")
    );

    let applied = invoke("apply").arg("--yes").output().await.unwrap();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let result: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(result["data"]["applied"], true);
    assert_eq!(result["data"]["sha256"], sha);
    assert_eq!(
        &operations.lock().unwrap()[..],
        [
            "profile-extension-show",
            "profile-extension-show",
            "profile-extension-preview",
            "profile-extension-cancel",
            "profile-extension-show",
            "profile-extension-preview",
            "profile-extension-cancel",
            "profile-extension-show",
            "profile-extension-preview",
            "profile-extension-apply",
        ]
    );
    server.abort();
}

async fn subscription_backend(root: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use peko_client_core::{config, rule_manager::Document};
    use serde_json::json;

    let meta = json!({"result": {
        "profiles": [{"id": "fixture", "name": "本地订阅", "source": "/fixture.yaml",
            "updated": 0, "usage": null, "builtin": false}],
        "settings": {"active_profile": "fixture"}, "running": false,
        "geo": {"version": "test", "updated": 0, "files": []},
        "version": "test", "owner": "daemon", "executable": "",
    }});
    let document = Document::from_raw(
        "fixture",
        false,
        "proxies: []\nrules: ['MATCH,DIRECT', 'DOMAIN,example.test,DIRECT']",
    )
    .unwrap();
    let document = json!({"result": document});
    let error = config::parse_profile("name: sample").unwrap_err();
    let import_error = json!({"result": null, "error": format!("{error:#}")});
    mock_control_backend(root, move |operation| {
        match operation["command"].as_str() {
            Some("meta") => &meta,
            Some("rule-document") => {
                assert_eq!(operation["id"], "fixture");
                &document
            }
            Some("import") => {
                assert_eq!(operation["id"], "fixture");
                assert_eq!(operation["expect_current"], true);
                &import_error
            }
            command => panic!("unexpected backend command {command:?}"),
        }
        .clone()
    })
    .await
}

#[tokio::test]
async fn notify_localizes_the_default_and_preserves_explicit_messages() {
    use serde_json::{Value, json};

    let root = tempfile::tempdir().unwrap();
    let (send, mut received) = tokio::sync::mpsc::unbounded_channel();
    let server = mock_control_backend(root.path(), move |operation| {
        match operation["command"].as_str() {
            Some("meta") => json!({"result": {
                "profiles": [], "settings": {}, "running": false,
                "geo": {"version": "test", "updated": 0, "files": []},
                "version": "test", "owner": "daemon", "executable": "",
            }}),
            Some("notify") => {
                assert_eq!(operation["title"], "Peko");
                send.send(operation["message"].clone()).unwrap();
                json!({"result": null})
            }
            command => panic!("unexpected backend command {command:?}"),
        }
    })
    .await;
    for (language, message, expected) in [
        ("en", None, "Meow!"),
        ("zh-CN", None, "喵!"),
        ("en", Some("用户正文: custom"), "用户正文: custom"),
    ] {
        let mut command = peko_cli();
        command
            .args([
                "notify",
                "--lang",
                language,
                "--timeout=2",
                "--json",
                "--data-dir",
            ])
            .arg(root.path())
            .args(message);
        let output = tokio::process::Command::from(command)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(received.try_recv().unwrap(), expected);
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["data"], json!({"sent": true}));
    }
    server.abort();
}

#[tokio::test]
async fn rule_list_localizes_warnings_and_preserves_quiet_and_machine_output() {
    let root = tempfile::tempdir().unwrap();
    let server = subscription_backend(root.path()).await;
    let list = |language: &str, options: &[&str]| {
        let mut command = peko_cli();
        command
            .args(["rule", "list", "--timeout=2", "--data-dir"])
            .arg(root.path())
            .args(["--lang", language])
            .args(options);
        async move { tokio::process::Command::from(command).output().await }
    };
    let raw = "MATCH 之后有 1 条规则不会被匹配，请检查顺序。";
    let translated =
        "Rules after MATCH will never be evaluated (1 affected). Check the rule order.";
    let english = list("en", &[]).await.unwrap();
    assert!(english.status.success(), "{english:?}");
    let stderr = String::from_utf8(english.stderr).unwrap();
    assert!(stderr.lines().any(|line| line == translated), "{stderr}");
    assert!(!stderr.contains(raw), "{stderr}");

    let chinese = list("zh-CN", &[]).await.unwrap();
    assert!(chinese.status.success(), "{chinese:?}");
    assert!(
        String::from_utf8(chinese.stderr)
            .unwrap()
            .lines()
            .any(|line| line == raw)
    );

    for format in ["--json", "--jsonl"] {
        let raw_output = list("zh-CN", &[format]).await.unwrap();
        let quiet = list("en", &[format, "--quiet"]).await.unwrap();
        assert!(raw_output.status.success() && quiet.status.success());
        assert_eq!(quiet.stdout, raw_output.stdout);
        let stderr = String::from_utf8(quiet.stderr).unwrap();
        assert!(
            !stderr.contains(translated) && !stderr.contains(raw),
            "{stderr}"
        );
        let value: serde_json::Value = serde_json::from_slice(&quiet.stdout).unwrap();
        assert_eq!(
            value["data"]["items"][1]["rule"],
            "DOMAIN,example.test,DIRECT"
        );
        assert_eq!(value["data"]["items"][1]["source"], "Subscription");
    }
    server.abort();
}

#[tokio::test]
async fn profile_update_localizes_human_error_and_preserves_machine_output() {
    use serde_json::{Value, json};

    let root = tempfile::tempdir().unwrap();
    let server = subscription_backend(root.path()).await;
    let update = |language: &str, options: &[&str]| {
        let mut command = peko_cli();
        command
            .args(["profile", "update", "fixture", "--timeout=2", "--data-dir"])
            .arg(root.path())
            .args(["--lang", language])
            .args(options)
            .env("COLUMNS", "120");
        async move { tokio::process::Command::from(command).output().await }
    };
    let raw = "配置中没有 proxies 或 proxy-providers";
    let translated = "The configuration has no proxies or proxy-providers";
    for (language, expected, unexpected) in [("en", translated, raw), ("zh-CN", raw, translated)] {
        let output = update(language, &[]).await.unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("本地订阅"), "{text}");
        assert!(
            text.contains(expected) && !text.contains(unexpected),
            "{text}"
        );
    }
    let expected = json!({"schema": 1, "command": "profile update", "data": [{
        "id": "fixture", "name": "本地订阅", "updated": false, "error": raw,
    }]});
    for format in ["--json", "--jsonl"] {
        let output = update("en", &[format]).await.unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            expected
        );
    }
    server.abort();
}

#[test]
fn usage_errors_follow_the_selected_language_without_initializing_the_backend() {
    let root = tempfile::tempdir().unwrap();
    let settings = root.path().join("settings.json");
    let contents = r#"{"language":"zh-CN"}"#;
    std::fs::write(&settings, contents).unwrap();
    for (arguments, expected) in [
        (vec!["unknown", "--lang=en"], "Unknown command: unknown"),
        (
            vec!["status", "--typo", "--lang=en"],
            "status does not support --typo",
        ),
        (
            vec!["mode", "invalid", "--lang=en"],
            "mode requires one of: rule / global / direct",
        ),
        (
            vec!["status", "--timeout=3601", "--lang=en"],
            "--timeout cannot exceed 3600",
        ),
        (vec!["unknown"], "未知命令：unknown"),
    ] {
        let result = peko_cli()
            .args(arguments)
            .arg("--data-dir")
            .arg(root.path())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(error.contains(expected), "{error}");
    }
    assert_eq!(std::fs::read_to_string(settings).unwrap(), contents);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn offline_node_list_localizes_invalid_saved_data_without_writing_it() {
    let root = tempfile::tempdir().unwrap();
    let settings = root.path().join("settings.json");
    let profile_id = "00000000-0000-4000-8000-000000000001";
    let profile_dir = root.path().join("profiles");
    let profile = profile_dir.join(format!("{profile_id}.yaml"));
    std::fs::create_dir(&profile_dir).unwrap();
    let assert_localized_failure = |language, expected| {
        let result = peko_cli()
            .args([language, "node", "list", "--data-dir"])
            .arg(root.path())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(
            stderr.starts_with(&format!("peko-cli: {expected}")),
            "{stderr}"
        );
        assert!(!root.path().join("control.json").exists());
    };
    for (settings_text, profile_text, chinese, english) in [
        (
            r#"{"language":"#,
            "",
            "本地设置格式错误",
            "Invalid local settings: EOF while parsing a value",
        ),
        (
            r#"{"active_profile":"00000000-0000-4000-8000-000000000001"}"#,
            "proxies: [{type: socks5}]\n",
            "节点或策略组缺少名称",
            "A node or proxy group is missing its name",
        ),
        (
            r#"{"active_profile":"00000000-0000-4000-8000-000000000001"}"#,
            "proxy-groups: [{name: '', type: select}]\n",
            "节点或策略组名称为空",
            "A node or proxy group has an empty name",
        ),
    ] {
        std::fs::write(&settings, settings_text).unwrap();
        std::fs::write(&profile, profile_text).unwrap();
        assert_localized_failure("--lang=zh-CN", chinese);
        assert_localized_failure("--lang=en", english);
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), settings_text);
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), profile_text);
    }

    std::fs::remove_file(&settings).unwrap();
    std::fs::create_dir(&settings).unwrap();
    assert_localized_failure("--lang=zh-CN", "无法读取本地设置:");
    assert_localized_failure("--lang=en", "Could not read local settings:");
    assert!(settings.is_dir());
}

#[test]
fn english_cli_explains_confirmation_and_terminal_requirements() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("unused");
    for (arguments, expected) in [
        (
            vec!["restart", "--network-only"],
            "Refreshing core routes and DNS closes existing connections",
        ),
        (
            vec!["node", "select"],
            "interactive selection requires a terminal",
        ),
        (
            vec!["version", "--json", "--jsonl"],
            "--json and --jsonl cannot be combined",
        ),
    ] {
        let result = peko_cli()
            .args(arguments)
            .args(["--lang=en", "--data-dir"])
            .arg(&data)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(!result.status.success());
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(error.contains(expected), "{error}");
    }
    assert!(!data.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn service_status_localizes_a_real_service_query_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let systemctl = root.path().join("systemctl");
    std::fs::write(&systemctl, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
    std::fs::set_permissions(systemctl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let result = peko_cli()
        .args(["service", "status", "--lang=en", "--quiet", "--data-dir"])
        .arg(root.path().join("data"))
        .env("PATH", root.path())
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env_remove("SUDO_COMMAND")
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(
        output.contains("Query failed: Login service query timed out after 5 seconds"),
        "{output}"
    );
    assert!(!root.path().join("data").exists());
    assert!(!root.path().join("config").exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn service_status_localizes_native_failures_and_preserves_machine_errors() {
    use peko_client_runtime::{config::Store, platform::cli_service};
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let _owner = Store { root: data.clone() }.instance_lock().unwrap();
    let backend_cause = "无法检查后台的占用锁: fixture backend failure";
    let server = mock_control_backend(&data, move |operation| {
        assert_eq!(operation["command"], "meta");
        json!({"result": null, "error": backend_cause})
    })
    .await;

    let config = root.path().join("config");
    std::fs::create_dir_all(config.join("systemd/user").join(cli_service::NAME)).unwrap();
    let systemctl = root.path().join("systemctl");
    std::fs::write(
        &systemctl,
        "#!/bin/sh\nprintf '%s\\n' 'fixture: 系统原文' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(systemctl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let status = |language: &str, format: Option<&str>| {
        let mut command = peko_cli();
        command
            .args([
                "service",
                "status",
                "--lang",
                language,
                "--quiet",
                "--data-dir",
            ])
            .arg(&data)
            .args(format)
            .env("PATH", root.path())
            .env("XDG_CONFIG_HOME", &config)
            .env_remove("SUDO_COMMAND");
        async move {
            let output = tokio::process::Command::from(command)
                .output()
                .await
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        }
    };

    let english = status("en", None).await;
    for expected in [
        "Query failed: Could not read the CLI login startup configuration: ",
        "Query failed: Login service query failed: fixture: 系统原文",
        &format!(
            "Query failed: The running backend is temporarily unreachable; preserve the diagnostic state: {backend_cause}"
        ),
    ] {
        assert!(english.contains(expected), "{english}");
    }
    let chinese = status("zh-CN", None).await;
    assert!(
        chinese.contains("登录服务查询失败：fixture: 系统原文"),
        "{chinese}"
    );
    assert!(chinese.contains("无法读取 CLI 登录自启配置："), "{chinese}");
    assert!(chinese.contains(backend_cause), "{chinese}");

    for format in ["--json", "--jsonl"] {
        let english = status("en", Some(format)).await;
        assert_eq!(english, status("zh-CN", Some(format)).await);
        let response: Value = serde_json::from_str(&english).unwrap();
        let value = &response["data"];
        assert_eq!(value["ownership"], "unknown");
        assert!(value["owner_pid"].is_null());
        assert_eq!(
            value["service_error"],
            "登录服务查询失败：fixture: 系统原文"
        );
        assert!(
            value["config_error"]
                .as_str()
                .unwrap()
                .starts_with("无法读取 CLI 登录自启配置：")
        );
        assert_eq!(
            value["backend_error"],
            format!("存活的后台暂时不可达，请先保留排障现场: {backend_cause}")
        );
    }
    server.abort();
}

#[cfg(target_os = "linux")]
#[test]
fn help_reads_ordered_system_languages_on_first_install_and_upgrade() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let settings = data.join("settings.json");
    let legacy = r#"{"dark":true}"#;
    for (system, heading) in [
        ("fr-FR:zh_CN:en", "用法：peko-cli "),
        ("zh-Hant-HK:en:zh_CN", "Usage: peko-cli "),
    ] {
        let result = peko_cli()
            .args(["help", "--data-dir"])
            .arg(&data)
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .env("LANG", "en_US.UTF-8")
            .env("LANGUAGE", system)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8(result.stdout).unwrap().contains(heading));
        if settings.exists() {
            assert_eq!(std::fs::read_to_string(&settings).unwrap(), legacy);
        } else {
            assert!(!data.exists());
            std::fs::create_dir(&data).unwrap();
            std::fs::write(&settings, legacy).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn help_respects_linux_message_locale_precedence_and_c_locale() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("unused");
    for (list, all, messages, lang, override_lang, heading) in [
        (
            Some("zh_CN"),
            Some("C"),
            None,
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            Some("zh_CN"),
            Some("C.UTF-8"),
            None,
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            None,
            Some("POSIX"),
            None,
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            None,
            Some("fr_FR.UTF-8"),
            None,
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            None,
            None,
            Some("fr_FR.UTF-8"),
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            Some("fr:zh_CN"),
            Some("fr_FR.UTF-8"),
            None,
            "en_US.UTF-8",
            None,
            "用法：peko-cli ",
        ),
        (
            Some("fr:C:zh_CN"),
            Some("fr_FR.UTF-8"),
            None,
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            Some("fr"),
            Some("fr_FR.UTF-8"),
            None,
            "zh_CN.UTF-8",
            None,
            "Usage: peko-cli ",
        ),
        (
            None,
            Some("C"),
            None,
            "en_US.UTF-8",
            Some("zh-CN"),
            "用法：peko-cli ",
        ),
    ] {
        let mut command = peko_cli();
        command
            .args(["help", "--data-dir"])
            .arg(&data)
            .env_remove("LANGUAGE")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .env("LANG", lang);
        for (key, value) in [
            ("LANGUAGE", list),
            ("LC_ALL", all),
            ("LC_MESSAGES", messages),
        ] {
            if let Some(value) = value {
                command.env(key, value);
            }
        }
        if let Some(language) = override_lang {
            command.args(["--lang", language]);
        }
        let result = command.output().unwrap();
        assert!(result.status.success());
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(
            output.contains(heading),
            "LANGUAGE={list:?}, LC_ALL={all:?}, LC_MESSAGES={messages:?}, LANG={lang}, override={override_lang:?}\n{output}"
        );
        assert!(!data.exists());
    }
}

#[test]
fn update_status_reads_the_result_without_spawning_a_backend() {
    let root = tempfile::tempdir().unwrap();
    for recorded in [false, true] {
        if recorded {
            std::fs::write(
                root.path().join("update-install.json"),
                serde_json::to_vec(&serde_json::json!({
                    "version":"0.6.7", "state":"succeeded", "message":"已更新至 0.6.7",
                    "error":false, "updated_at":123, "directory":root.path().join("expired"),
                }))
                .unwrap(),
            )
            .unwrap();
        }
        let output = peko_cli()
            .args(["--json", "--data-dir"])
            .arg(root.path())
            .args(["update", "status"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value["data"]["state"],
            if recorded { "succeeded" } else { "none" }
        );
        assert!(!root.path().join("control.json").exists());
        assert!(!root.path().join("daemon.log").exists());
    }
}

#[test]
fn update_status_localizes_known_results_without_changing_saved_or_json_messages() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("update-install.json");
    for (state, message, english) in [
        (
            "succeeded",
            "已更新至 0.6.7；后台和内核已启动",
            "Updated to 0.6.7; background process and core started",
        ),
        (
            "succeeded",
            "已更新至 0.6.7；后台已恢复，内核保持关闭",
            "Updated to 0.6.7; background process restored; core remains stopped",
        ),
        (
            "failed",
            "更新失败：安装授权已取消；本次未停止原后台",
            "Update failed: Installation authorization cancelled; existing background process not stopped",
        ),
        (
            "failed",
            "更新失败：安装未完成：文件仍被占用（resources/GeoIP.dat），请处理后重试",
            "Update failed: Installation incomplete: File is still in use (resources/GeoIP.dat); resolve the issue and retry",
        ),
        (
            "failed",
            "更新失败：无法获得安装授权，请检查桌面授权服务",
            "Update failed: Installation authorization failed; check the desktop authorization service",
        ),
        (
            "failed",
            "更新失败：DEB 安装失败（exit status: 1）：example details；已恢复更新前的后台和内核状态",
            "Update failed: DEB installation failed (exit status: 1): example details; previous background and core state restored",
        ),
        (
            "failed",
            "更新失败：Arch 原生包 安装失败（exit status: 1）：example details；已恢复更新前的后台和内核状态",
            "Update failed: Arch package installation failed (exit status: 1): example details; previous background and core state restored",
        ),
        (
            "failed",
            "更新失败：DEB 安装失败（exit status: 1）：example details；恢复后台也失败：connection refused；请运行 peko-cli start",
            "Update failed: DEB installation failed (exit status: 1): example details; background recovery also failed: connection refused; run peko-cli start",
        ),
        (
            "failed",
            "更新失败：未获得安装授权，未执行停止后台；请在交互终端重试，或由管理员手动安装；本次未停止原后台",
            "Update failed: Installation authorization denied; retry in an interactive terminal or ask an administrator to install the package; existing background process not stopped",
        ),
        (
            "failed",
            "已安装 0.6.7，但恢复后台失败：example details；请运行 peko-cli status 检查后重试",
            "Installed 0.6.7, but could not restore the background process: example details; check peko-cli status and retry",
        ),
        (
            "failed",
            "外部错误：example details",
            "外部错误：example details",
        ),
    ] {
        let record = serde_json::json!({
            "version":"0.6.7", "state":state, "message":message,
            "error":state == "failed", "updated_at":123, "directory":root.path().join("expired"),
        });
        let saved = serde_json::to_vec(&record).unwrap();
        std::fs::write(&path, &saved).unwrap();
        let mut command = peko_cli();
        command
            .args(["--lang=en", "--data-dir"])
            .arg(root.path())
            .args(["update", "status"]);
        let output = command.output().unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(english), "{text}");
        let json_output = command.arg("--json").output().unwrap();
        assert!(json_output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&json_output.stdout).unwrap();
        assert_eq!(value["data"]["message"], message);
        let chinese = peko_cli()
            .args(["--lang=zh-CN", "--data-dir"])
            .arg(root.path())
            .args(["update", "status"])
            .output()
            .unwrap();
        assert!(chinese.status.success());
        assert!(String::from_utf8(chinese.stdout).unwrap().contains(message));
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert!(!root.path().join("control.json").exists());
    }
}

#[test]
fn network_check_localizes_offline_output_and_preserves_json() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("unused");
    let check = |options: &[&str]| {
        let result = peko_cli()
            .args(["network", "check", "example.test", "--data-dir"])
            .arg(&data)
            .args(options)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    };

    let english = check(&["--lang=en"]);
    assert_eq!(
        english.lines().collect::<Vec<_>>(),
        [
            "Target: https://example.test",
            "System DNS: System resolver not queried while protection is active or unknown",
            "Core DNS: Core is not running or its control interface is unavailable",
            "Local proxy: Core is not running",
            "HTTPS: Core is not running; request not sent",
            "HTTP: Core is not running; request not sent",
            "Protocol: Not checked",
            "Route: No test connection established",
        ]
    );
    assert!(check(&["--lang=zh-CN"]).contains("实际线路：未建立检测连接"));

    let json = check(&["--lang=en", "--json"]);
    assert_eq!(json, check(&["--lang=zh-CN", "--json"]));
    let report: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(report["schema"], 1);
    assert_eq!(report["command"], "network check");
    for protocol in ["https", "http"] {
        assert_eq!(
            report["data"][protocol],
            serde_json::json!({"success": null, "detail": "内核未运行，未发起请求"})
        );
    }
    assert_eq!(
        report["data"]["route"],
        serde_json::json!({"success": null, "detail": "未建立检测连接"})
    );
    assert!(!data.exists());
}

#[test]
fn invalid_network_target_localizes_human_output_and_preserves_machine_output() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("unused");
    let check = |tool: &str, options: &[&str]| {
        let result = peko_cli()
            .args(["network", tool, "ftp://example.test", "--data-dir"])
            .arg(&data)
            .args(options)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        result
    };
    let english = check("http", &["--lang=en"]);
    assert!(
        String::from_utf8(english.stdout)
            .unwrap()
            .starts_with("Target: Not checked\n")
    );
    let chinese = check("http", &["--lang=zh-CN"]);
    assert!(
        String::from_utf8(chinese.stdout)
            .unwrap()
            .starts_with("目标：未检查\n")
    );
    let raw = |format: &str| {
        let result = check("http", &["--lang=en", format]);
        let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(value["data"]["target"], "未检查");
        assert_eq!(value["data"]["entries"][0]["code"], "invalid_target");
    };
    raw("--json");
    raw("--jsonl");
    let export = root.path().join("report.json");
    let result = check("http", &["--lang=en", "--output", export.to_str().unwrap()]);
    assert!(result.stdout.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(export).unwrap()).unwrap();
    assert_eq!(value["data"]["target"], "未检查");
    assert_eq!(value["data"]["entries"][0]["code"], "invalid_target");

    let invalid = check("check", &["--lang=en"]);
    assert!(invalid.stdout.is_empty());
    let error = String::from_utf8(invalid.stderr).unwrap();
    assert!(
        error.starts_with("peko-cli: Enter a domain or HTTP/HTTPS URL: Enter an HTTP/HTTPS URL\n"),
        "{error}"
    );
    assert!(!data.exists());
}

#[test]
fn network_only_restart_does_not_spawn_a_missing_backend() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let result = peko_cli()
        .args([
            "restart",
            "--network-only",
            "--yes",
            "--lang=zh-CN",
            "--data-dir",
        ])
        .arg(&data)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("后台未运行"));
    assert!(!data.join("control.json").exists());
    assert!(!data.join("daemon.log").exists());
}
#[tokio::test]
async fn rule_set_cli_uses_catalog_generation_and_reports_pending_activation() {
    use serde_json::{Value, json};

    let root = tempfile::tempdir().unwrap();
    let id = "57966172-f4b2-4c44-820f-5e54011c9946";
    let sibling = "d1e3ac34-64ff-420f-b549-cdfec733856f";
    let server = mock_control_backend(root.path(), move |operation| {
        match operation["command"].as_str() {
            Some("meta") => json!({"result": {
                "profiles": [{"id": "inactive", "name": "Inactive profile", "source": "/fixture.yaml",
                    "updated": 0, "usage": null, "builtin": false}],
                "settings": {}, "running": false,
                "geo": {"version": "test", "updated": 0, "files": []},
                "version": "test", "owner": "daemon", "executable": "",
            }}),
            Some("rule-set-list") => json!({"result": {
                "generation": 42,
                "sets": [{"id": id, "label": "Fixture", "source": "LocalSnapshot",
                    "format": "Text", "behavior": "Domain", "revision": vec![1; 32]},
                    {"id": sibling, "label": "Sibling", "source": "LocalSnapshot",
                        "format": "Text", "behavior": "Domain", "revision": vec![1; 32]}],
                "bindings": {"inactive": [{"set_id": sibling, "target": "Proxy"},
                    {"set_id": id, "target": "Proxy"}]},
                "status": {(id): {"id": id, "last_success_unix": 1800000000,
                    "last_error": "更新失败，已保留上次成功的快照", "pending_activation": true},
                    (sibling): {"id": sibling, "last_success_unix": 1800000000,
                    "last_error": "更新失败，运行配置未确认恢复，请检查内核状态"}},
            }}),
            Some("rule-set-preview") => {
                assert_eq!(operation["id"], id);
                assert!(operation.get("include_revision").is_none());
                json!({"result": {"id": id, "format": "Text", "behavior": "Domain",
                    "bytes": 11, "excerpt": "sample.test", "rule_count": null}})
            }
            Some("rule-set-bindings") => {
                assert_eq!(operation["profile_id"], "inactive");
                assert_eq!(operation["expected"], 42);
                assert_eq!(operation["bindings"], json!([
                    {"set_id": sibling, "target": "Proxy"},
                    {"set_id": id, "target": "DIRECT"}
                ]));
                json!({"result": {"pending_activation": true}})
            }
            Some(command) => panic!("unexpected backend command {command}"),
            None => panic!("missing backend command"),
        }
    }).await;
    let mut command = peko_cli();
    command
        .args(["--lang", "en", "--timeout=2", "--data-dir"])
        .arg(root.path())
        .args(["rule-set", "list"]);
    let output = tokio::process::Command::from(command)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(
        human.contains("Refresh failed. The last successful snapshot was kept."),
        "{human}"
    );
    assert!(
        human.contains(
            "Refresh failed. Check the core because runtime recovery could not be confirmed."
        ),
        "{human}"
    );

    for arguments in [
        vec!["rule-set", "list"],
        vec!["rule-set", "preview", id],
        vec![
            "rule-set",
            "bind",
            id,
            "--profile",
            "Inactive profile",
            "--target",
            "DIRECT",
        ],
    ] {
        let subcommand = arguments[1];
        let mut command = peko_cli();
        command
            .args(["--json", "--timeout=2", "--data-dir"])
            .arg(root.path())
            .args(arguments);
        let output = tokio::process::Command::from(command)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        let data = &envelope["data"];
        if subcommand == "list" {
            assert_eq!(data[0]["references"], json!(["inactive"]));
            assert_eq!(data[0]["last_error"], "更新失败，已保留上次成功的快照");
            assert_eq!(
                data[1]["last_error"],
                "更新失败，运行配置未确认恢复，请检查内核状态"
            );
            assert_eq!(data[0]["pending_activation"], json!(true));
        } else if subcommand == "preview" {
            assert_eq!(
                data,
                &json!({"id": id, "format": "Text", "behavior": "Domain",
                "bytes": 11, "excerpt": "sample.test", "rule_count": null})
            );
        } else {
            assert_eq!(data["pending_activation"], json!(true));
        }
    }
    server.abort();
}

#[tokio::test]
async fn backup_commands_require_preview_and_confirmation() {
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    let root = tempfile::tempdir().unwrap();
    let absent = root.path().join("untouched");
    let unavailable = peko_cli()
        .args(["--lang=en", "--data-dir"])
        .arg(&absent)
        .args(["backup", "preview", "fixture.zip", "--scope", "profiles"])
        .output()
        .unwrap();
    assert_eq!(unavailable.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains("peko-cli run --no-core"));
    assert!(!absent.exists());

    let saved = root.path().join("settings.json");
    std::fs::write(&saved, b"{}").unwrap();
    let command = |path: &str, scope: Option<&str>, yes: bool| {
        let mut command = peko_cli();
        command
            .current_dir(root.path())
            .args(["--lang", "en", "--timeout=2", "--data-dir"])
            .arg(root.path())
            .args(["backup", path, "fixture.zip"]);
        if let Some(scope) = scope {
            command.args(["--scope", scope]);
        }
        if yes {
            command.arg("--yes");
        }
        tokio::process::Command::from(command)
    };
    let ticket = "57966172-f4b2-4c44-820f-5e54011c9946";
    let operations = Arc::new(Mutex::new(Vec::<Value>::new()));
    let received = operations.clone();
    let mut apply_calls = 0;
    let server = mock_control_backend(root.path(), move |operation| {
        match operation["command"].as_str() {
            Some("meta") => json!({"result": {
                "profiles": [], "settings": {}, "running": false,
                "geo": {"version": "test", "updated": 0, "files": []},
                "version": "test", "owner": "daemon", "executable": "",
            }}),
            Some(path) => {
                received.lock().unwrap().push(operation.clone());
                match path {
                    "backup-create" => json!({"result": null}),
                    "backup-preview" => json!({"result": {
                        "ticket": ticket, "base_revision": 17, "profiles_to_add": 2,
                        "profiles_to_update": 1, "renamed": ["Sample (2)"],
                        "warnings": ["归档未包含本地提供者文件或订阅扩展"],
                    }}),
                    "backup-apply" => {
                        apply_calls += 1;
                        if apply_calls == 1 {
                            json!({"result": null})
                        } else {
                            json!({"result": null, "error": "恢复预览已失效，请重新打开备份"})
                        }
                    }
                    _ => panic!("unexpected backend operation {path}"),
                }
            }
            None => panic!("missing backend command"),
        }
    })
    .await;

    let preview = command("preview", Some("profiles"), false)
        .output()
        .await
        .unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview = String::from_utf8(preview.stdout).unwrap();
    assert!(preview.contains("Subscriptions only"), "{preview}");
    assert!(preview.contains("Sample (2)"), "{preview}");
    assert!(
        preview.contains("The archive does not include local provider files"),
        "{preview}"
    );

    let denied = command("restore", Some("portable"), false)
        .output()
        .await
        .unwrap();
    assert!(!denied.status.success());
    let denied = String::from_utf8(denied.stderr).unwrap();
    assert!(
        denied.contains("Subscriptions and portable settings"),
        "{denied}"
    );
    assert!(denied.contains("--yes"), "{denied}");
    assert_eq!(std::fs::read(&saved).unwrap(), b"{}");
    assert_eq!(operations.lock().unwrap().len(), 2);

    let restored = command("restore", Some("portable"), true)
        .arg("--json")
        .output()
        .await
        .unwrap();
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let restored: Value = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(restored["data"]["restored"], true);
    assert_eq!(restored["data"]["scope"], "portable");
    assert_eq!(restored["data"]["profiles_to_add"], 2);
    assert_eq!(restored["data"]["profiles_to_update"], 1);
    assert!(restored["data"].get("ticket").is_none());

    let exported = command("export", None, false).output().await.unwrap();
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    assert!(
        String::from_utf8(exported.stdout)
            .unwrap()
            .contains("node credentials")
    );

    let stale = command("restore", Some("profiles"), true)
        .output()
        .await
        .unwrap();
    assert!(!stale.status.success());
    assert!(stale.stdout.is_empty());
    let stale = String::from_utf8(stale.stderr).unwrap();
    assert!(
        stale.contains("The restore preview has expired. Open the backup again"),
        "{stale}"
    );

    let commands = operations.lock().unwrap();
    assert_eq!(commands.len(), 7);
    assert_eq!(commands[0]["scope"], "ProfilesOnly");
    assert_eq!(commands[1]["scope"], "PortableSettingsAndProfiles");
    assert_eq!(commands[2]["scope"], "PortableSettingsAndProfiles");
    assert_eq!(
        commands[3],
        json!({"command":"backup-apply", "ticket":ticket, "expected":17})
    );
    assert_eq!(commands[4]["command"], "backup-create");
    assert_eq!(commands[5]["scope"], "ProfilesOnly");
    assert_eq!(commands[6]["command"], "backup-apply");
    for index in [0, 1, 2, 4] {
        assert!(std::path::Path::new(commands[index]["path"].as_str().unwrap()).is_absolute());
    }
    server.abort();
}

#[tokio::test]
async fn pac_commands_parse_and_report_errors_through_authenticated_control() {
    use serde_json::{Value, json};

    let root = tempfile::tempdir().unwrap();
    let revision = "a".repeat(64);
    let mock_revision = revision.clone();
    let server = mock_control_backend(root.path(), move |operation| {
        let status = || json!({
            "view_revision": 31, "effective": "active", "revision": mock_revision,
            "source": {"type":"subscription","url":"https://example.test/list","auto_update":false},
            "rules": 3, "exceptions": 1, "last_success_unix": 1700000000,
            "last_error": "PAC 订阅下载失败"
        });
        match operation["command"].as_str() {
            Some("meta") => json!({"result": {
                "profiles": [], "settings": {}, "running": false,
                "geo": {"version": "test", "updated": 0, "files": []},
                "version": "test", "owner": "daemon", "executable": "",
            }}),
            Some("pac-status") => json!({"result":status()}),
            Some("pac-set-source") => {
                assert_eq!(operation["expected"], 31);
                match operation["source"]["type"].as_str() {
                    Some("builtin") => json!({"result": {
                        "view_revision":32,"effective":"active","source":{"type":"builtin"},
                        "revision":null,"rules":0,"exceptions":0,"last_success_unix":null,"last_error":null
                    }}),
                    Some("subscription") => {
                        assert_eq!(operation["source"]["url"], "https://example.test/list");
                        assert_eq!(operation["source"]["auto_update"], false);
                        json!({"result":status()})
                    }
                    _ => panic!("unknown PAC source: {operation}"),
                }
            }
            Some("pac-preview") => {
                assert_eq!(operation["input"], "https://example.test/private");
                json!({"result":{"decision":"direct","revision":mock_revision}})
            }
            Some("pac-refresh") => json!({"result":null,"error":"当前使用内置 PAC，未配置订阅"}),
            _ => panic!("unknown command: {operation}"),
        }
    }).await;
    let command = |arguments: &[&str], machine: bool| {
        let mut command = tokio::process::Command::from(peko_cli());
        command
            .args(["--lang=en", "--timeout=2", "--data-dir"])
            .arg(root.path());
        if machine {
            command.arg("--json");
        }
        command.arg("pac").args(arguments);
        command
    };
    for (arguments, key, expected) in [
        (&["status"][..], "revision", json!(revision)),
        (
            &["set", "https://example.test/list", "--no-auto-update"][..],
            "exceptions",
            json!(1),
        ),
        (
            &["test", "https://example.test/private"][..],
            "decision",
            json!("direct"),
        ),
        (&["use-builtin"][..], "revision", Value::Null),
    ] {
        let output = command(arguments, true).output().await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["data"][key], expected);
    }
    let output = command(&["status"], false).output().await.unwrap();
    assert!(output.status.success());
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(human.contains("Last failure"));
    assert!(human.contains("PAC subscription download failed"));
    let output = command(&["refresh"], true).output().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    let report: Value = serde_json::from_str(&error).unwrap_or_else(|problem| {
        panic!("PAC stderr is not a single JSON object: {problem}\n{error}")
    });
    assert_eq!(report["error"]["operation"], "pac refresh");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("built-in PAC")
    );
    assert!(
        report["error"]["next_action"]
            .as_str()
            .unwrap()
            .contains("peko-cli pac status")
    );
    let output = command(&["refresh"], false).output().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.starts_with("peko-cli: "));
    assert!(error.contains("built-in PAC"));
    server.abort();
}

fn diagnostics_command(root: &std::path::Path, arguments: &[&str]) -> tokio::process::Command {
    let mut command = tokio::process::Command::from(peko_cli());
    command
        .args(["--lang=en", "--timeout=1", "--data-dir"])
        .arg(root)
        .args(arguments)
        .kill_on_drop(true);
    command
}

#[tokio::test]
async fn connection_history_commands_have_exit_codes_and_filters() {
    use peko_client_runtime::engine::Snapshot;
    use serde_json::{Value, json};

    let root = tempfile::tempdir().unwrap();
    let active = json!({
        "id": "live", "metadata": {"host":"open.example.test", "destinationIP":"192.0.2.5",
        "destinationPort":"443", "network":"tcp", "process":"Browser"},
        "chains": ["Node A", "Policy"], "rule":"Domain", "rulePayload":"open.example.test",
        "start":"2026-12-07T10:20:30Z"
    });
    let mut snapshot = serde_json::to_value(Snapshot::default()).unwrap();
    snapshot["connections"]["connections"] = json!([active]);
    snapshot["running"] = json!(true);
    let archived = json!({
        "seq": 1, "connection": {
            "id":"done", "metadata":{"host":"failed.example.test", "destinationPort":"443",
            "network":"tcp", "process":"Browser"}, "chains":["Policy"], "rule":"Domain",
            "rulePayload":"failed.example.test", "start":"2026-12-07T10:20:30Z"
        },
        "diagnostic":{"outcome":"dialFailed","policy":"Policy","outbound":"Node A","dns":null},
        "end":"2026-12-07T10:20:31.500Z"
    });
    let mut enabled = false;
    let mut give_live_diagnostic = true;
    let server = mock_control_backend(root.path(), move |operation| {
        let mut meta = json!({
            "profiles": [], "settings": {}, "running": true,
            "geo": {"version":"test", "updated":0, "files":[]},
            "version":"test", "owner":"daemon", "executable":""
        });
        if enabled {
            meta["request_diagnostics_enabled"] = json!(true);
        }
        match operation["command"].as_str() {
            Some("meta") => json!({"result": meta}),
            Some("snapshot") => json!({"result": {"meta":meta, "snapshot":snapshot}}),
            Some("request-diagnostics-set") => {
                enabled = operation["enabled"].as_bool().unwrap();
                json!({"result":null})
            }
            Some("connection-history") => {
                assert!(enabled);
                assert_eq!(operation["query"]["limit"], 128);
                if operation["query"]["before"].is_null() {
                    assert!(operation.get("epoch").is_none());
                    let entries = (2..=129).rev().map(|seq| json!({
                        "seq":seq, "connection":{"id":format!("closed-{seq}")},
                        "diagnostic":{"outcome":"connected", "policy":null, "outbound":null, "dns":null},
                        "end":"2026-12-07T10:23:00Z"
                    })).collect::<Vec<_>>();
                    json!({"result":{"epoch":"test-view", "enabled":true,
                        "entries":entries,"next_before":2}})
                } else {
                    assert_eq!(operation["query"]["before"], 2);
                    assert_eq!(operation["epoch"], "test-view");
                    json!({"result":{"epoch":"test-view","enabled":true,
                        "entries":[archived],"next_before":null}})
                }
            }
            Some("connection-diagnostic") => {
                assert!(enabled);
                assert_eq!(operation["id"], "live");
                if std::mem::take(&mut give_live_diagnostic) {
                    json!({"result":{"outcome":"connected", "policy":"Policy", "outbound":"Node A",
                        "dns":{"status":"resolved", "answers":["192.0.2.5"]}}})
                } else {
                    json!({"result":null, "error":"Meow API 返回 503 Service Unavailable"})
                }
            }
            Some("dns-cache") => {
                assert_eq!(operation["search"], "example.test");
                json!({"result":[{"name":"failed.example.test", "ips":["192.0.2.7"],
                    "from_server":"192.0.2.53", "ttl":30}]})
            }
            Some("close") => {
                assert_eq!(operation["id"], "live");
                json!({"result":null})
            }
            _ => panic!("unexpected backend command: {operation}"),
        }
    })
    .await;

    let run = |arguments: &[&str]| diagnostics_command(root.path(), arguments);
    let read_json = |output: std::process::Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let output = run(&["connection", "diagnostics", "bad"])
        .output()
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let output = run(&["connection", "diagnostics", "on", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(read_json(output)["data"]["enabled"], true);

    let output = run(&["connection", "history", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        read_json(output)["data"]["items"].as_array().unwrap().len(),
        129
    );
    let output = run(&["connection", "history", "--failed", "--jsonl"])
        .output()
        .await
        .unwrap();
    let result = read_json(output);
    let rows = result["data"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "done");
    assert_eq!(rows[0]["diagnostic"]["outbound"], "Node A");

    let output = run(&["connection", "show", "done"]).output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(human.contains("Dial failed"), "{human}");
    assert!(human.contains("Actual outbound: Node A"), "{human}");
    assert!(human.contains("Connection DNS: Unknown"), "{human}");
    assert!(human.contains("1500 ms"), "{human}");

    let output = run(&["connection", "show", "live", "--json"])
        .output()
        .await
        .unwrap();
    let result = read_json(output);
    assert_eq!(result["data"]["host"], "open.example.test");
    assert_eq!(
        result["data"]["diagnostic"]["dns"]["answers"][0],
        "192.0.2.5"
    );
    let output = run(&["connection", "show", "live", "--json"])
        .output()
        .await
        .unwrap();
    let result = read_json(output);
    assert_eq!(result["data"]["id"], "live");
    assert_eq!(result["data"]["ip"], "192.0.2.5");
    assert_eq!(result["data"].get("diagnostic"), Some(&Value::Null));

    let output = run(&["connection", "show", "live"]).output().await.unwrap();
    assert!(output.status.success());
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(human.contains("open.example.test"), "{human}");
    assert!(human.contains("Actual outbound: Unknown"), "{human}");
    let output = run(&["dns", "results", "--filter", "example.test", "--json"])
        .output()
        .await
        .unwrap();
    let result = read_json(output);
    assert_eq!(result["data"][0]["ips"][0], "192.0.2.7");
    assert_eq!(result["data"][0]["ttl"], 30);

    let output = run(&["connection", "diagnostics", "off", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(read_json(output)["data"]["enabled"], false);
    let output = run(&["connection", "show", "live", "--json"])
        .output()
        .await
        .unwrap();
    let result = read_json(output);
    assert_eq!(result["data"]["ip"], "192.0.2.5");
    assert!(result["data"].get("diagnostic").is_none());
    let output = run(&["connection", "close", "live", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(read_json(output)["data"]["closed"], true);
    server.abort();
}

#[tokio::test]
async fn connection_history_commands_distinguish_unsupported_auth_and_timeout() {
    use serde_json::json;

    let root = tempfile::tempdir().unwrap();
    let mut replies = [
        json!({"result":null}),
        json!({"result":null, "error":"Meow API 返回 401 Unauthorized"}),
        json!({"result":null, "error":"请先开启本次运行的请求诊断"}),
        json!({"result":null}),
    ]
    .into_iter();
    let mut toggle_errors = [
        "请求诊断状态无法读回：Meow API 返回 503 Service Unavailable: Meow API 返回 500 Internal Server Error",
        "请求诊断状态无法读回：Meow 控制查询失败，已用新连接重试一次: deadline has elapsed: 控制查询重试超时: deadline has elapsed: Meow API 返回 500 Internal Server Error",
        "请求诊断状态无法读回：Meow API 返回 503 Service Unavailable: Meow 返回的请求诊断开关状态不一致",
        "内核未应用请求诊断开关: Meow 返回的请求诊断开关状态不一致",
        "内核未应用请求诊断开关: Meow API 返回 503 Service Unavailable",
    ]
    .into_iter();
    let mut calls = 0;
    let server = mock_control_backend(root.path(), move |operation| {
        match operation["command"].as_str() {
            Some("meta") => json!({"result":{
                "profiles":[], "settings":{}, "running":true,
                "geo":{"version":"test", "updated":0, "files":[]},
                "version":"test", "owner":"daemon", "executable":""
            }}),
            Some("connection-history") => {
                calls += 1;
                if calls == 4 {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                }
                replies.next().unwrap()
            }
            Some("request-diagnostics-set") => json!({
                "result":null, "error":toggle_errors.next().unwrap()
            }),
            _ => panic!("unexpected backend command: {operation}"),
        }
    })
    .await;
    let unconfirmed = "The request diagnostics state could not be confirmed";
    let not_applied = "The core did not apply the request diagnostics setting";
    for (code, summary, details) in [
        (1, unconfirmed, ["HTTP 503", "HTTP 500"]),
        (
            124,
            unconfirmed,
            [
                "retried on a new connection",
                "The control query retry timed out",
            ],
        ),
        (
            1,
            unconfirmed,
            [
                "HTTP 503",
                "Meow returned a different request diagnostics setting",
            ],
        ),
        (
            1,
            not_applied,
            [
                not_applied,
                "Meow returned a different request diagnostics setting",
            ],
        ),
        (1, not_applied, [not_applied, "HTTP 503"]),
    ] {
        let output = diagnostics_command(root.path(), &["connection", "diagnostics", "on"])
            .output()
            .await
            .unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(code), "{error}");
        assert!(error.contains(summary), "{error}");
        assert!(
            details.iter().all(|detail| error.contains(*detail)),
            "{error}"
        );
    }
    for (code, expected) in [
        (1, "does not support connection history"),
        (1, "authentication failed"),
        (1, "Enable request diagnostics"),
        (124, "timed out"),
    ] {
        let output = diagnostics_command(root.path(), &["connection", "history", "--json"])
            .output()
            .await
            .unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(code), "{error}");
        assert!(error.contains(expected), "{error}");
        assert!(output.stdout.is_empty());
    }
    server.abort();
}
