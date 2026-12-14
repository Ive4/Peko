use super::*;
use peko_client_core::config::{PROFILE_LIMIT, Settings};
use yaml_serde::Value;

const VALID: &str = "# retain the original\nproxies: []\nrules: ['MATCH,DIRECT']\n";

#[test]
fn prepare_profile_yaml_rejects_invalid_yaml_and_unsafe_file_references() {
    for invalid in [
        "proxies: [",
        "[a, b]",
        "proxies: invalid",
        "proxies: []\nrules: {malformed: rule}",
        "proxy-providers: {null: {type: http, url: 'https://example.invalid/nodes'}}",
        "proxy-providers: {[not, scalar]: {type: http, url: 'https://example.invalid/nodes'}}",
        "proxy-providers: {{not: scalar}: {type: http, url: 'https://example.invalid/nodes'}}",
        "proxy-providers: {!!int 42: {type: http, url: 'https://example.invalid/nodes'}}",
        "proxies: []\nrule-providers: {outside: {type: file, path: /data/outside.yaml}}",
        "proxy-providers: {outside: {type: http, url: 'https://example.invalid/nodes', path: ../outside.yaml}}",
        r"proxy-providers: {outside: {type: http, url: 'https://example.invalid/nodes', path: 'C:\outside.yaml'}}",
        "proxy-providers: {outside: {type: file, path: rules/relative.yaml}}",
        "proxies: []\nrule-providers: {outside: {type: http, url: 'file:///data/outside.yaml'}}",
        "proxies: []\ngeodata: {mmdb-path: /data/outside.mmdb}",
        "proxies: []\nx: &provider {type: file, path: ../outside.yaml}\nrule-providers: {outside: {<<: *provider}}",
        "proxies: []\nhttp-actions: [{action: map-local, match: 'http://example.invalid/*', file: ../fixture.txt}]",
    ] {
        assert!(
            prepare_profile_yaml(invalid, &Settings::default()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn prepare_profile_yaml_preserves_supported_mobile_config_with_old_settings() {
    let settings: Settings =
        serde_json::from_str(r#"{"mixed_port":17892,"dns_override":false}"#).unwrap();
    let raw = "proxies: []\nproxy-providers: {nodes: {type: http, url: 'https://example.invalid/nodes', path: './providers/nodes.yaml'}}\nrule-providers: {inline: {type: inline, behavior: classical, payload: ['DOMAIN,example.invalid']}}\nrules: ['MATCH,DIRECT']\nexternal-controller: '0.0.0.0:9090'\nlisteners: [{type: socks, listen: '0.0.0.0', port: 1080}]\nallow-lan: true\ntun: {enable: true, auto-route: true}\ndns: {enable: false, listen: '0.0.0.0:53', nameserver: ['1.1.1.1']}\n";
    let prepared = prepare_profile_yaml(raw, &settings).unwrap();
    let config: Value = yaml_serde::from_str(&prepared).unwrap();
    assert_eq!(config["mixed-port"], 17892);
    assert_eq!(config["allow-lan"], false);
    assert_eq!(config["bind-address"], "127.0.0.1");
    assert!(
        config["external-controller"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );
    assert!(config["listeners"].is_null());
    assert_eq!(config["tun"].as_mapping().unwrap().len(), 1);
    assert_eq!(config["tun"]["enable"], false);
    assert_eq!(config["dns"]["listen"], "127.0.0.1:0");
    assert_eq!(config["dns"]["enable"], true);
    assert_eq!(config["dns"]["nameserver"][0], "1.1.1.1");
    assert_eq!(
        config["proxy-providers"]["nodes"]["path"],
        "providers/nodes.yaml"
    );
    assert_eq!(
        config["rule-providers"]["inline"]["payload"][0],
        "DOMAIN,example.invalid"
    );
    assert_eq!(config["rules"][0], "MATCH,DIRECT");
}

#[test]
fn prepare_profile_yaml_import_reopens_private_copy_and_preserves_it_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    let chosen = root.path().join("selected.yaml");
    std::fs::write(&chosen, VALID).unwrap();
    assert!(!saved_profile(&private).unwrap());
    import_file(&private, std::fs::File::open(&chosen).unwrap()).unwrap();
    std::fs::remove_file(&chosen).unwrap();
    let destination = private.join("profiles/imported.yaml");
    assert_eq!(std::fs::read_to_string(&destination).unwrap(), VALID);
    assert!(saved_profile(&private).unwrap());

    for bad in [
        b"proxies: [".to_vec(),
        b"proxies: []\nproxy-providers: {bad: {type: file, path: ../fixture.yaml}}".to_vec(),
        b"proxies: []\nhttp-actions: [{action: map-local, match: 'http://example.invalid/*', file: ../fixture.txt}]".to_vec(),
        vec![0xff],
        vec![b'x'; PROFILE_LIMIT + 1],
    ] {
        std::fs::write(&chosen, bad).unwrap();
        assert!(import_file(&private, std::fs::File::open(&chosen).unwrap()).is_err());
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), VALID);
        assert!(saved_profile(&private).unwrap());
    }

    let replacement = "proxies: []\nrules: ['MATCH,REJECT']\n";
    std::fs::write(&chosen, replacement).unwrap();
    import_file(&private, std::fs::File::open(&chosen).unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&destination).unwrap(), replacement);
}

#[test]
fn prepare_profile_yaml_keeps_mobile_dns_authoritative_over_profile_modules() {
    let raw = "proxies: []\nprofile-modules: [{name: example, rules: ['DOMAIN,example.invalid,DIRECT'], dns: {enable: false, listen: '0.0.0.0:53', nftset: {}}}]\n";
    let prepared = prepare_profile_yaml(raw, &Settings::default()).unwrap();
    let config: Value = yaml_serde::from_str(&prepared).unwrap();
    assert!(config["profile-modules"][0]["dns"].is_null());
    assert_eq!(
        config["profile-modules"][0]["rules"][0],
        "DOMAIN,example.invalid,DIRECT"
    );
    assert_eq!(config["dns"]["listen"], "127.0.0.1:0");
    assert_eq!(config["dns"]["enable"], true);
}

#[test]
fn prepare_profile_yaml_rejects_malformed_modules_without_replacing_the_saved_profile() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    let chosen = root.path().join("selected.yaml");
    let original = "proxies: []\nprofile-modules: [{name: overrides, enabled: false, hosts: {one.test: 'other.test', two.test: ['192.0.2.1', '192.0.2.2']}}]\n";
    std::fs::write(&chosen, original).unwrap();
    import_file(&private, File::open(&chosen).unwrap()).unwrap();
    assert!(saved_profile(&private).unwrap());
    let saved = private.join("profiles/imported.yaml");
    let prepared: Value =
        yaml_serde::from_str(&prepare_profile_yaml(original, &Settings::default()).unwrap())
            .unwrap();
    assert_eq!(prepared["profile-modules"][0]["enabled"], false);
    assert_eq!(
        prepared["profile-modules"][0]["hosts"]["one.test"],
        "other.test"
    );
    assert_eq!(
        prepared["profile-modules"][0]["hosts"]["two.test"][1],
        "192.0.2.2"
    );

    for modules in [
        "[{name: malformed, rules: {rule: DIRECT}}]",
        "[{rules: ['MATCH,DIRECT']}]",
        "[{name: null}]",
        "[{name: !!bool true}]",
        "[{name: [not, scalar]}]",
        "[{name: {not: scalar}}]",
        "[{name: ' '}]",
        "[{name: ' padded '}]",
        "[{name: repeated}, {name: repeated}]",
        "[{name: malformed, enabled: 'false'}]",
        "[{name: malformed, rules: [1]}]",
        "[{name: malformed, hosts: {one.test: {invalid: value}}}]",
        "[{name: malformed, extra: value}]",
    ] {
        let bad = format!("proxies: []\nprofile-modules: {modules}\n");
        std::fs::write(&chosen, &bad).unwrap();
        assert!(
            import_file(&private, File::open(&chosen).unwrap()).is_err(),
            "{modules}"
        );
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), original);
        assert!(saved_profile(&private).unwrap());
    }

    std::fs::write(
        &saved,
        "proxies: []\nprofile-modules: [{name: invalid, rules: {rule: DIRECT}}]\n",
    )
    .unwrap();
    assert!(saved_profile(&private).is_err());
}

#[test]
fn prepare_profile_yaml_assigns_safe_cache_paths_for_implicit_http_providers() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    let chosen = root.path().join("selected.yaml");
    let raw = "proxy-providers: {'../external/标签': {type: http, url: 'https://example.invalid/proxy'}}\nrule-providers: {'../external/标签': {type: http, behavior: domain, url: 'https://example.invalid/rule', path: null}}\n";
    std::fs::write(&chosen, raw).unwrap();
    import_file(&private, File::open(&chosen).unwrap()).unwrap();
    assert!(saved_profile(&private).unwrap());
    let saved = std::fs::read_to_string(private.join("profiles/imported.yaml")).unwrap();
    assert_eq!(saved, raw);
    let prefs = Settings::default();
    let runtime = |source| -> Value {
        yaml_serde::from_str(&prepare_profile_yaml(source, &prefs).unwrap()).unwrap()
    };
    let prepared = runtime(&saved);
    let repeated = runtime(&saved);
    let mut paths = std::collections::BTreeSet::new();
    for kind in ["proxy-providers", "rule-providers"] {
        let path = prepared[kind]["../external/标签"]["path"]
            .as_str()
            .unwrap_or_default();
        let file = path
            .strip_prefix("providers/")
            .expect("HTTP provider needs an explicit cache path");
        assert!(!file.contains(['/', '\\']));
        assert!(file.ends_with(".yaml"));
        assert!(!file.contains("标签"));
        assert!(paths.insert(path));
        assert_eq!(repeated[kind]["../external/标签"]["path"], path);
    }
}

#[test]
fn prepare_profile_yaml_rejects_colliding_http_cache_paths_before_saving() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    let chosen = root.path().join("selected.yaml");
    std::fs::write(&chosen, VALID).unwrap();
    import_file(&private, File::open(&chosen).unwrap()).unwrap();
    let saved = private.join("profiles/imported.yaml");

    let sources = |path| {
        format!(
            "proxy-providers: {{left: {{type: http, url: 'https://example.invalid/proxy', path: './cache/a.yaml'}}}}\nrule-providers: {{right: {{type: http, behavior: domain, url: 'https://example.invalid/rule', path: '{path}'}}}}\n"
        )
    };
    let implicit = "proxy-providers: {left: {type: http, url: 'https://example.invalid/proxy'}}\n";

    let assert_rejected = |bad: &str| {
        std::fs::write(&chosen, bad).unwrap();
        assert!(
            import_file(&private, File::open(&chosen).unwrap()).is_err(),
            "{bad}"
        );
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), VALID);
        assert!(saved_profile(&private).unwrap());
    };
    assert_rejected(&sources("providers//cache/./a.yaml"));
    assert_rejected(&sources("providers/cache/a.yaml/child.yaml"));
    assert_rejected(&sources("./providers/cache/./a.yaml.subscription-userinfo"));
    assert_rejected(&sources(
        "providers/cache/a.yaml.subscription-userinfo/child.yaml",
    ));

    let prepared: Value =
        yaml_serde::from_str(&prepare_profile_yaml(implicit, &Settings::default()).unwrap())
            .unwrap();
    let path = prepared["proxy-providers"]["left"]["path"]
        .as_str()
        .unwrap();
    assert_rejected(&format!(
        "{implicit}rule-providers: {{right: {{type: http, behavior: domain, url: 'https://example.invalid/rule', path: './{path}'}}}}\n"
    ));

    let distinct_path = sources("providers/cache/A.yaml.subscription-userinfo");
    std::fs::write(&chosen, &distinct_path).unwrap();
    import_file(&private, File::open(&chosen).unwrap()).unwrap();
    assert!(saved_profile(&private).unwrap());
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), distinct_path);
}

#[test]
fn prepare_profile_yaml_imports_and_reopens_legacy_scalar_provider_names() {
    let raw = "strict: true\nproxies: []\nproxy-providers: {42: {type: http, url: 'https://example.invalid/proxy', path: './cache/proxy.yaml'}}\nrule-providers: {TRUE: {type: inline, behavior: classical, payload: ['DOMAIN,upper.example.test']}, true: {type: inline, behavior: classical, payload: ['DOMAIN,lower.example.test']}, '<<': {type: inline, behavior: classical, payload: ['DOMAIN,literal.example.test']}}\nrules: ['RULE-SET,TRUE,DIRECT', 'RULE-SET,true,REJECT', 'RULE-SET,<<,DIRECT', 'MATCH,REJECT']\n";
    let prepared = import_and_reopen_legacy_profile(raw);
    assert_eq!(
        prepared["proxy-providers"]["42"]["path"],
        "providers/cache/proxy.yaml"
    );
    assert_eq!(
        prepared["rule-providers"]["TRUE"]["payload"][0],
        "DOMAIN,upper.example.test"
    );
    assert_eq!(
        prepared["rule-providers"]["true"]["payload"][0],
        "DOMAIN,lower.example.test"
    );
    assert_eq!(prepared["rules"][0], "RULE-SET,TRUE,DIRECT");
    assert_eq!(prepared["rules"][1], "RULE-SET,true,REJECT");
    assert_eq!(
        prepared["rule-providers"]["<<"]["payload"][0],
        "DOMAIN,literal.example.test"
    );

    let cache_path = |name: &str| {
        let source = format!(
            "proxy-providers: {{{name}: {{type: http, url: 'https://example.invalid/proxy'}}}}\n"
        );
        let runtime: Value =
            yaml_serde::from_str(&prepare_profile_yaml(&source, &Settings::default()).unwrap())
                .unwrap();
        runtime["proxy-providers"]
            .as_mapping()
            .unwrap()
            .values()
            .next()
            .unwrap()["path"]
            .clone()
    };
    for literal in ["0x2a", "+0007", "TRUE", "1.0", "1e999"] {
        assert_eq!(
            cache_path(literal),
            cache_path(&format!("'{literal}'")),
            "{literal}"
        );
    }
}

#[test]
fn prepare_profile_yaml_imports_and_reopens_legacy_scalar_module_names() {
    let raw = "proxies: []\nstrict: &flag TRUE\nprofile-modules: [{name: 42, rules: ['DOMAIN,module.example.test,DIRECT']}, {name: *flag, enabled: *flag}]\n";
    let prepared = import_and_reopen_legacy_profile(raw);
    assert_eq!(prepared["profile-modules"][0]["name"], "42");
    assert_eq!(
        prepared["profile-modules"][0]["rules"][0],
        "DOMAIN,module.example.test,DIRECT"
    );
    assert_eq!(prepared["profile-modules"][1]["name"], "TRUE");
    assert_eq!(prepared["profile-modules"][1]["enabled"], true);
}

#[test]
fn prepare_profile_yaml_preserves_scalar_names_through_aliases_and_merges() {
    let raw = "\
proxies: []
x-name: &name +007
x-providers: &providers
  ? *name
  : {type: http, url: 'https://example.invalid/nodes', path: nodes.yaml}
x-module: &module {name: *name, rules: ['DOMAIN,module.example.test,DIRECT']}
x-rules: &rule_providers
  TRUE: {type: inline, behavior: domain, payload: [upper.example.test]}
  true: {type: inline, behavior: domain, payload: [lower.example.test]}
proxy-providers: {<<: *providers}
rule-providers: {<<: *rule_providers}
profile-modules: [{<<: *module}]
proxy-groups: [{name: 0x2A, type: select, proxies: [DIRECT], use: [*name]}]
sub-rules: {0x1f: ['MATCH,DIRECT']}
rules: ['SUB-RULE,(NETWORK,TCP),0x1f', 'MATCH,0x2A']
";
    let prepared = import_and_reopen_legacy_profile(raw);
    assert_eq!(
        prepared["proxy-providers"]["+007"]["path"],
        "providers/nodes.yaml"
    );
    assert_eq!(prepared["profile-modules"][0]["name"], "+007");
    assert_eq!(prepared["proxy-groups"][0]["name"], "0x2A");
    assert_eq!(prepared["proxy-groups"][0]["use"][0], "+007");
    assert_eq!(prepared["sub-rules"]["0x1f"][0], "MATCH,DIRECT");
    assert_eq!(
        prepared["rule-providers"]["TRUE"]["payload"][0],
        "upper.example.test"
    );
    assert_eq!(
        prepared["rule-providers"]["true"]["payload"][0],
        "lower.example.test"
    );
    assert_eq!(prepared["rules"][1], "MATCH,0x2A");
}

#[test]
fn prepare_profile_yaml_preserves_scalar_http_cache_paths_on_import_and_reopen() {
    let raw = "\
strict: true
proxy-providers:
  nodes: {type: http, url: 'https://example.invalid/proxies', path: &path 0007}
rule-providers:
  rules: {type: http, behavior: domain, url: 'https://example.invalid/rules', path: 0008}
proxy-groups: [{name: selected, type: select, use: [nodes]}]
rules: ['RULE-SET,rules,selected', 'MATCH,DIRECT']
";
    let prepared = import_and_reopen_legacy_profile(raw);
    assert_eq!(
        prepared["proxy-providers"]["nodes"]["path"],
        "providers/0007"
    );
    assert_eq!(
        prepared["rule-providers"]["rules"]["path"],
        "providers/0008"
    );

    let duplicate = raw.replace("path: 0008", "path: *path");
    let error = prepare_profile_yaml(&duplicate, &Settings::default()).unwrap_err();
    assert!(error.to_string().contains("Provider cache paths collide"));
}

#[test]
fn prepare_profile_yaml_preserves_group_and_provider_filters_on_import_and_reopen() {
    let raw = "\
strict: true
proxy-providers:
  nodes:
    type: http
    url: 'https://example.invalid/proxies'
    path: nodes.yaml
    filter: &filter 00123
    exclude-filter: &exclude TrUe
proxy-groups:
  - {name: selected, type: select, use: [nodes], filter: *filter, exclude-filter: *exclude}
rules: ['MATCH,selected']
";
    let prepared = import_and_reopen_legacy_profile(raw);
    for filtered in [
        &prepared["proxy-providers"]["nodes"],
        &prepared["proxy-groups"][0],
    ] {
        assert_eq!(filtered["filter"], "00123");
        assert_eq!(filtered["exclude-filter"], "TrUe");
    }
}

#[test]
fn prepare_profile_yaml_preserves_ordinary_legacy_scalars_through_aliases() {
    let raw = "\u{feff}strict: true
proxies:
  - {name: 节点, type: http, server: 192.0.2.5, port: &port !!int '8080',
     username: &username TrUe, password: &password 000007, tls: &tls !!bool 'TRUE'}
  - name: node-b
    type: http
    server: 192.0.2.6
    port: *port
    username: *username
    password: *password
    tls: *tls
rules: ['MATCH,DIRECT']
"
    .replace('\n', "\r\n");
    let prepared = import_and_reopen_legacy_profile(&raw);
    for proxy in prepared["proxies"].as_sequence().unwrap() {
        assert_eq!(proxy["port"], 8080);
        assert_eq!(proxy["username"], "TrUe");
        assert_eq!(proxy["password"], "000007");
        assert_eq!(proxy["tls"], true);
    }
}

#[test]
fn prepare_profile_yaml_rejects_scalar_name_aliases_before_replacing_a_saved_profile() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    let chosen = root.path().join("selected.yaml");
    std::fs::write(&chosen, VALID).unwrap();
    import_file(&private, File::open(&chosen).unwrap()).unwrap();
    let saved = private.join("profiles/imported.yaml");

    for (bad, expected) in [
        (
            "proxy-providers: {42: {type: http, url: 'https://example.invalid/first', path: a.yaml}, '42': {type: http, url: 'https://example.invalid/second', path: b.yaml}}\n",
            "Duplicate provider name",
        ),
        (
            "proxies: []\nrule-providers: {TRUE: {type: inline, behavior: domain, payload: [first.example.test]}, 'TRUE': {type: inline, behavior: domain, payload: [second.example.test]}}\n",
            "duplicate mapping key",
        ),
        (
            "proxies: []\nprofile-modules: [{name: 1.0}, {name: '1.0'}]\n",
            "Duplicate profile module name",
        ),
    ] {
        std::fs::write(&chosen, bad).unwrap();
        let error = import_file(&private, File::open(&chosen).unwrap()).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), VALID);
        assert!(saved_profile(&private).unwrap());
    }
}

fn import_and_reopen_legacy_profile(raw: &str) -> Value {
    let root = tempfile::tempdir().unwrap();
    let old = root.path().join("old");
    std::fs::create_dir_all(old.join("profiles")).unwrap();
    let old_profile = old.join("profiles/imported.yaml");
    std::fs::write(&old_profile, raw).unwrap();
    assert!(saved_profile(&old).unwrap());
    assert_eq!(std::fs::read_to_string(&old_profile).unwrap(), raw);

    let fresh = root.path().join("fresh");
    import_file(&fresh, File::open(&old_profile).unwrap()).unwrap();
    assert!(saved_profile(&fresh).unwrap());
    assert_eq!(
        std::fs::read_to_string(fresh.join("profiles/imported.yaml")).unwrap(),
        raw
    );

    let prepared = prepare_profile_yaml(raw, &Settings::default()).unwrap();
    serde_saphyr::from_str_with_options(&prepared, serde_saphyr::options! { strict_booleans: true })
        .unwrap()
}
