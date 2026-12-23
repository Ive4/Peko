use crate::application_rules::{RouteMode, Target, TargetKind, targets};
use crate::config::{Settings, Store, parse_profile, runtime_config};
use crate::desktop_application_rules::{
    APP_CUSTOM_RULE_KINDS, APP_CUSTOM_RULE_LIMIT, AppCustomRule, Ingress, MatchMode, Rule,
    parent_directory, referenced_secondary_profiles, runtime, runtime_for_ingress, validate,
};
use std::sync::Arc;
use yaml_serde::Mapping;

const PROFILE: &str = "91cd9582-5bc7-493e-b426-5261e1d57ffc";
const IMAGE: &str = r"C:\Apps\应用, Suite (test)\browser.exe";
const RULES: &str = "local-application-rules";
const SOURCE: &str = r#"
proxies:
  - {name: Original, type: socks5, server: first.example, port: 1080, udp: true}
proxy-groups:
  - {name: ' Group, As Saved ', type: select, proxies: [Original]}
rules: ['DOMAIN,example.test,Original', 'MATCH,DIRECT']
find-process-mode: always
"#;

fn binding(kind: TargetKind) -> Rule {
    Rule::exact(
        IMAGE,
        Target {
            kind,
            ..Default::default()
        },
        true,
    )
}

fn settings(rule: Rule) -> Settings {
    let mut settings = Settings::default();
    settings
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![rule]));
    settings
}

fn compile(source: &str, settings: &Settings, tun: bool) -> Mapping {
    let payload = runtime_config(source, settings).unwrap();
    parse_profile(&runtime(source, &payload, settings, PROFILE, tun).unwrap()).unwrap()
}

fn route(config: &Mapping) -> &str {
    config[RULES][0].as_str().unwrap()
}

#[test]
fn exact_path_rule_is_tun_only() {
    let settings = settings(binding(TargetKind::Direct));
    let original = parse_profile(SOURCE).unwrap();
    let compiled = compile(SOURCE, &settings, true);
    assert_eq!(compiled["rules"], original["rules"]);
    assert_eq!(compiled["find-process-mode"].as_str(), Some("off"));
    let pattern = route(&compiled)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    assert!(!pattern.contains(','));
    let regex = regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    assert!(regex.is_match(IMAGE));
    for other in [
        r"C:\Other\browser.exe",
        r"C:\Apps\应用, Suite (test)\browser.exe\child",
        r"C:\Apps\应用, Suite (test)\Browser.exe",
    ] {
        assert!(!regex.is_match(other), "{other}");
    }
    assert!(!compile(SOURCE, &settings, false).contains_key(RULES));
    let old: Settings = serde_json::from_str(r#"{"application_rules":{}}"#).unwrap();
    assert!(old.desktop_application_rules.is_empty());
    assert!(!compile(SOURCE, &old, true).contains_key(RULES));
    let mut empty = settings.clone();
    empty
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![]));
    assert!(!compile(SOURCE, &empty, true).contains_key(RULES));
    for mode in ["global", "direct"] {
        let settings = Settings {
            run_mode: mode.into(),
            ..settings.clone()
        };
        assert!(!compile(SOURCE, &settings, true).contains_key(RULES));
    }
    let payload = runtime_config(SOURCE, &settings).unwrap();
    let mut protected = settings;
    protected.claude_protection = Some(Arc::new(crate::protection::Protection::new(
        PROFILE.into(),
        "Original".into(),
        crate::protection::Previous {
            mode: "rule".into(),
            proxy_mode: crate::model::ProxyMode::Tun,
            selectors: Default::default(),
        },
    )));
    assert_eq!(
        runtime(SOURCE, &payload, &protected, PROFILE, true).unwrap(),
        payload
    );
}

#[test]
fn trusted_capture_uses_managed_ingress_and_preserves_subscription_policy() {
    let mut settings = settings(binding(TargetKind::Direct));
    settings.udp = false;
    let ordinary = runtime_config(SOURCE, &settings).unwrap();
    let ordinary = ordinary.replace("find-process-mode: off", "find-process-mode: always");
    let compiled = super::runtime_for_ingress(
        SOURCE,
        &ordinary,
        &settings,
        PROFILE,
        super::Ingress::ManagedApplication,
    )
    .unwrap();
    let compiled = parse_profile(&compiled).unwrap();
    let base = parse_profile(&ordinary).unwrap();
    let tun = compile(SOURCE, &settings, true);
    for (managed, tun) in compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .zip(tun[RULES].as_sequence().unwrap())
    {
        let tun = tun.as_str().unwrap();
        assert!(tun.contains("(IN-TYPE,TUN)"));
        assert_eq!(
            managed.as_str().unwrap(),
            tun.replace("(IN-TYPE,TUN)", "(IN-TYPE,MANAGED-APPLICATION)")
        );
    }
    assert_eq!(compiled[RULES].as_sequence().unwrap().len(), 2);
    assert_eq!(compiled["rules"], base["rules"]);
    assert_eq!(compiled["find-process-mode"].as_str(), Some("always"));
    assert_eq!(compiled["find-process-mode"], base["find-process-mode"]);
    assert!(!base.contains_key(RULES));
}

#[test]
fn outbound_follows_target_identity() {
    let targets = targets(SOURCE).unwrap();
    let node = targets
        .iter()
        .find(|target| target.kind == TargetKind::Node)
        .unwrap();
    let group = targets
        .iter()
        .find(|target| target.kind == TargetKind::Group)
        .unwrap();
    let mut rule = binding(TargetKind::Node);
    rule.route_mode = RouteMode::ForceOutbound;
    rule.target.name = node.name.clone();
    assert!(validate(&[rule.clone()]).is_err());
    rule.target = node.clone();
    assert!(validate(&[rule.clone(), binding(TargetKind::Direct)]).is_err());

    let mut saved = settings(rule.clone());
    let matched = compile(SOURCE, &saved, true);
    assert!(route(&matched).ends_with(",Original"));
    assert_eq!(matched["proxies"][0]["name"].as_str(), Some("Original"));
    assert_eq!(
        matched["proxy-groups"][0]["name"].as_str(),
        Some(group.name.as_str())
    );

    let changed = SOURCE.replace("first.example", "second.example");
    let mut persisted = serde_json::to_value(&rule).unwrap();
    persisted.as_object_mut().unwrap().remove("reject_missing");
    let defaulted: Rule = serde_json::from_value(persisted).unwrap();
    assert!(route(&compile(&changed, &settings(defaulted), true)).ends_with(",REJECT"));
    let ambiguous = SOURCE.replace(
        "proxy-groups:",
        "  - {name: Original, type: socks5, server: second.example, port: 1080}\nproxy-groups:",
    );
    for source in [&changed, &ambiguous] {
        assert!(route(&compile(source, &saved, true)).ends_with(",REJECT"));
    }
    rule.reject_missing = false;
    assert!(!compile(&changed, &settings(rule.clone()), true).contains_key(RULES));
    let replaced_payload = runtime_config(&changed, &saved).unwrap();
    let compiled = runtime(SOURCE, &replaced_payload, &saved, PROFILE, true).unwrap();
    assert!(route(&parse_profile(&compiled).unwrap()).ends_with(",REJECT"));

    saved.udp = false;
    let capped = compile(SOURCE, &saved, true);
    assert!(route(&capped).ends_with(",(NETWORK,UDP)),REJECT"));
    assert!(capped[RULES][1].as_str().unwrap().ends_with(",Original"));
    assert_eq!(capped[RULES].as_sequence().unwrap().len(), 3);
    assert_eq!(capped["proxy-groups"].as_sequence().unwrap().len(), 1);

    rule.target = group.clone();
    let selected = compile(SOURCE, &settings(rule), true);
    let selector = &selected["proxy-groups"][1];
    assert_eq!(
        selected["proxy-groups"][0]["name"].as_str(),
        Some(group.name.as_str())
    );
    assert_eq!(selector["proxies"][0].as_str(), Some(group.name.as_str()));
    assert!(route(&selected).ends_with(selector["name"].as_str().unwrap()));
}

#[test]
fn desktop_application_rules_catalog_offers_only_valid_target_names() {
    let oversized = "界".repeat(171);
    let source = format!(
        "proxies:\n  - {{name: 'Usable node', type: socks5, server: first.example, port: 1080}}\n\
         proxy-groups:\n  - {{name: \"Control\\tnamed\", type: select, proxies: [DIRECT]}}\n  - {{name: '{oversized}', type: select, proxies: [DIRECT]}}\n"
    );
    let desktop = super::targets(&source).unwrap();
    let names: Vec<_> = desktop
        .iter()
        .filter(|target| !target.name.is_empty())
        .map(|target| target.name.as_str())
        .collect();
    assert_eq!(names, ["Usable node"]);
    assert!(
        targets(&source)
            .unwrap()
            .iter()
            .any(|target| target.name == oversized)
    );
}

#[test]
fn merged_outbound_names_cannot_rebind_or_shadow_desktop_targets() {
    let node = targets(SOURCE)
        .unwrap()
        .into_iter()
        .find(|target| target.kind == TargetKind::Node)
        .unwrap();
    let saved = settings(Rule {
        target: node,
        route_mode: RouteMode::ForceOutbound,
        ..binding(TargetKind::Node)
    });
    for name in [
        "<<: {name: Original}",
        "<<: [{type: socks5}, {<<: {name: Original}}]",
        "!str name: Original",
    ] {
        let duplicate = SOURCE.replace(
            "proxy-groups:",
            &format!(
                "  - {{{name}, type: socks5, server: second.example, port: 1080}}\nproxy-groups:"
            ),
        );
        let compiled = compile(&duplicate, &saved, true);
        assert!(route(&compiled).ends_with(",REJECT"), "{name}");
        let payload = runtime_config(&duplicate, &saved).unwrap();
        let compiled = runtime(SOURCE, &payload, &saved, PROFILE, true).unwrap();
        assert!(
            route(&parse_profile(&compiled).unwrap()).ends_with(",REJECT"),
            "{name}"
        );
    }
    let literal = SOURCE.replace(
        "proxy-groups:",
        "  - {!str <<: {name: Original}, type: socks5, server: second.example, port: 1080}\nproxy-groups:",
    );
    assert!(route(&compile(&literal, &saved, true)).ends_with(",Original"));
}

#[test]
fn declared_global_routes_without_an_extra_hop() {
    for group_type in ["select", "unsupported-fixture"] {
        let source = SOURCE
            .replace(" Group, As Saved ", "GLOBAL")
            .replace("type: select", &format!("type: {group_type}"));
        let target = targets(&source)
            .unwrap()
            .into_iter()
            .find(|target| target.kind == TargetKind::Group)
            .unwrap();
        for reject_missing in [true, false] {
            let saved = settings(Rule {
                target: target.clone(),
                reject_missing,
                route_mode: RouteMode::ForceOutbound,
                ..binding(TargetKind::Group)
            });
            let compiled = compile(&source, &saved, true);
            let (condition, outbound) = route(&compiled).rsplit_once(',').unwrap();
            assert_eq!(outbound, "GLOBAL");
            let ordinary = parse_profile(&runtime_config(&source, &saved).unwrap()).unwrap();
            assert_eq!(compiled["proxy-groups"], ordinary["proxy-groups"]);
            let routes = compiled[RULES].as_sequence().unwrap();
            if reject_missing {
                assert_eq!(routes[1].as_str().unwrap(), format!("{condition},REJECT"));
            } else {
                assert_eq!(routes.len(), 1);
            }
        }
    }
}

#[test]
fn leniently_dropped_group_respects_missing_policy_for_direct_names_and_selectors() {
    for name in ["Ordinary", " Group, As Saved "] {
        let source = SOURCE
            .replace(" Group, As Saved ", name)
            .replace("type: select", "type: unsupported-fixture");
        let target = targets(&source)
            .unwrap()
            .into_iter()
            .find(|target| target.kind == TargetKind::Group)
            .unwrap();
        let mut rule = Rule {
            target,
            route_mode: RouteMode::ForceOutbound,
            ..binding(TargetKind::Group)
        };
        let rejected = compile(&source, &settings(rule.clone()), true);
        let first = route(&rejected);
        let (condition, outbound) = first.rsplit_once(',').unwrap();
        assert_eq!(
            rejected[RULES][1].as_str().unwrap(),
            format!("{condition},REJECT")
        );
        rule.reject_missing = false;
        let mut follow = settings(rule);
        let followed = compile(&source, &follow, true);
        assert_eq!(followed[RULES].as_sequence().unwrap().len(), 1);
        assert_eq!(route(&followed), first);
        assert_eq!(followed["rules"], rejected["rules"]);
        if outbound != name {
            // When the only named member is dropped, Meow drops the selector
            // too. A second member would turn the missing alias into a live target.
            let selector = &followed["proxy-groups"][1];
            assert_eq!(selector["name"].as_str(), Some(outbound));
            assert_eq!(selector["proxies"], yaml_serde::to_value([name]).unwrap());
        }
        follow.udp = false;
        let capped = compile(&source, &follow, true);
        assert_eq!(
            route(&capped),
            format!(
                "{},(NETWORK,UDP)),REJECT",
                condition.strip_suffix(')').unwrap()
            )
        );
        assert_eq!(capped[RULES][1].as_str(), Some(first));
        assert_eq!(capped[RULES].as_sequence().unwrap().len(), 2);
        assert!(
            !compile("proxies: []\nrules: ['MATCH,DIRECT']", &follow, true).contains_key(RULES)
        );
    }
}

#[test]
fn internal_selectors_preserve_exact_names_and_avoid_subscription_outbounds() {
    for name in ["Group,With,Commas", " GroupWithPadding "] {
        let source = SOURCE.replace(" Group, As Saved ", name);
        let target = targets(&source)
            .unwrap()
            .into_iter()
            .find(|target| target.kind == TargetKind::Group)
            .unwrap();
        let saved = settings(Rule {
            target,
            route_mode: RouteMode::ForceOutbound,
            ..binding(TargetKind::Group)
        });
        let first = compile(&source, &saved, true);
        let alias = first["proxy-groups"][1]["name"].as_str().unwrap();
        let inherited_group =
            source.replace("proxy-groups:\n  -", "<<: !map\n  proxy-groups:\n    -");
        for input in [
            source.replace("proxy-groups:", &format!("  - {{name: {alias}, type: socks5, server: example.test, port: 1080}}\nproxy-groups:")),
            source.replace("proxy-groups:", &format!("  - {{<<: {{name: {alias}}}, type: socks5, server: example.test, port: 1080}}\nproxy-groups:")),
            inherited_group.replace("<<: !map", &format!("  - {{<<: {{name: {alias}}}, type: socks5, server: example.test, port: 1080}}\n<<: !map")),
        ] {
            let compiled = compile(&input, &saved, true);
            let selector = &compiled["proxy-groups"][1];
            let safe_alias = selector["name"].as_str().unwrap();
            assert_ne!(safe_alias, alias);
            assert_eq!(compiled["proxy-groups"][0]["name"].as_str(), Some(name));
            assert_eq!(selector["proxies"][0].as_str(), Some(name));
            assert!(route(&compiled).ends_with(safe_alias));
        }
    }
}

#[test]
fn tagged_root_and_merge_keys_cannot_supply_the_local_route_table() {
    let settings = Settings::default();
    for injected in [
        format!("!str {RULES}: ['MATCH,REJECT']"),
        format!("!!merge <<: {{!str {RULES}: ['MATCH,REJECT'], x-merge: keep-value}}"),
        format!("<<: !map {{{RULES}: ['MATCH,REJECT'], x-merge: keep-value}}"),
        format!(
            "<<: !seq [!map {{<<: !map {{!str {RULES}: ['MATCH,REJECT'], x-merge: keep-value}}}}]"
        ),
    ] {
        let source = format!("{SOURCE}\n!str x-fixture: !str left-alone\n{injected}\n");
        for config in [
            runtime_config(&source, &settings).unwrap(),
            runtime(&source, &source, &settings, PROFILE, false).unwrap(),
        ] {
            assert!(!config.contains(RULES), "{injected}");
            assert!(config.contains("left-alone"), "{injected}");
            if injected.contains("keep-value") {
                assert!(config.contains("keep-value"), "{injected}");
            }
        }
    }
    let literal = format!("{SOURCE}\n!str <<: {{{RULES}: ['MATCH,REJECT']}}\n");
    for config in [
        runtime_config(&literal, &settings).unwrap(),
        runtime(&literal, &literal, &settings, PROFILE, false).unwrap(),
    ] {
        let literal_key = parse_profile(&config).unwrap();
        let (key, value) = literal_key
            .iter()
            .find(|(key, _)| key.as_str() == Some("<<"))
            .unwrap();
        assert!(matches!(key, yaml_serde::Value::Tagged(tag) if tag.tag == "str"));
        assert_eq!(value[RULES][0].as_str(), Some("MATCH,REJECT"));
    }
}

#[test]
fn subscription_cannot_supply_the_local_route_table() {
    let settings = Settings::default();
    for untrusted in [
        format!("{SOURCE}\n{RULES}: ['MATCH,REJECT']\n"),
        format!("{SOURCE}\n<<: {{{RULES}: ['MATCH,REJECT']}}\n"),
        format!("{SOURCE}\n<<: [{{{RULES}: ['MATCH,REJECT']}}, {{{RULES}: ['MATCH,DIRECT']}}]\n"),
        format!("{SOURCE}\n<<: [{{<<: {{{RULES}: ['MATCH,REJECT']}}}}, {{ipv4: true}}]\n"),
    ] {
        for config in [
            runtime_config(&untrusted, &settings).unwrap(),
            runtime(&untrusted, &untrusted, &settings, PROFILE, false).unwrap(),
        ] {
            let mut expanded = yaml_serde::Value::Mapping(parse_profile(&config).unwrap());
            expanded.apply_merge().unwrap();
            assert!(expanded.get(RULES).is_none());
        }
    }
    assert!(
        crate::config::overrides::GlobalOverride::parse("local-application-rules: []").is_err()
    );
}

#[test]
fn desktop_paths_round_trip_by_profile_through_settings_store() {
    let folder = tempfile::tempdir().unwrap();
    let store = Store::at(folder.path().to_path_buf()).unwrap();
    let rule = binding(TargetKind::Reject);
    let saved = settings(rule.clone());
    store.save_settings(&saved).unwrap();
    let reloaded = store.read_settings().unwrap();
    assert_eq!(
        reloaded.desktop_application_rules[PROFILE].as_slice(),
        &[rule]
    );
    let payload = runtime_config(SOURCE, &reloaded).unwrap();
    let another_profile = "3beea799-7d3f-45a9-889b-9f64bcd738d0";
    assert_eq!(
        runtime(SOURCE, &payload, &reloaded, another_profile, true).unwrap(),
        payload
    );
    let mut invalid = saved;
    invalid
        .desktop_application_rules
        .insert("bad-id".into(), Arc::new(vec![]));
    assert!(store.save_settings(&invalid).is_err());
    assert_eq!(store.read_settings().unwrap(), reloaded);
}

#[test]
fn desktop_document_catalog_matches_the_compilers_named_outbounds() {
    let raw = r#"
proxies:
  - {name: Ambiguous, type: direct}
  - {name: DIRECT, type: direct}
  - {name: Leaf, type: direct}
inherited: &groups
  proxy-groups:
    - {name: ' Group, One ', type: select, proxies: [Leaf]}
    - {name: Ambiguous, type: select, proxies: [Leaf]}
<<: *groups
"#;
    let catalog = super::targets(raw).unwrap();
    let names: Vec<_> = catalog
        .iter()
        .filter(|t| !t.name.is_empty())
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(names, [" Group, One ", "Leaf"]);
    assert_eq!(
        catalog
            .iter()
            .find(|t| t.name == "Leaf")
            .unwrap()
            .fingerprint
            .len(),
        64
    );
}

#[test]
fn directory_image_and_process_name_modes_compile_for_versioned_paths_and_both_ingresses() {
    let dir_rule = Rule {
        image_path: r"C:\Tools\Codex, Suite (dev)\app-1.2.3\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\Codex, Suite (dev)".into()),
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    validate(std::slice::from_ref(&dir_rule)).unwrap();
    let dir_settings = settings(dir_rule.clone());
    let dir_compiled = compile(SOURCE, &dir_settings, true);
    let dir_pattern = route(&dir_compiled)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    assert!(!dir_pattern.contains(','));
    let dir_regex = regex::RegexBuilder::new(dir_pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    for matched in [
        r"C:\Tools\Codex, Suite (dev)\codex.exe",
        r"C:\Tools\Codex, Suite (dev)\app-1.2.4\codex.exe",
        r"C:\Tools\Codex, Suite (dev)\v2\bin\Codex.exe",
        r"c:\tools\codex, suite (dev)\app-2.0.0\CODEX.EXE",
    ] {
        assert!(dir_regex.is_match(matched), "expected match: {matched}");
    }
    for unmatched in [
        r"C:\Tools\Codex, Suite (dev)2\codex.exe",
        r"C:\Tools\Codex, Suite (dev)\app-1.2.4\mycodex.exe",
        r"C:\Tools\Codex, Suite (dev)\app-1.2.4\codex.exe\child",
        r"D:\Other\codex.exe",
    ] {
        assert!(
            !dir_regex.is_match(unmatched),
            "unexpected match: {unmatched}"
        );
    }

    // POSIX directory matching stays case-sensitive and respects directory boundaries.
    let posix_rule = Rule {
        image_path: "/opt/codex,dev/v1/codex".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some("/opt/codex,dev".into()),
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    validate(std::slice::from_ref(&posix_rule)).unwrap();
    let posix_compiled = compile(SOURCE, &settings(posix_rule), true);
    let posix_pattern = route(&posix_compiled)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),REJECT")
        .unwrap();
    assert!(!posix_pattern.contains(','));
    let posix_regex = regex::RegexBuilder::new(posix_pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    assert!(posix_regex.is_match("/opt/codex,dev/codex"));
    assert!(posix_regex.is_match("/opt/codex,dev/v2/bin/codex"));
    assert!(!posix_regex.is_match("/opt/codex,dev/v2/Codex"));
    assert!(!posix_regex.is_match("/opt/codex,dev2/codex"));

    // ProcessName matches any path with the same executable basename across both ingresses.
    let name_rule = Rule {
        image_path: r"C:\Tools\Codex\app-1.2.3\codex,cli.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    validate(std::slice::from_ref(&name_rule)).unwrap();
    let name_settings = settings(name_rule);
    let payload = runtime_config(SOURCE, &name_settings).unwrap();
    let managed = parse_profile(
        &runtime_for_ingress(
            SOURCE,
            &payload,
            &name_settings,
            PROFILE,
            Ingress::ManagedApplication,
        )
        .unwrap(),
    )
    .unwrap();
    let name_pattern = route(&managed)
        .strip_prefix("AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    assert!(!name_pattern.contains(','));
    let name_regex = regex::RegexBuilder::new(name_pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    for matched in [
        r"C:\Tools\Codex\app-1.2.4\codex,cli.exe",
        r"D:\Portable\CODEX,CLI.EXE",
        "/usr/local/bin/codex,cli.exe",
        "codex,cli.exe",
    ] {
        assert!(name_regex.is_match(matched), "expected match: {matched}");
    }
    for unmatched in [
        r"C:\Tools\mycodex,cli.exe",
        r"C:\Tools\codex,cli.exe\helper.exe",
        r"C:\Tools\codex,cli.exe.bak",
    ] {
        assert!(
            !name_regex.is_match(unmatched),
            "unexpected match: {unmatched}"
        );
    }
}

#[test]
fn matching_modes_order_by_specificity_and_honor_narrower_follow_override() {
    let broad_name = Rule {
        image_path: r"C:\Tools\codex\v1\codex.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let shallow_dir = Rule {
        image_path: r"C:\Tools\codex\v2\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\codex".into()),
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let deep_dir = Rule {
        image_path: r"C:\Tools\codex\canary\v3\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\codex\canary".into()),
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let exact_follow = Rule::exact(
        r"C:\Tools\codex\canary\pinned\codex.exe",
        Target {
            kind: TargetKind::Follow,
            ..Default::default()
        },
        true,
    );
    let rules = vec![broad_name, shallow_dir, deep_dir, exact_follow];
    validate(&rules).unwrap();

    let mut config_settings = Settings {
        udp: false,
        ..Default::default()
    };
    config_settings
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(rules));
    let compiled = compile(SOURCE, &config_settings, true);
    let emitted: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    // 1. ExactPath -> Follow emits PASS (without UDP reject) because broader active rules exist.
    assert!(emitted[0].contains(r"canary\\pinned\\codex\.exe") && emitted[0].ends_with(",PASS"));
    // 2. Deeper DirectoryImage (canary) precedes shallower DirectoryImage (codex).
    assert!(emitted[1].contains(r"codex\\canary\\(?:") && emitted[1].ends_with(",REJECT"));
    // 3. Shallower DirectoryImage (codex, Direct with udp=false -> UDP reject + Direct).
    assert!(
        emitted[2].contains(r"Tools\\codex\\(?:") && emitted[2].ends_with(",(NETWORK,UDP)),REJECT")
    );
    assert!(emitted[3].contains(r"Tools\\codex\\(?:") && emitted[3].ends_with(",DIRECT"));
    // 4. Catch-all ProcessName comes last.
    assert!(emitted[4].contains(r"(?:.*[/\\])?codex\.exe") && emitted[4].ends_with(",REJECT"));
    assert_eq!(emitted.len(), 5);
}

#[test]
fn match_mode_validation_parent_directory_and_legacy_json_compatibility() {
    // Legacy JSON without match_mode / match_directory deserializes cleanly to ExactPath,
    // and ExactPath serializes without emitting extra fields.
    let legacy_json = serde_json::json!({
        "image_path": IMAGE,
        "target": { "kind": "direct" }
    });
    let restored: Rule = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(restored.match_mode, MatchMode::ExactPath);
    assert_eq!(restored.match_directory, None);
    let serialized = serde_json::to_value(&restored).unwrap();
    assert!(serialized.get("match_mode").is_none());
    assert!(serialized.get("match_directory").is_none());

    // parent_directory steps up and stops before filesystem / share roots.
    assert_eq!(
        parent_directory(r"C:\Tools\codex\app-1.2.3\codex.exe").as_deref(),
        Some(r"C:\Tools\codex\app-1.2.3")
    );
    assert_eq!(
        parent_directory(r"C:\Tools\codex\app-1.2.3").as_deref(),
        Some(r"C:\Tools\codex")
    );
    assert_eq!(parent_directory(r"C:\Tools"), None);
    assert_eq!(parent_directory(r"C:\codex.exe"), None);
    assert_eq!(
        parent_directory("/opt/codex/v1/codex").as_deref(),
        Some("/opt/codex/v1")
    );
    assert_eq!(parent_directory("/opt"), None);
    assert_eq!(
        parent_directory(r"\\server\share\apps\codex.exe").as_deref(),
        Some(r"\\server\share\apps")
    );
    assert_eq!(parent_directory(r"\\server\share\apps"), None);

    // Reject invalid combinations and duplicate matchers across distinct image paths.
    let mut bad_exact_with_dir = binding(TargetKind::Direct);
    bad_exact_with_dir.match_directory = Some(r"C:\Apps".into());
    assert!(validate(&[bad_exact_with_dir]).is_err());

    let missing_dir = Rule {
        image_path: r"C:\Tools\codex\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    assert!(validate(&[missing_dir]).is_err());

    for bad_dir in ["/", r"C:\", r"C:\Tools\", r"\\server\share", r"C:\Tools\.."] {
        let rule = Rule {
            image_path: r"C:\Tools\codex\codex.exe".into(),
            match_mode: MatchMode::DirectoryImage,
            match_directory: Some(bad_dir.into()),
            target: Target::default(),
            reject_missing: true,
            group: None,
            route_mode: RouteMode::default(),
            custom_rules: Vec::new(),
        };
        assert!(
            validate(&[rule]).is_err(),
            "expected error for dir {bad_dir}"
        );
    }

    let dup_name_a = Rule {
        image_path: r"C:\Tools\v1\codex.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let dup_name_b = Rule {
        image_path: r"D:\Tools\v2\CODEX.EXE".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    assert!(validate(&[dup_name_a, dup_name_b]).is_err());

    let dup_dir_a = Rule {
        image_path: r"C:\Tools\codex\v1\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\codex".into()),
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let dup_dir_b = Rule {
        image_path: r"C:\Tools\codex\v2\Codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"c:\tools\codex".into()),
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    assert!(validate(&[dup_dir_a, dup_dir_b]).is_err());
}

#[test]
fn default_outbound_and_explicit_follow_pass() {
    use crate::desktop_application_rules::{DefaultOutbound, Ingress, runtime_for_ingress};

    let raw = "proxies:\n  - {name: Leaf, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [Leaf, DIRECT]}\nrules:\n  - MATCH,Proxy\n";
    let mut settings = Settings {
        udp: false,
        ..Settings::default()
    };
    settings.desktop_application_rules.insert(
        PROFILE.into(),
        std::sync::Arc::new(vec![Rule::exact(
            r"C:\Apps\follow.exe",
            Target::default(),
            true,
        )]),
    );
    settings.desktop_application_default_outbound.insert(
        PROFILE.into(),
        DefaultOutbound {
            target: Target {
                kind: TargetKind::Group,
                name: "Proxy".into(),
                ..Default::default()
            },
            reject_missing: true,
            route_mode: RouteMode::ForceOutbound,
        },
    );

    let payload = crate::config::runtime_config(raw, &settings).unwrap();
    let compiled = runtime_for_ingress(raw, &payload, &settings, PROFILE, Ingress::Tun).unwrap();
    let doc: yaml_serde::Value = yaml_serde::from_str(&compiled).unwrap();
    let routes: Vec<&str> = doc["local-application-rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(routes.len(), 4);
    assert!(routes[0].contains("follow\\.exe") && routes[0].ends_with(",PASS"));
    assert_eq!(routes[1], "AND,((IN-TYPE,TUN),(NETWORK,UDP)),REJECT");
    assert_eq!(routes[2], "IN-TYPE,TUN,Proxy");
    assert_eq!(routes[3], "IN-TYPE,TUN,REJECT");
}

#[test]
fn custom_load_balance_group_target_validates_and_compiles() {
    use crate::config::load_balance_groups::{CrossSubLoadBalanceGroup, LbStrategy};
    use crate::desktop_application_rules::{Ingress, runtime_for_ingress, targets_with_context};

    let raw = "proxies:\n  - {name: Leaf, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [Leaf]}\n  - {name: MyLB, type: load-balance, proxies: [Leaf]}\nrules:\n  - MATCH,Proxy\n";
    let lb_group = CrossSubLoadBalanceGroup {
        name: "MyLB".into(),
        sources: vec![PROFILE.into()],
        strategy: LbStrategy::RoundRobin,
        ..Default::default()
    };
    let catalog = targets_with_context(raw, std::slice::from_ref(&lb_group), &[]).unwrap();
    let lb_target = catalog
        .iter()
        .find(|t| t.kind == TargetKind::LoadBalanceGroup && t.name == "MyLB")
        .cloned()
        .expect("custom LB group must appear in target catalog");

    let mut settings = Settings::default();
    settings
        .load_balance_groups
        .insert(PROFILE.into(), vec![lb_group]);
    settings.desktop_application_rules.insert(
        PROFILE.into(),
        std::sync::Arc::new(vec![Rule {
            route_mode: RouteMode::ForceOutbound,
            ..Rule::exact(r"C:\Apps\lb.exe", lb_target.clone(), true)
        }]),
    );
    let payload = crate::config::runtime_config(raw, &settings).unwrap();
    let compiled = runtime_for_ingress(raw, &payload, &settings, PROFILE, Ingress::Tun).unwrap();
    let doc: yaml_serde::Value = yaml_serde::from_str(&compiled).unwrap();
    let routes: Vec<&str> = doc["local-application-rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(routes[0].ends_with(",MyLB"));
    assert!(routes[1].ends_with(",REJECT"));

    // Missing LB group fails closed when reject_missing=true and skips when false.
    let missing_lb = Target {
        kind: TargetKind::LoadBalanceGroup,
        name: "GoneLB".into(),
        ..Default::default()
    };
    settings.desktop_application_rules.insert(
        PROFILE.into(),
        std::sync::Arc::new(vec![
            Rule::exact(r"C:\Apps\closed.exe", missing_lb.clone(), true),
            Rule::exact(r"C:\Apps\open.exe", missing_lb, false),
        ]),
    );
    let compiled_missing =
        runtime_for_ingress(raw, &payload, &settings, PROFILE, Ingress::Tun).unwrap();
    let doc_missing: yaml_serde::Value = yaml_serde::from_str(&compiled_missing).unwrap();
    let missing_routes: Vec<&str> = doc_missing["local-application-rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(missing_routes.len(), 1);
    assert!(missing_routes[0].contains("closed\\.exe") && missing_routes[0].ends_with(",REJECT"));
}

#[test]
fn multi_subscription_namespace_synthesis_and_fail_closed() {
    use crate::config::multi_subscription::SecondaryProfile;
    use crate::desktop_application_rules::{
        DefaultOutbound, Ingress, runtime_for_ingress_with_context, targets_with_context,
    };

    const SUB_B: &str = "22345678-1234-4234-8234-123456789abc";
    const SUB_MISSING: &str = "32345678-1234-4234-8234-123456789abc";

    let primary = r#"
dns:
  enable: true
  nameserver-policy:
    "shared.example": "1.1.1.1"
proxies:
  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}
proxy-groups:
  - {name: Proxy, type: select, proxies: [Leaf, DIRECT]}
rules:
  - MATCH,Proxy
"#;
    let secondary = r#"
dns:
  nameserver-policy:
    "shared.example": "8.8.8.8"
    "corp.internal": "10.0.0.53"
proxies:
  - {name: Relay, type: socks5, server: 10.0.0.2, port: 1080}
  - {name: Leaf, type: socks5, server: 10.0.0.3, port: 1081, dialer-proxy: Relay}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [Leaf], url: "http://example.com", interval: 300}
  - {name: Proxy, type: select, proxies: [Auto, DIRECT, REJECT], use: [SubProv]}
proxy-providers:
  SubProv:
    type: file
    path: ./sub.yaml
rule-providers:
  ads:
    type: file
    behavior: domain
    path: ./ads.yaml
sub-rules:
  inner:
    - DOMAIN,inner.example,Proxy
rules:
  - RULE-SET,ads,REJECT
  - SUB-RULE,(AND,((RULE-SET,ads),(NETWORK,TCP))),inner
  - DOMAIN-SUFFIX,corp.internal,Proxy
  - MATCH,DIRECT
"#;
    let sec = SecondaryProfile {
        id: SUB_B,
        name: "Work Sub",
        raw: secondary,
    };

    let catalog = targets_with_context(primary, &[], &[sec]).unwrap();
    let profile_target = catalog
        .iter()
        .find(|t| t.kind == TargetKind::Profile && t.profile_id == SUB_B)
        .cloned()
        .expect("secondary profile entry must be selectable");
    let sec_node = catalog
        .iter()
        .find(|t| t.kind == TargetKind::Node && t.profile_id == SUB_B && t.name == "Leaf")
        .cloned()
        .expect("secondary node must be selectable with fingerprint");
    assert!(!sec_node.fingerprint.is_empty());

    // Zero overhead when no rule references secondary profile.
    let mut plain_settings = Settings::default();
    plain_settings.desktop_application_rules.insert(
        PROFILE.into(),
        std::sync::Arc::new(vec![Rule::exact(
            r"C:\Apps\direct.exe",
            Target {
                kind: TargetKind::Direct,
                ..Default::default()
            },
            true,
        )]),
    );
    let plain_payload = crate::config::runtime_config(primary, &plain_settings).unwrap();
    let plain_compiled = runtime_for_ingress_with_context(
        primary,
        &plain_payload,
        &plain_settings,
        PROFILE,
        Ingress::Tun,
        &[sec],
    )
    .unwrap();
    assert!(!plain_compiled.contains("peko-sub-"));

    // Multi-subscription synthesis: Profile + secondary Node + missing secondary fail-closed.
    let mut settings = Settings::default();
    settings.desktop_application_rules.insert(
        PROFILE.into(),
        std::sync::Arc::new(vec![
            Rule::exact(r"C:\Apps\work.exe", profile_target.clone(), true),
            Rule {
                route_mode: RouteMode::ForceOutbound,
                ..Rule::exact(r"C:\Apps\node.exe", sec_node.clone(), true)
            },
            Rule::exact(
                r"C:\Apps\missing.exe",
                Target {
                    kind: TargetKind::Profile,
                    profile_id: SUB_MISSING.into(),
                    ..Default::default()
                },
                true,
            ),
        ]),
    );
    settings.desktop_application_default_outbound.insert(
        PROFILE.into(),
        DefaultOutbound {
            target: profile_target,
            reject_missing: true,
            ..Default::default()
        },
    );
    let payload = crate::config::runtime_config(primary, &settings).unwrap();
    let compiled = runtime_for_ingress_with_context(
        primary,
        &payload,
        &settings,
        PROFILE,
        Ingress::Tun,
        &[sec],
    )
    .unwrap();
    let doc: yaml_serde::Value = yaml_serde::from_str(&compiled).unwrap();

    // Verify rematch entry proxy exists and points to rewritten sub-rules block.
    let proxies = doc["proxies"].as_sequence().unwrap();
    let entry = proxies
        .iter()
        .find(|p| p["type"].as_str() == Some("rematch"))
        .expect("hidden rematch entry proxy must be synthesized");
    let entry_name = entry["name"].as_str().unwrap();
    let prefix = entry_name.strip_suffix("-entry").unwrap();
    assert!(prefix.starts_with("peko-sub-"));
    assert!(entry.get("hidden").is_none());
    assert_eq!(
        entry["target-sub-rule"].as_str(),
        Some(format!("{prefix}-rules").as_str())
    );

    // Verify dialer-proxy was rewritten to namespaced Relay.
    let sec_leaf = proxies
        .iter()
        .find(|p| p["name"].as_str() == Some(format!("{prefix}-Leaf").as_str()))
        .expect("namespaced Leaf proxy must exist");
    assert_eq!(
        sec_leaf["dialer-proxy"].as_str(),
        Some(format!("{prefix}-Relay").as_str())
    );

    // Verify url-test group got default lazy: true and rewritten proxies/use.
    let groups = doc["proxy-groups"].as_sequence().unwrap();
    let auto = groups
        .iter()
        .find(|g| g["name"].as_str() == Some(format!("{prefix}-Auto").as_str()))
        .expect("namespaced Auto group must exist");
    assert_eq!(auto["lazy"].as_bool(), Some(true));
    assert_eq!(
        auto["proxies"][0].as_str(),
        Some(format!("{prefix}-Leaf").as_str())
    );
    let sec_proxy = groups
        .iter()
        .find(|g| g["name"].as_str() == Some(format!("{prefix}-Proxy").as_str()))
        .expect("namespaced Proxy group must exist");
    assert_eq!(sec_proxy["proxies"][1].as_str(), Some("DIRECT"));
    assert_eq!(sec_proxy["proxies"][2].as_str(), Some("REJECT"));
    assert_eq!(
        sec_proxy["use"][0].as_str(),
        Some(format!("{prefix}-SubProv").as_str())
    );

    // Verify sub-rules block rewritten with RULE-SET, SUB-RULE, built-in preservation.
    let sub_rules = doc["sub-rules"][format!("{prefix}-rules")]
        .as_sequence()
        .unwrap();
    assert_eq!(
        sub_rules[0].as_str(),
        Some(format!("RULE-SET,{prefix}-ads,REJECT").as_str())
    );
    assert_eq!(
        sub_rules[1].as_str(),
        Some(
            format!("SUB-RULE,(AND,((RULE-SET,{prefix}-ads),(NETWORK,TCP))),{prefix}-inner")
                .as_str()
        )
    );
    assert_eq!(
        sub_rules[2].as_str(),
        Some(format!("DOMAIN-SUFFIX,corp.internal,{prefix}-Proxy").as_str())
    );
    assert_eq!(sub_rules[3].as_str(), Some("MATCH,DIRECT"));

    // Verify DNS nameserver-policy merge: primary wins on conflict, non-conflicting merged.
    assert_eq!(
        doc["dns"]["nameserver-policy"]["shared.example"].as_str(),
        Some("1.1.1.1")
    );
    assert_eq!(
        doc["dns"]["nameserver-policy"]["corp.internal"].as_str(),
        Some("10.0.0.53")
    );

    // Verify local-application-rules routes: missing secondary fails closed to REJECT.
    let routes: Vec<&str> = doc["local-application-rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        routes
            .iter()
            .any(|r| r.contains("work\\.exe") && r.ends_with(&format!(",{entry_name}")))
    );
    assert!(
        routes
            .iter()
            .any(|r| r.contains("node\\.exe") && r.ends_with(&format!(",{prefix}-Leaf")))
    );
    assert!(
        routes
            .iter()
            .any(|r| r.contains("missing\\.exe") && r.ends_with(",REJECT"))
    );
    assert!(
        routes
            .iter()
            .any(|r| *r == format!("IN-TYPE,TUN,{entry_name}"))
    );

    // Verify rematch entry proxy emits reject-missing: true.
    let rematch = doc["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some(entry_name))
        .expect("rematch entry proxy must exist");
    assert_eq!(rematch["type"].as_str(), Some("rematch"));
    assert_eq!(rematch["reject-missing"].as_bool(), Some(true));
}

#[test]
fn global_scope_rules_and_default_outbound_apply_across_profile_switches() {
    use crate::config::multi_subscription::SecondaryProfile;
    use crate::desktop_application_rules::{
        DefaultOutbound, GLOBAL_PROFILE_ID, effective_rules_and_default,
        referenced_secondary_profiles_for_settings, runtime_for_ingress_with_context,
    };

    let profile_a = "11111111-1111-4111-8111-111111111111";
    let profile_b = "22222222-2222-4222-8222-222222222222";
    let raw_a = "proxies:\n  - {name: NodeA, type: socks5, server: a.example, port: 1080}\nproxy-groups:\n  - {name: GroupA, type: select, proxies: [NodeA]}\nrules:\n  - MATCH,GroupA\n";
    let raw_b = "proxies:\n  - {name: NodeB, type: socks5, server: b.example, port: 1080}\nproxy-groups:\n  - {name: GroupB, type: select, proxies: [NodeB]}\nrules:\n  - MATCH,GroupB\n";

    let mut settings = Settings::default();
    settings.desktop_application_rules.insert(
        GLOBAL_PROFILE_ID.into(),
        Arc::new(vec![
            Rule::exact(
                r"C:\Apps\work.exe",
                Target {
                    kind: TargetKind::Profile,
                    name: "SubB".into(),
                    profile_id: profile_b.into(),
                    ..Default::default()
                },
                true,
            ),
            Rule::exact(
                r"C:\Apps\shared.exe",
                Target {
                    kind: TargetKind::Direct,
                    ..Default::default()
                },
                true,
            ),
        ]),
    );
    // Per-profile rule on profile_a tries to override shared.exe -> REJECT, plus adds local.exe -> REJECT.
    settings.desktop_application_rules.insert(
        profile_a.into(),
        Arc::new(vec![
            Rule::exact(
                r"C:\Apps\shared.exe",
                Target {
                    kind: TargetKind::Reject,
                    ..Default::default()
                },
                true,
            ),
            Rule::exact(
                r"C:\Apps\local.exe",
                Target {
                    kind: TargetKind::Reject,
                    ..Default::default()
                },
                true,
            ),
        ]),
    );
    // Global default outbound -> Direct; profile_a default outbound -> Reject (global wins).
    settings.desktop_application_default_outbound.insert(
        GLOBAL_PROFILE_ID.into(),
        DefaultOutbound {
            target: Target {
                kind: TargetKind::Direct,
                ..Default::default()
            },
            reject_missing: true,
            ..Default::default()
        },
    );
    settings.desktop_application_default_outbound.insert(
        profile_a.into(),
        DefaultOutbound {
            target: Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            reject_missing: true,
            ..Default::default()
        },
    );

    // Settings::validate accepts GLOBAL_PROFILE_ID keys.
    settings.validate().unwrap();

    // When profile_a is active: global rules + non-colliding profile_a rules, global default wins,
    // and profile_b is referenced as a secondary profile.
    let (eff_a, def_a) = effective_rules_and_default(&settings, profile_a);
    assert_eq!(eff_a.len(), 3);
    assert_eq!(
        eff_a
            .iter()
            .find(|r| r.image_path == r"C:\Apps\shared.exe")
            .unwrap()
            .target
            .kind,
        TargetKind::Direct
    );
    assert_eq!(def_a.as_ref().unwrap().target.kind, TargetKind::Direct);
    let refs_a = referenced_secondary_profiles_for_settings(&settings, profile_a);
    assert!(refs_a.contains(profile_b));

    let sec_b = [SecondaryProfile {
        id: profile_b,
        name: "SubB",
        raw: raw_b,
    }];
    let payload_a = runtime_config(raw_a, &settings).unwrap();
    let compiled_a = parse_profile(
        &runtime_for_ingress_with_context(
            raw_a,
            &payload_a,
            &settings,
            profile_a,
            Ingress::Tun,
            &sec_b,
        )
        .unwrap(),
    )
    .unwrap();
    let routes_a: Vec<&str> = compiled_a[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        routes_a
            .iter()
            .any(|r| r.contains("work\\.exe") && r.contains("peko-sub-") && r.ends_with("-entry"))
    );
    assert!(
        routes_a
            .iter()
            .any(|r| r.contains("shared\\.exe") && r.ends_with(",DIRECT"))
    );
    assert!(
        routes_a
            .iter()
            .any(|r| r.contains("local\\.exe") && r.ends_with(",REJECT"))
    );
    assert!(routes_a.contains(&"IN-TYPE,TUN,DIRECT"));

    // Switch active profile to profile_b: global rules and default outbound still apply,
    // profile_b is NOT synthesized as secondary, and work.exe -> Profile(profile_b) emits PASS
    // so it follows active profile_b instead of hitting global default DIRECT!
    let refs_b = referenced_secondary_profiles_for_settings(&settings, profile_b);
    assert!(refs_b.is_empty());
    let payload_b = runtime_config(raw_b, &settings).unwrap();
    let compiled_b = parse_profile(
        &runtime_for_ingress_with_context(
            raw_b,
            &payload_b,
            &settings,
            profile_b,
            Ingress::Tun,
            &[],
        )
        .unwrap(),
    )
    .unwrap();
    let routes_b: Vec<&str> = compiled_b[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        routes_b
            .iter()
            .any(|r| r.contains("work\\.exe") && r.ends_with(",PASS"))
    );
    assert!(
        routes_b
            .iter()
            .any(|r| r.contains("shared\\.exe") && r.ends_with(",DIRECT"))
    );
    assert!(routes_b.contains(&"IN-TYPE,TUN,DIRECT"));
    assert!(!routes_b.iter().any(|r| r.contains("local\\.exe")));
}

#[test]
fn desktop_named_rule_groups_validate_consistency_and_uniqueness() {
    use crate::application_rules::groups::Label;

    let group_a = Label {
        id: "ai-tools".into(),
        name: "AI 工具".into(),
    };
    let mut r1 = Rule::exact(
        r"C:\Apps\claude.exe",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    r1.group = Some(group_a.clone());
    let mut r2 = Rule::exact(
        r"C:\Apps\codex.exe",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    r2.group = Some(group_a.clone());
    validate(&[r1.clone(), r2.clone()]).unwrap();

    // Inconsistent reject_missing within the same group ID is rejected.
    let mut bad_reject = r2.clone();
    bad_reject.reject_missing = false;
    assert!(validate(&[r1.clone(), bad_reject]).is_err());

    // Inconsistent target within the same group ID is rejected.
    let mut bad_target = r2.clone();
    bad_target.target = Target {
        kind: TargetKind::Reject,
        ..Default::default()
    };
    assert!(validate(&[r1.clone(), bad_target]).is_err());

    // Duplicate group name (case-insensitive) with a different group ID is rejected.
    let mut dup_name = r2.clone();
    dup_name.group = Some(Label {
        id: "ai-tools-2".into(),
        name: "ai 工具".into(),
    });
    assert!(validate(&[r1.clone(), dup_name]).is_err());

    // Invalid group label (blank name) is rejected.
    let mut blank_name = r1.clone();
    blank_name.group = Some(Label {
        id: "ai-tools".into(),
        name: "   ".into(),
    });
    assert!(validate(&[blank_name]).is_err());
}

#[test]
fn process_name_matches_macos_app_bundle_executables_and_helpers() {
    use super::macos_app_bundle_name;

    assert_eq!(
        macos_app_bundle_name("/Applications/IME.app/Contents/MacOS/Telegram"),
        Some("IME")
    );
    assert_eq!(
        macos_app_bundle_name(
            "/Applications/IME.app/Contents/Frameworks/IME Helper (Renderer).app/Contents/MacOS/IME Helper (Renderer)"
        ),
        Some("IME")
    );
    assert_eq!(macos_app_bundle_name("/Applications/iMe.app"), Some("iMe"));
    assert_eq!(macos_app_bundle_name("/Users/foo/Bar.app/sub/bin"), None);
    assert_eq!(macos_app_bundle_name("IME"), None);

    let ime_rule = Rule {
        image_path: "IME".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    let follow_helper = Rule::exact(
        "/Applications/iMe.app/Contents/MacOS/Telegram",
        Target {
            kind: TargetKind::Follow,
            ..Default::default()
        },
        true,
    );
    validate(&[ime_rule.clone(), follow_helper.clone()]).unwrap();
    let mut cfg_settings = Settings {
        udp: true,
        ..Default::default()
    };
    cfg_settings.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![ime_rule.clone(), follow_helper]),
    );
    let compiled = compile(SOURCE, &cfg_settings, true);
    let emitted: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    assert!(emitted[0].contains("Telegram") && emitted[0].ends_with(",PASS"));

    let payload = runtime_config(SOURCE, &settings(ime_rule.clone())).unwrap();
    let tun = parse_profile(
        &runtime_for_ingress(SOURCE, &payload, &settings(ime_rule), PROFILE, Ingress::Tun).unwrap(),
    )
    .unwrap();
    let pattern = route(&tun)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    let re = regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    for matched in [
        "/Applications/IME.app/Contents/MacOS/IME",
        "/Applications/IME.app/Contents/MacOS/Telegram",
        "/Applications/iMe.app/Contents/Frameworks/IME Helper (Renderer).app/Contents/MacOS/IME Helper (Renderer)",
        r"C:\Apps\IME\IME",
        "IME",
    ] {
        assert!(re.is_match(matched), "expected match: {matched}");
    }
    for unmatched in [
        "/Applications/OtherIME.app/Contents/MacOS/Telegram",
        "/Applications/MyIME",
        "/Applications/IME.app.bak/Contents/MacOS/Telegram",
    ] {
        assert!(!re.is_match(unmatched), "unexpected match: {unmatched}");
    }
}

#[test]
fn route_mode_defaults_follow_rules_rewrites_proxies_and_deduplicates_blocks() {
    use crate::desktop_application_rules::supports_route_mode;

    assert_eq!(RouteMode::default(), RouteMode::FollowRules);
    assert_eq!(
        RouteMode::ALL,
        [RouteMode::FollowRules, RouteMode::ForceOutbound]
    );
    assert_eq!(RouteMode::from_index(0), Some(RouteMode::FollowRules));
    assert_eq!(RouteMode::from_index(1), Some(RouteMode::ForceOutbound));
    assert_eq!(RouteMode::from_index(2), None);
    assert_eq!(RouteMode::FollowRules.index(), 0);
    assert_eq!(RouteMode::ForceOutbound.index(), 1);
    assert!(RouteMode::FollowRules.is_default());
    assert!(!RouteMode::ForceOutbound.is_default());

    assert!(supports_route_mode(&TargetKind::Node));
    assert!(supports_route_mode(&TargetKind::Group));
    assert!(supports_route_mode(&TargetKind::LoadBalanceGroup));
    assert!(!supports_route_mode(&TargetKind::Direct));
    assert!(!supports_route_mode(&TargetKind::Reject));
    assert!(!supports_route_mode(&TargetKind::Follow));
    assert!(!supports_route_mode(&TargetKind::Profile));

    let raw = r#"
proxies:
  - {name: LeafA, type: socks5, server: 10.0.0.1, port: 1080}
proxy-groups:
  - {name: Proxy, type: select, proxies: [LeafA, DIRECT]}
  - {name: AutoAll, type: url-test, include-all: true, url: "http://example.com", interval: 300}
  - {name: ExistingExcl, type: select, include-all-proxies: true, exclude-filter: "Traffic"}
  - {name: RelayAll, type: relay, include-all: true}
sub-rules:
  sub_blk:
    - DOMAIN,inner.direct,DIRECT
    - DOMAIN,inner.proxy,Proxy
rules:
  - GEOSITE,category-ads-all,REJECT
  - GEOSITE,cn,DIRECT
  - IP-CIDR,192.168.0.0/16,Proxy,no-resolve,src
  - AND,((DOMAIN,and.test),(DST-PORT,443)),Proxy
  - DOMAIN-REGEX,^api[0-9]{1,3}\.example$,Proxy
  - SUB-RULE,(DOMAIN-SUFFIX,corp.internal),sub_blk
  - MATCH,Proxy
"#;
    let leaf_target = targets(raw)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "LeafA")
        .unwrap();

    // Two distinct apps share the same FollowRules target -> deduplicated into one rematch block.
    let mut cfg = Settings::default();
    cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![
            Rule::exact(r"C:\Apps\app1.exe", leaf_target.clone(), true),
            Rule::exact(r"C:\Apps\app2.exe", leaf_target.clone(), true),
        ]),
    );
    let compiled = compile(raw, &cfg, true);
    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(routes.len(), 4);
    let entry1 = routes[0].rsplit_once(',').unwrap().1;
    let entry2 = routes[2].rsplit_once(',').unwrap().1;
    assert_eq!(
        entry1, entry2,
        "identical FollowRules blocks must share one rematch entry"
    );
    assert!(entry1.starts_with("peko-app-") && entry1.ends_with("-entry"));
    assert_eq!(routes[1].rsplit_once(',').unwrap().1, "REJECT");

    let rematch_proxies: Vec<_> = compiled["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter(|p| p["type"].as_str() == Some("rematch"))
        .collect();
    assert_eq!(rematch_proxies.len(), 1);
    assert_eq!(rematch_proxies[0]["name"].as_str(), Some(entry1));
    assert_eq!(rematch_proxies[0]["reject-missing"].as_bool(), Some(true));
    let sub_name = rematch_proxies[0]["target-sub-rule"].as_str().unwrap();

    let sub_lines: Vec<&str> = compiled["sub-rules"][sub_name]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(sub_lines[0], "GEOSITE,category-ads-all,REJECT");
    assert_eq!(sub_lines[1], "GEOSITE,cn,DIRECT");
    assert_eq!(sub_lines[2], "IP-CIDR,192.168.0.0/16,LeafA,no-resolve,src");
    assert_eq!(sub_lines[3], "AND,((DOMAIN,and.test),(DST-PORT,443)),LeafA");
    assert_eq!(sub_lines[4], r"DOMAIN-REGEX,^api[0-9]{1,3}\.example$,LeafA");
    assert!(sub_lines[5].starts_with("SUB-RULE,(DOMAIN-SUFFIX,corp.internal),peko-app-sub-"));
    assert_eq!(sub_lines[6], "MATCH,LeafA");

    let cloned_sub_name = sub_lines[5].rsplit_once(',').unwrap().1;
    let cloned_sub: Vec<&str> = compiled["sub-rules"][cloned_sub_name]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        cloned_sub,
        ["DOMAIN,inner.direct,DIRECT", "DOMAIN,inner.proxy,LeafA"]
    );

    // include-all / include-all-proxies non-relay groups exclude ^peko-app-; relay is untouched.
    let pg = compiled["proxy-groups"].as_sequence().unwrap();
    let auto_all = pg
        .iter()
        .find(|g| g["name"].as_str() == Some("AutoAll"))
        .unwrap();
    assert_eq!(auto_all["exclude-filter"].as_str(), Some("^peko-app-"));
    let existing_excl = pg
        .iter()
        .find(|g| g["name"].as_str() == Some("ExistingExcl"))
        .unwrap();
    assert_eq!(
        existing_excl["exclude-filter"].as_str(),
        Some("(?:Traffic)|^peko-app-")
    );
    let relay_all = pg
        .iter()
        .find(|g| g["name"].as_str() == Some("RelayAll"))
        .unwrap();
    // `runtime_config` sets `include-all-proxies: true` when `include-all: true`, so `RelayAll` also gets `^peko-app-`.
    assert_eq!(relay_all["exclude-filter"].as_str(), Some("^peko-app-"));

    // Without `runtime_config`'s `include-all-proxies` expansion, `type: relay` + `include-all: true` stays untouched.
    let direct_compiled =
        parse_profile(&runtime_for_ingress(raw, raw, &cfg, PROFILE, Ingress::Tun).unwrap())
            .unwrap();
    let direct_pg = direct_compiled["proxy-groups"].as_sequence().unwrap();
    let direct_relay = direct_pg
        .iter()
        .find(|g| g["name"].as_str() == Some("RelayAll"))
        .unwrap();
    assert!(direct_relay.get("exclude-filter").is_none());

    // With udp=false, rewritten proxy rules get UDP reject guards while DIRECT rules stay open.
    cfg.udp = false;
    let udp_off = compile(raw, &cfg, true);
    let udp_entry = udp_off[RULES][0]
        .as_str()
        .unwrap()
        .rsplit_once(',')
        .unwrap()
        .1;
    let udp_sub = udp_off["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some(udp_entry))
        .unwrap()["target-sub-rule"]
        .as_str()
        .unwrap();
    let udp_lines: Vec<&str> = udp_off["sub-rules"][udp_sub]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        udp_lines,
        vec![
            "GEOSITE,category-ads-all,REJECT",
            "GEOSITE,cn,DIRECT",
            "AND,((NETWORK,UDP),(IP-CIDR,192.168.0.0/16,no-resolve,src)),REJECT",
            "IP-CIDR,192.168.0.0/16,LeafA,no-resolve,src",
            "AND,((NETWORK,UDP),(AND,((DOMAIN,and.test),(DST-PORT,443)))),REJECT",
            "AND,((DOMAIN,and.test),(DST-PORT,443)),LeafA",
            r"AND,((NETWORK,UDP),(DOMAIN-REGEX,^api[0-9]{1,3}\.example$)),REJECT",
            r"DOMAIN-REGEX,^api[0-9]{1,3}\.example$,LeafA",
            &format!("SUB-RULE,(DOMAIN-SUFFIX,corp.internal),{cloned_sub_name}"),
            "NETWORK,UDP,REJECT",
            "MATCH,LeafA",
        ]
    );
}

#[test]
fn follow_rules_appends_trailing_match_when_base_rules_has_no_match() {
    let raw = "proxies:\n  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}\nrules:\n  - DOMAIN,direct.test,DIRECT\n";
    let leaf = targets(raw)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node)
        .unwrap();
    let mut cfg = settings(Rule::exact(r"C:\Apps\nomatch.exe", leaf, true));
    cfg.udp = false;
    let compiled = compile(raw, &cfg, true);
    let entry = route(&compiled).rsplit_once(',').unwrap().1;
    let sub_name = compiled["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some(entry))
        .unwrap()["target-sub-rule"]
        .as_str()
        .unwrap();
    let sub_lines: Vec<&str> = compiled["sub-rules"][sub_name]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        sub_lines,
        vec![
            "DOMAIN,direct.test,DIRECT",
            "NETWORK,UDP,REJECT",
            "MATCH,Leaf"
        ]
    );
}

#[test]
fn force_outbound_without_custom_rules_emits_directly_without_sub_rules() {
    let leaf = targets(SOURCE)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node)
        .unwrap();
    let mut rule = Rule::exact(r"C:\Apps\direct_emit.exe", leaf, true);
    rule.route_mode = RouteMode::ForceOutbound;
    let compiled = compile(SOURCE, &settings(rule), true);
    assert!(route(&compiled).ends_with(",Original"));
    assert!(!compiled.contains_key("sub-rules"));
    assert!(
        !compiled["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|p| p["type"].as_str() == Some("rematch"))
    );
}

#[test]
fn app_custom_rule_validation_and_group_consistency() {
    let valid_node = targets(SOURCE)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node)
        .unwrap();
    let custom = |kind: &str, value: &str, target: Target| AppCustomRule {
        kind: kind.into(),
        value: value.into(),
        target,
        reject_missing: true,
    };

    // All 10 supported kinds (including RULE-SET) normalize cleanly.
    let mut rule = Rule::exact(
        r"C:\Apps\custom.exe",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    rule.custom_rules = APP_CUSTOM_RULE_KINDS
        .iter()
        .map(|k| {
            custom(
                &format!(" {} ", k.to_ascii_lowercase()),
                " example.test ",
                Target {
                    kind: TargetKind::Reject,
                    ..Default::default()
                },
            )
        })
        .collect();
    validate(std::slice::from_ref(&rule)).unwrap();
    assert_eq!(APP_CUSTOM_RULE_LIMIT, 1000);
    assert!(APP_CUSTOM_RULE_KINDS.contains(&"RULE-SET"));

    // Limit check: 1000 ok, 1001 fails.
    rule.custom_rules = (0..APP_CUSTOM_RULE_LIMIT)
        .map(|i| custom("DOMAIN", &format!("d{i}.example"), valid_node.clone()))
        .collect();
    validate(std::slice::from_ref(&rule)).unwrap();
    rule.custom_rules
        .push(custom("DOMAIN", "extra.example", valid_node.clone()));
    assert!(validate(std::slice::from_ref(&rule)).is_err());

    // Invalid kinds, empty/oversized/control/comma/whitespace RULE-SET values, and invalid targets fail.
    for bad in [
        custom("MATCH", "DIRECT", Target::default()),
        custom("PROCESS-NAME", "foo.exe", Target::default()),
        custom("RULE-SET", "bad name", Target::default()),
        custom("RULE-SET", "bad\tname", Target::default()),
        custom("RULE-SET", "a,b", Target::default()),
        custom("DOMAIN", "", Target::default()),
        custom("DOMAIN", "   ", Target::default()),
        custom("DOMAIN", &"a".repeat(513), Target::default()),
        custom("DOMAIN", "bad\nline", Target::default()),
        custom("DOMAIN-REGEX", "a{1,3}", Target::default()),
        custom(
            "DOMAIN",
            "ok.example",
            Target {
                kind: TargetKind::Node,
                name: "NodeNoFp".into(),
                ..Default::default()
            },
        ),
        custom(
            "DOMAIN",
            "ok.example",
            Target {
                kind: TargetKind::Node,
                name: "ProvNode".into(),
                provider: "feed".into(),
                ..Default::default()
            },
        ),
    ] {
        let mut r = Rule::exact(r"C:\Apps\bad.exe", Target::default(), true);
        r.custom_rules = vec![bad];
        assert!(validate(&[r]).is_err());
    }

    // Group consistency includes route_mode, while custom_rules stays per-app.
    let label = crate::application_rules::groups::Label {
        id: "grp-1".into(),
        name: "My Group".into(),
    };
    let mut g1 = Rule::exact(r"C:\Apps\g1.exe", valid_node.clone(), true);
    g1.group = Some(label.clone());
    g1.custom_rules = vec![custom(
        "DOMAIN",
        "one.test",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
    )];
    let mut g2 = Rule::exact(r"C:\Apps\g2.exe", valid_node, true);
    g2.group = Some(label);
    g2.custom_rules = vec![custom(
        "DOMAIN",
        "two.test",
        Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
    )];
    validate(&[g1.clone(), g2.clone()]).unwrap();

    g2.route_mode = RouteMode::ForceOutbound;
    assert!(validate(&[g1, g2]).is_err());
}

#[test]
fn app_custom_rules_compile_across_targets_follow_entry_and_secondary_profiles() {
    use crate::config::multi_subscription::SecondaryProfile;
    use crate::desktop_application_rules::runtime_for_ingress_with_context;

    const SEC_ID: &str = "22345678-1234-4234-8234-123456789abc";
    let primary = r#"
proxies:
  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}
proxy-groups:
  - {name: Proxy, type: select, proxies: [Leaf, DIRECT]}
  - {name: AllGroup, type: select, include-all: true}
rules:
  - GEOSITE,cn,DIRECT
  - MATCH,Proxy
"#;
    let secondary = r#"
proxies:
  - {name: SecNode, type: socks5, server: 10.0.0.2, port: 1081}
rules:
  - MATCH,SecNode
"#;
    let sec = SecondaryProfile {
        id: SEC_ID,
        name: "SecSub",
        raw: secondary,
    };

    let leaf = targets(primary)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "Leaf")
        .unwrap();
    let missing_node = Target {
        kind: TargetKind::Node,
        name: "Gone".into(),
        fingerprint: "0".repeat(64),
        ..Default::default()
    };

    // 1. Follow main target + custom rules including Follow -> peko-app-main-entry & secondary Profile ref.
    let mut app_follow = Rule::exact(r"C:\Apps\cursor.exe", Target::default(), true);
    app_follow.custom_rules = vec![
        AppCustomRule {
            kind: "ip-cidr".into(),
            value: " 10.10.0.0/16 ".into(),
            target: Target {
                kind: TargetKind::Direct,
                ..Default::default()
            },
            reject_missing: true,
        },
        AppCustomRule {
            kind: "geoip".into(),
            value: "CN".into(),
            target: Target::default(), // Follow -> lazy peko-app-main-entry
            reject_missing: true,
        },
        AppCustomRule {
            kind: "domain-suffix".into(),
            value: "work.internal".into(),
            target: Target {
                kind: TargetKind::Profile,
                name: "SecSub".into(),
                profile_id: SEC_ID.into(),
                ..Default::default()
            },
            reject_missing: true,
        },
        AppCustomRule {
            kind: "domain".into(),
            value: "skipped.test".into(),
            target: missing_node.clone(),
            reject_missing: false,
        },
        AppCustomRule {
            kind: "dst-port".into(),
            value: "8443".into(),
            target: missing_node.clone(),
            reject_missing: true,
        },
    ];

    // 2. ForceOutbound main target + Follow exception rule + udp=false.
    let mut app_force = Rule::exact(r"C:\Apps\forced.exe", leaf.clone(), true);
    app_force.route_mode = RouteMode::ForceOutbound;
    app_force.custom_rules = vec![
        AppCustomRule {
            kind: "domain-keyword".into(),
            value: "openai".into(),
            target: leaf,
            reject_missing: true,
        },
        AppCustomRule {
            kind: "geosite".into(),
            value: "cn".into(),
            target: Target::default(),
            reject_missing: true,
        },
    ];

    // 3. Missing main target with reject_missing=false falls back to verbatim base_rules after custom_rules.
    let mut app_missing_open = Rule::exact(r"C:\Apps\open_missing.exe", missing_node, false);
    app_missing_open.custom_rules = vec![AppCustomRule {
        kind: "domain".into(),
        value: "override.test".into(),
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
    }];

    // referenced_secondary_profiles must collect SEC_ID from custom_rules even when main target is Follow.
    let refs = referenced_secondary_profiles(std::slice::from_ref(&app_follow), None, PROFILE);
    assert!(refs.contains(SEC_ID));

    let mut cfg = Settings {
        udp: false,
        ..Default::default()
    };
    cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![app_follow, app_force, app_missing_open]),
    );
    let payload = runtime_config(primary, &cfg).unwrap();
    let compiled = parse_profile(
        &runtime_for_ingress_with_context(primary, &payload, &cfg, PROFILE, Ingress::Tun, &[sec])
            .unwrap(),
    )
    .unwrap();

    // AllGroup must exclude both ^peko-sub- and ^peko-app-.
    let all_group = compiled["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|g| g["name"].as_str() == Some("AllGroup"))
        .unwrap();
    assert_eq!(
        all_group["exclude-filter"].as_str(),
        Some("(?:^peko-sub-)|^peko-app-")
    );

    // Single peko-app-main-entry pointing to peko-app-main-rules with verbatim base_rules.
    let proxies = compiled["proxies"].as_sequence().unwrap();
    let main_proxies: Vec<_> = proxies
        .iter()
        .filter(|p| p["name"].as_str() == Some("peko-app-main-entry"))
        .collect();
    assert_eq!(main_proxies.len(), 1);
    assert_eq!(
        main_proxies[0]["target-sub-rule"].as_str(),
        Some("peko-app-main-rules")
    );
    assert_eq!(main_proxies[0]["reject-missing"].as_bool(), Some(true));
    assert_eq!(
        compiled["sub-rules"]["peko-app-main-rules"],
        yaml_serde::to_value(["GEOSITE,cn,DIRECT", "MATCH,Proxy"]).unwrap()
    );

    let sub_entry = proxies
        .iter()
        .find(|p| {
            p["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("peko-sub-") && n.ends_with("-entry"))
        })
        .unwrap()["name"]
        .as_str()
        .unwrap();

    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let find_sub = |needle: &str| -> Vec<&str> {
        let entry = routes
            .iter()
            .find(|r| r.contains(needle) && !r.ends_with(",REJECT"))
            .unwrap()
            .rsplit_once(',')
            .unwrap()
            .1;
        let sub_name = proxies
            .iter()
            .find(|p| p["name"].as_str() == Some(entry))
            .unwrap()["target-sub-rule"]
            .as_str()
            .unwrap();
        compiled["sub-rules"][sub_name]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };

    assert_eq!(
        find_sub("cursor\\.exe"),
        vec![
            "IP-CIDR,10.10.0.0/16,DIRECT,no-resolve",
            "GEOIP,CN,peko-app-main-entry,no-resolve",
            &format!("DOMAIN-SUFFIX,work.internal,{sub_entry}"),
            "DST-PORT,8443,REJECT",
            "GEOSITE,cn,DIRECT",
            "MATCH,Proxy",
        ]
    );
    assert_eq!(
        find_sub("forced\\.exe"),
        vec![
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,openai)),REJECT",
            "DOMAIN-KEYWORD,openai,Leaf",
            "GEOSITE,cn,peko-app-main-entry",
            "NETWORK,UDP,REJECT",
            "MATCH,Leaf",
        ]
    );
    assert_eq!(
        find_sub("open_missing\\.exe"),
        vec![
            "DOMAIN,override.test,REJECT",
            "GEOSITE,cn,DIRECT",
            "MATCH,Proxy",
        ]
    );
}

#[test]
fn default_outbound_follow_rules_rewrites_proxy_and_respects_explicit_follow_pass() {
    use crate::desktop_application_rules::DefaultOutbound;

    let raw = "proxies:\n  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [Leaf, DIRECT]}\nrules:\n  - GEOSITE,cn,DIRECT\n  - MATCH,Proxy\n";
    let leaf = targets(raw)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node)
        .unwrap();

    let mut cfg = Settings::default();
    cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![Rule::exact(
            r"C:\Apps\follow.exe",
            Target::default(),
            true,
        )]),
    );
    cfg.desktop_application_default_outbound.insert(
        PROFILE.into(),
        DefaultOutbound {
            target: leaf,
            reject_missing: true,
            route_mode: RouteMode::FollowRules,
        },
    );
    assert!(!cfg.desktop_application_default_outbound[PROFILE].is_default());

    let compiled = compile(raw, &cfg, true);
    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(routes.len(), 3);
    assert!(routes[0].contains("follow\\.exe") && routes[0].ends_with(",PASS"));
    assert!(routes[1].starts_with("IN-TYPE,TUN,peko-app-") && routes[1].ends_with("-entry"));
    assert_eq!(routes[2], "IN-TYPE,TUN,REJECT");

    let entry = routes[1].rsplit_once(',').unwrap().1;
    let sub_name = compiled["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some(entry))
        .unwrap()["target-sub-rule"]
        .as_str()
        .unwrap();
    let sub_lines: Vec<&str> = compiled["sub-rules"][sub_name]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(sub_lines, vec!["GEOSITE,cn,DIRECT", "MATCH,Leaf"]);
}

#[test]
fn tun_and_loopback_ingress_compiles_or_in_type_for_rules_and_default_outbound() {
    use crate::desktop_application_rules::{DefaultOutbound, Ingress, runtime_for_ingress};

    let raw = "proxies:\n  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}\n\
               proxy-groups:\n  - {name: Proxy, type: select, proxies: [Leaf, DIRECT]}\n\
               rules:\n  - MATCH,Proxy\n";
    let mut cfg = Settings {
        udp: false,
        ..Default::default()
    };
    cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![Rule {
            route_mode: RouteMode::ForceOutbound,
            ..Rule::exact(
                r"C:\Apps\app.exe",
                Target {
                    kind: TargetKind::Direct,
                    ..Default::default()
                },
                true,
            )
        }]),
    );
    cfg.desktop_application_default_outbound.insert(
        PROFILE.into(),
        DefaultOutbound {
            target: Target {
                kind: TargetKind::Group,
                name: "Proxy".into(),
                ..Default::default()
            },
            reject_missing: true,
            route_mode: RouteMode::ForceOutbound,
        },
    );
    let payload = runtime_config(raw, &cfg).unwrap();
    let compiled = parse_profile(
        &runtime_for_ingress(raw, &payload, &cfg, PROFILE, Ingress::TunAndLoopback).unwrap(),
    )
    .unwrap();
    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(routes.len(), 5);
    assert!(
        routes[0].starts_with(
            "AND,((OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))),(PROCESS-PATH-REGEX,"
        ) && routes[0].ends_with(",(NETWORK,UDP)),REJECT")
    );
    assert!(
        routes[1].starts_with(
            "AND,((OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))),(PROCESS-PATH-REGEX,"
        ) && routes[1].ends_with(")),DIRECT")
    );
    assert_eq!(
        routes[2],
        "AND,((OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))),(NETWORK,UDP)),REJECT"
    );
    assert_eq!(
        routes[3],
        "OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5)),Proxy"
    );
    assert_eq!(
        routes[4],
        "OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5)),REJECT"
    );
}

#[test]
fn rule_set_in_app_custom_and_app_site_rules_compiles_when_present_and_skips_when_missing() {
    use crate::desktop_application_rules::{
        DefaultOutbound, Ingress, PipelineCompileContext, runtime_for_ingress_with_pipeline,
    };
    use crate::rule_manager::{BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope};

    let raw = "proxies:\n  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}\n\
               proxy-groups:\n  - {name: Proxy, type: select, proxies: [Leaf]}\n\
               rule-providers:\n  ai: {type: inline, behavior: domain, payload: ['openai.com']}\n\
               rules:\n  - MATCH,Proxy\n";
    let leaf = targets(raw)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "Leaf")
        .unwrap();

    let mut rule = Rule::exact(r"C:\Apps\tool.exe", Target::default(), true);
    rule.custom_rules = vec![
        AppCustomRule {
            kind: "RULE-SET".into(),
            value: "ai".into(),
            target: leaf.clone(),
            reject_missing: true,
        },
        AppCustomRule {
            kind: "RULE-SET".into(),
            value: "missing-set".into(),
            target: leaf.clone(),
            reject_missing: true,
        },
    ];
    let mut cfg = Settings {
        udp: false,
        ..Default::default()
    };
    cfg.desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![rule]));
    cfg.desktop_application_default_outbound.insert(
        PROFILE.into(),
        DefaultOutbound {
            target: Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            reject_missing: true,
            route_mode: RouteMode::ForceOutbound,
        },
    );

    let app_sites = vec![
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(1).to_string(),
            rule: "RULE-SET,ai,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::App {
                app: "chrome.exe".into(),
            },
        },
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(2).to_string(),
            rule: "RULE-SET,missing-only-app,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::App {
                app: "only-missing.exe".into(),
            },
        },
    ];

    let payload = runtime_config(raw, &cfg).unwrap();
    let compiled_str = runtime_for_ingress_with_pipeline(
        raw,
        &payload,
        &cfg,
        PROFILE,
        Ingress::Tun,
        &[],
        PipelineCompileContext {
            pipeline_order: RoutingPipelineOrder::Default,
            pinned_len: 0,
            global_site_len: 0,
            app_scoped_site_rules: &app_sites,
        },
    )
    .unwrap()
    .unwrap();
    let compiled = parse_profile(&compiled_str).unwrap();
    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    // only-missing.exe synthetic carrier has 0 valid AppSite rules -> MUST NOT emit PASS over DefaultOutbound!
    assert!(!routes.iter().any(|r| r.contains("only-missing")));
    assert_eq!(routes.len(), 5);

    let find_sub = |needle: &str| -> Vec<&str> {
        let entry = routes
            .iter()
            .find(|r| r.contains(needle) && !r.ends_with(",REJECT"))
            .unwrap()
            .rsplit_once(',')
            .unwrap()
            .1;
        let sub_name = compiled["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|p| p["name"].as_str() == Some(entry))
            .unwrap()["target-sub-rule"]
            .as_str()
            .unwrap();
        compiled["sub-rules"][sub_name]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };

    assert_eq!(
        find_sub("tool\\.exe"),
        vec![
            "AND,((NETWORK,UDP),(RULE-SET,ai)),REJECT",
            "RULE-SET,ai,Leaf",
            "MATCH,Proxy",
        ]
    );
    assert_eq!(
        find_sub("chrome\\.exe"),
        vec!["RULE-SET,ai,DIRECT", "MATCH,Proxy"]
    );
}

#[test]
fn browser_scope_matching_injection_and_namespace_reuse_work_across_platforms() {
    use crate::config::multi_subscription::SecondaryProfile;
    use crate::config::runtime_config_with_secondary_segments;
    use crate::desktop_application_rules::{
        Ingress, PipelineCompileContext, referenced_secondary_profiles_for_settings,
        rule_matches_browser_scope, runtime_for_ingress_with_pipeline,
    };
    use crate::rule_manager::{BrowserSiteRule, SiteRuleScope};

    let win_exact = Rule::exact(
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    let mac_helper = Rule::exact(
        "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    let mac_bundle_proc = Rule {
        image_path: "Google Chrome.app".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: Vec::new(),
    };
    assert!(rule_matches_browser_scope(&win_exact, "CHROME.EXE"));
    assert!(!rule_matches_browser_scope(&win_exact, "msedge.exe"));
    assert!(rule_matches_browser_scope(&mac_helper, "google chrome"));
    assert!(rule_matches_browser_scope(&mac_helper, "Google Chrome.app"));
    assert!(rule_matches_browser_scope(
        &mac_bundle_proc,
        "Google Chrome"
    ));

    const SEC_ID: &str = "22345678-1234-4234-8234-123456789abc";
    let primary = "proxies:\n  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}\n\
                   proxy-groups:\n  - {name: Proxy, type: select, proxies: [Leaf]}\n  \
                   - {name: AllGroup, type: select, include-all: true}\n\
                   rules:\n  - MATCH,Proxy\n";
    let secondary = "proxies:\n  - {name: SecNode, type: socks5, server: 10.0.0.2, port: 1081}\n\
                     rules:\n  - MATCH,SecNode\n";
    let sec = SecondaryProfile {
        id: SEC_ID,
        name: "SecSub",
        raw: secondary,
    };

    let mut cfg = Settings::default();
    // ExactPath for msedge.exe without any ProcessName rule -> injects into ExactPath AND synthesizes ProcessName carrier.
    cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![Rule::exact(
            r"C:\Apps\Edge\msedge.exe",
            Target {
                kind: TargetKind::Direct,
                ..Default::default()
            },
            true,
        )]),
    );
    cfg.browser_site_rules = vec![
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(1).to_string(),
            rule: "DOMAIN,global-sec.test,SecSub".into(),
            enabled: true,
            target: Some(Target {
                kind: TargetKind::Profile,
                name: "SecSub".into(),
                profile_id: SEC_ID.into(),
                ..Default::default()
            }),
            scope: SiteRuleScope::Global,
        },
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(2).to_string(),
            rule: "DOMAIN,app-sec.test,SecSub".into(),
            enabled: true,
            target: Some(Target {
                kind: TargetKind::Profile,
                name: "SecSub".into(),
                profile_id: SEC_ID.into(),
                ..Default::default()
            }),
            scope: SiteRuleScope::App {
                app: "msedge.exe".into(),
            },
        },
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(3).to_string(),
            rule: "DOMAIN,only-browser.test,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::App {
                app: "firefox.exe".into(),
            },
        },
    ];

    // referenced_secondary_profiles_for_settings collects App-scoped BrowserSiteRule secondary refs too.
    assert!(referenced_secondary_profiles_for_settings(&cfg, PROFILE).contains(SEC_ID));

    let seg = runtime_config_with_secondary_segments(
        primary,
        &cfg,
        None,
        false,
        None,
        None,
        None,
        Some(PROFILE),
        &[sec],
    )
    .unwrap();
    let ordinary_yaml = yaml_serde::to_string(&seg.mapping).unwrap();
    let compiled_str = runtime_for_ingress_with_pipeline(
        primary,
        &ordinary_yaml,
        &cfg,
        PROFILE,
        Ingress::Tun,
        &[sec],
        PipelineCompileContext {
            pipeline_order: cfg.routing_pipeline_order,
            pinned_len: seg.pinned_len,
            global_site_len: seg.global_site_len,
            app_scoped_site_rules: &cfg.browser_site_rules,
        },
    )
    .unwrap()
    .unwrap();
    let compiled = parse_profile(&compiled_str).unwrap();

    // Secondary profile namespace must be synthesized ONCE and reused across global & app rules.
    let proxies = compiled["proxies"].as_sequence().unwrap();
    let sub_entries: Vec<_> = proxies
        .iter()
        .filter(|p| {
            p["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("peko-sub-") && n.ends_with("-entry"))
        })
        .collect();
    assert_eq!(sub_entries.len(), 1);
    let sub_entry_name = sub_entries[0]["name"].as_str().unwrap();
    let sub_nodes: Vec<_> = proxies
        .iter()
        .filter(|p| {
            p["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("peko-sub-") && n.ends_with("-SecNode"))
        })
        .collect();
    assert_eq!(sub_nodes.len(), 1);

    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    // Ordering invariant: ExactPath (msedge.exe) precedes synthesized ProcessName carriers (msedge.exe, firefox.exe).
    let exact_pos = routes
        .iter()
        .position(|r| r.contains(r"Apps\\Edge\\msedge\.exe"))
        .unwrap();
    let carrier_pos = routes
        .iter()
        .position(|r| r.contains(r"(?:.*[/\\])?msedge\.exe"))
        .unwrap();
    assert!(exact_pos < carrier_pos);
    assert!(routes.iter().any(|r| r.contains("firefox\\.exe")));

    let sub_for = |idx: usize| -> Vec<&str> {
        let entry = routes[idx].rsplit_once(',').unwrap().1;
        let sub_name = proxies
            .iter()
            .find(|p| p["name"].as_str() == Some(entry))
            .unwrap()["target-sub-rule"]
            .as_str()
            .unwrap();
        compiled["sub-rules"][sub_name]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };
    assert_eq!(
        sub_for(exact_pos),
        vec![
            &format!("DOMAIN,app-sec.test,{sub_entry_name}"),
            &format!("DOMAIN,global-sec.test,{sub_entry_name}"),
            "MATCH,DIRECT",
        ]
    );
    assert_eq!(
        sub_for(carrier_pos),
        vec![
            &format!("DOMAIN,app-sec.test,{sub_entry_name}"),
            &format!("DOMAIN,global-sec.test,{sub_entry_name}"),
            "MATCH,Proxy",
        ]
    );
}

#[test]
fn five_block_pipeline_orders_and_follow_vs_force_semantics_are_exact() {
    use crate::config::runtime_config_with_secondary_segments;
    use crate::desktop_application_rules::{
        DefaultOutbound, Ingress, PipelineCompileContext, runtime_for_ingress_with_pipeline,
    };
    use crate::rule_manager::{BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope};

    let primary = "proxies:\n  - {name: Leaf, type: socks5, server: 10.0.0.1, port: 1080}\n\
                   proxy-groups:\n  - {name: Main, type: select, proxies: [Leaf, DIRECT]}\n\
                   rules:\n  - GEOSITE,cn,DIRECT\n  - DOMAIN,sub-proxy.test,Main\n  - MATCH,Main\n";
    let leaf = targets(primary)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "Leaf")
        .unwrap();

    let site_rules = vec![
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(1).to_string(),
            rule: "DOMAIN,pinned.test,DIRECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::Pinned,
        },
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(2).to_string(),
            rule: "DOMAIN,global.test,REJECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::Global,
        },
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(3).to_string(),
            rule: "DOMAIN,app-site.test,Main".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::App {
                app: "app.exe".into(),
            },
        },
        BrowserSiteRule {
            id: uuid::Uuid::from_u128(4).to_string(),
            rule: "DOMAIN,app-follow.test,DIRECT".into(),
            enabled: true,
            target: Some(Target::default()),
            scope: SiteRuleScope::App {
                app: "app.exe".into(),
            },
        },
    ];

    for order in RoutingPipelineOrder::ALL {
        let mut app_follow_rules = Rule::exact(r"C:\Apps\follow\app.exe", leaf.clone(), true);
        app_follow_rules.route_mode = RouteMode::FollowRules;

        let mut app_force = Rule::exact(r"C:\Apps\force\app.exe", leaf.clone(), true);
        app_force.route_mode = RouteMode::ForceOutbound;

        // ExactPath(Follow) with AppSite over ProcessName(Reject) must NOT simplify to PASS!
        let narrow_follow_with_app_site =
            Rule::exact(r"C:\Apps\narrow\app.exe", Target::default(), true);
        let broad_reject = Rule {
            image_path: "app.exe".into(),
            match_mode: MatchMode::ProcessName,
            match_directory: None,
            target: Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            reject_missing: true,
            group: None,
            route_mode: RouteMode::default(),
            custom_rules: Vec::new(),
        };

        // Pure ForceOutbound without AppSite: verifies fast path vs rematch gating with non-empty Pinned/GlobalSite.
        let mut pure_force = Rule::exact(r"C:\Apps\pure.exe", leaf.clone(), true);
        pure_force.route_mode = RouteMode::ForceOutbound;

        let mut cfg = Settings {
            routing_pipeline_order: order,
            browser_site_rules: site_rules.clone(),
            ..Default::default()
        };
        cfg.desktop_application_rules.insert(
            PROFILE.into(),
            Arc::new(vec![
                app_follow_rules,
                app_force,
                narrow_follow_with_app_site,
                broad_reject,
                pure_force,
            ]),
        );
        cfg.desktop_application_default_outbound.insert(
            PROFILE.into(),
            DefaultOutbound {
                target: Target {
                    kind: TargetKind::Direct,
                    ..Default::default()
                },
                reject_missing: true,
                route_mode: RouteMode::ForceOutbound,
            },
        );

        let seg = runtime_config_with_secondary_segments(
            primary,
            &cfg,
            None,
            false,
            None,
            None,
            None,
            Some(PROFILE),
            &[],
        )
        .unwrap();
        assert_eq!((seg.pinned_len, seg.global_site_len), (1, 1));
        let ordinary_yaml = yaml_serde::to_string(&seg.mapping).unwrap();
        let compiled_str = runtime_for_ingress_with_pipeline(
            primary,
            &ordinary_yaml,
            &cfg,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext {
                pipeline_order: order,
                pinned_len: seg.pinned_len,
                global_site_len: seg.global_site_len,
                app_scoped_site_rules: &cfg.browser_site_rules,
            },
        )
        .unwrap()
        .unwrap();
        let compiled = parse_profile(&compiled_str).unwrap();
        let proxies = compiled["proxies"].as_sequence().unwrap();
        let routes: Vec<&str> = compiled[RULES]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        let sub_for = |needle: &str| -> Vec<&str> {
            let entry = routes
                .iter()
                .find(|r| r.contains(needle) && !r.ends_with(",REJECT"))
                .unwrap()
                .rsplit_once(',')
                .unwrap()
                .1;
            assert!(
                entry.ends_with("-entry"),
                "expected rematch entry for {needle} in {order:?}, got {entry}"
            );
            let sub_name = proxies
                .iter()
                .find(|p| p["name"].as_str() == Some(entry))
                .unwrap()["target-sub-rule"]
                .as_str()
                .unwrap();
            compiled["sub-rules"][sub_name]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect()
        };

        // main_entry tail matches pipeline order: GlobalSiteBeforeAppSite omits GlobalSite (already ran before AppSite).
        let expected_main = match order {
            RoutingPipelineOrder::Default | RoutingPipelineOrder::AppDefaultBeforeGlobalSite => {
                vec![
                    "DOMAIN,global.test,REJECT",
                    "GEOSITE,cn,DIRECT",
                    "DOMAIN,sub-proxy.test,Main",
                    "MATCH,Main",
                ]
            }
            RoutingPipelineOrder::GlobalSiteBeforeAppSite => {
                vec![
                    "GEOSITE,cn,DIRECT",
                    "DOMAIN,sub-proxy.test,Main",
                    "MATCH,Main",
                ]
            }
        };
        let actual_main: Vec<&str> = compiled["sub-rules"]["peko-app-main-rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(actual_main, expected_main, "{order:?}");

        // FollowRules must NEVER rewrite Pinned, AppSite, or GlobalSite; ONLY Subscription is rewritten to Leaf.
        let follow_block = sub_for("follow\\\\app\\.exe");
        let expected_follow = match order {
            RoutingPipelineOrder::Default | RoutingPipelineOrder::AppDefaultBeforeGlobalSite => {
                vec![
                    "DOMAIN,pinned.test,DIRECT",
                    "DOMAIN,app-site.test,Main",
                    "DOMAIN,app-follow.test,peko-app-main-entry",
                    "DOMAIN,global.test,REJECT",
                    "GEOSITE,cn,DIRECT",
                    "DOMAIN,sub-proxy.test,Leaf",
                    "MATCH,Leaf",
                ]
            }
            RoutingPipelineOrder::GlobalSiteBeforeAppSite => vec![
                "DOMAIN,pinned.test,DIRECT",
                "DOMAIN,global.test,REJECT",
                "DOMAIN,app-site.test,Main",
                "DOMAIN,app-follow.test,peko-app-main-entry",
                "GEOSITE,cn,DIRECT",
                "DOMAIN,sub-proxy.test,Leaf",
                "MATCH,Leaf",
            ],
        };
        assert_eq!(follow_block, expected_follow, "{order:?}");

        // ForceOutbound truncates Subscription, and in AppDefaultBeforeGlobalSite also truncates GlobalSite.
        let force_block = sub_for("force\\\\app\\.exe");
        let expected_force = match order {
            RoutingPipelineOrder::Default => vec![
                "DOMAIN,pinned.test,DIRECT",
                "DOMAIN,app-site.test,Main",
                "DOMAIN,app-follow.test,peko-app-main-entry",
                "DOMAIN,global.test,REJECT",
                "MATCH,Leaf",
            ],
            RoutingPipelineOrder::AppDefaultBeforeGlobalSite => vec![
                "DOMAIN,pinned.test,DIRECT",
                "DOMAIN,app-site.test,Main",
                "DOMAIN,app-follow.test,peko-app-main-entry",
                "MATCH,Leaf",
            ],
            RoutingPipelineOrder::GlobalSiteBeforeAppSite => vec![
                "DOMAIN,pinned.test,DIRECT",
                "DOMAIN,global.test,REJECT",
                "DOMAIN,app-site.test,Main",
                "DOMAIN,app-follow.test,peko-app-main-entry",
                "MATCH,Leaf",
            ],
        };
        assert_eq!(force_block, expected_force, "{order:?}");

        // Narrow Follow with AppSite builds rematch block instead of emitting PASS.
        let narrow_block = sub_for("narrow\\\\app\\.exe");
        assert!(narrow_block.contains(&"DOMAIN,app-site.test,Main"));
        assert!(narrow_block.ends_with(&["MATCH,Main"]));

        // Pure ForceOutbound & DefaultOutbound cannot fast-path while Pinned is non-empty!
        assert_eq!(
            sub_for("pure\\.exe"),
            vec![
                "DOMAIN,pinned.test,DIRECT",
                "DOMAIN,global.test,REJECT",
                "MATCH,Leaf"
            ]
            .into_iter()
            .filter(|line| {
                order != RoutingPipelineOrder::AppDefaultBeforeGlobalSite
                    || *line != "DOMAIN,global.test,REJECT"
            })
            .collect::<Vec<_>>()
        );
        let default_route = routes
            .iter()
            .find(|r| r.starts_with("IN-TYPE,TUN,") && !r.ends_with(",REJECT"))
            .unwrap();
        let default_entry = default_route.rsplit_once(',').unwrap().1;
        assert!(default_entry.ends_with("-entry"));
    }

    // Fast path IS used when Pinned and AppSite are empty and order is AppDefaultBeforeGlobalSite with non-empty GlobalSite.
    let mut fast_cfg = Settings {
        routing_pipeline_order: RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
        browser_site_rules: vec![BrowserSiteRule {
            id: uuid::Uuid::from_u128(9).to_string(),
            rule: "DOMAIN,global.test,REJECT".into(),
            enabled: true,
            target: None,
            scope: SiteRuleScope::Global,
        }],
        ..Default::default()
    };
    let mut fast_rule = Rule::exact(r"C:\Apps\fast.exe", leaf, true);
    fast_rule.route_mode = RouteMode::ForceOutbound;
    fast_cfg
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![fast_rule]));
    let fast_seg = runtime_config_with_secondary_segments(
        primary,
        &fast_cfg,
        None,
        false,
        None,
        None,
        None,
        Some(PROFILE),
        &[],
    )
    .unwrap();
    assert_eq!((fast_seg.pinned_len, fast_seg.global_site_len), (0, 1));
    let fast_ordinary = yaml_serde::to_string(&fast_seg.mapping).unwrap();
    let fast_compiled = parse_profile(
        &runtime_for_ingress_with_pipeline(
            primary,
            &fast_ordinary,
            &fast_cfg,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext {
                pipeline_order: fast_cfg.routing_pipeline_order,
                pinned_len: fast_seg.pinned_len,
                global_site_len: fast_seg.global_site_len,
                app_scoped_site_rules: &fast_cfg.browser_site_rules,
            },
        )
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    assert!(
        fast_compiled[RULES][0].as_str().unwrap().ends_with(",Leaf"),
        "AppDefaultBeforeGlobalSite with empty Pinned/AppSite can fast-path ForceOutbound"
    );
    assert!(!fast_compiled.contains_key("sub-rules"));
}

#[test]
fn narrow_follow_without_app_site_emits_pass_over_broader_follow_with_custom_rules() {
    let mut broad_follow_custom = Rule {
        image_path: "app.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
        group: None,
        route_mode: RouteMode::default(),
        custom_rules: vec![AppCustomRule {
            kind: "DOMAIN".into(),
            value: "ads.test".into(),
            target: Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            reject_missing: true,
        }],
    };
    let narrow_follow = Rule::exact(r"C:\Apps\clean\app.exe", Target::default(), true);
    let mut cfg = Settings::default();
    cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![broad_follow_custom.clone(), narrow_follow]),
    );
    let compiled = compile(SOURCE, &cfg, true);
    let routes: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(routes[0].contains(r"clean\\app\.exe") && routes[0].ends_with(",PASS"));
    broad_follow_custom.custom_rules.clear();
}

#[test]
fn application_proxy_mode_off_whitelist_and_blacklist_compile_as_specified() {
    use super::{
        ApplicationProxyMode, DefaultOutbound, Ingress, PipelineCompileContext,
        is_active_for_settings, referenced_secondary_profiles_for_settings,
        runtime_for_ingress_with_pipeline,
    };
    let raw = "\
proxies:
  - { name: LeafA, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: pass }
proxy-groups:
  - { name: Proxy, type: select, proxies: [LeafA] }
rules:
  - DOMAIN,global.example,Proxy
  - MATCH,Proxy
";
    let leaf = targets(raw)
        .unwrap()
        .into_iter()
        .find(|t| t.kind == TargetKind::Node && t.name == "LeafA")
        .unwrap();
    let app_follow = Rule::exact(r"C:\Apps\follow.exe", Target::default(), true);
    let app_direct = Rule::exact(
        r"C:\Apps\was-direct.exe",
        Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        true,
    );
    let app_node = Rule::exact(r"C:\Apps\node.exe", leaf.clone(), true);

    // Off disables saved rules and default outbound without emitting local-application-rules.
    let mut off_cfg = Settings {
        desktop_application_proxy_mode: ApplicationProxyMode::Off,
        ..Settings::default()
    };
    off_cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![app_node.clone(), app_follow.clone()]),
    );
    off_cfg.desktop_application_default_outbound.insert(
        PROFILE.into(),
        DefaultOutbound {
            target: Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            reject_missing: true,
            route_mode: RouteMode::default(),
        },
    );
    assert!(!is_active_for_settings(&off_cfg, PROFILE));
    assert!(
        runtime_for_ingress_with_pipeline(
            raw,
            raw,
            &off_cfg,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext::default(),
        )
        .unwrap()
        .is_none()
    );

    // Whitelist with empty list still forces every app DIRECT.
    let empty_wl = Settings {
        desktop_application_proxy_mode: ApplicationProxyMode::Whitelist,
        ..Settings::default()
    };
    assert!(is_active_for_settings(&empty_wl, PROFILE));
    let compiled_empty_wl = parse_profile(
        &runtime_for_ingress_with_pipeline(
            raw,
            raw,
            &empty_wl,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext::default(),
        )
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    let empty_routes: Vec<&str> = compiled_empty_wl[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(empty_routes, vec!["IN-TYPE,TUN,DIRECT"]);

    // Whitelist with Follow / Direct / Node: listed Direct becomes Follow(PASS), unlisted go DIRECT.
    let mut wl_cfg = Settings {
        desktop_application_proxy_mode: ApplicationProxyMode::Whitelist,
        ..Settings::default()
    };
    wl_cfg.desktop_application_rules.insert(
        PROFILE.into(),
        Arc::new(vec![
            app_follow.clone(),
            app_direct.clone(),
            app_node.clone(),
        ]),
    );
    let compiled_wl = parse_profile(
        &runtime_for_ingress_with_pipeline(
            raw,
            raw,
            &wl_cfg,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext {
                global_site_len: 1,
                ..PipelineCompileContext::default()
            },
        )
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    let wl_routes: Vec<&str> = compiled_wl[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        wl_routes
            .iter()
            .any(|r| r.contains("follow") && r.ends_with(",PASS"))
    );
    assert!(
        wl_routes
            .iter()
            .any(|r| r.contains(r"was\-direct") && r.ends_with(",PASS"))
    );
    assert!(wl_routes.iter().any(|r| r.contains("node")));
    assert_eq!(
        wl_routes.last().copied(),
        Some("IN-TYPE,TUN,DIRECT"),
        "whitelist must emit direct catch-all bypassing global site rules"
    );

    // Blacklist with empty list emits nothing.
    let empty_bl = Settings {
        desktop_application_proxy_mode: ApplicationProxyMode::Blacklist,
        ..Settings::default()
    };
    assert!(!is_active_for_settings(&empty_bl, PROFILE));
    assert!(
        runtime_for_ingress_with_pipeline(
            raw,
            raw,
            &empty_bl,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext::default(),
        )
        .unwrap()
        .is_none()
    );

    // Blacklist forces listed apps (even with proxy node target) DIRECT, no trailing catch-all.
    let mut bl_cfg = Settings {
        desktop_application_proxy_mode: ApplicationProxyMode::Blacklist,
        ..Settings::default()
    };
    let mut node_with_custom = app_node.clone();
    node_with_custom.custom_rules.push(AppCustomRule {
        kind: "DOMAIN".into(),
        value: "proxy.test".into(),
        target: leaf,
        reject_missing: true,
    });
    bl_cfg
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![node_with_custom]));
    assert!(is_active_for_settings(&bl_cfg, PROFILE));
    assert!(referenced_secondary_profiles_for_settings(&bl_cfg, PROFILE).is_empty());
    let compiled_bl = parse_profile(
        &runtime_for_ingress_with_pipeline(
            raw,
            raw,
            &bl_cfg,
            PROFILE,
            Ingress::Tun,
            &[],
            PipelineCompileContext {
                global_site_len: 1,
                ..PipelineCompileContext::default()
            },
        )
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    let bl_routes: Vec<&str> = compiled_bl[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(bl_routes.len(), 1);
    assert!(bl_routes[0].contains("node") && bl_routes[0].ends_with(",DIRECT"));
    assert!(!compiled_bl.contains_key("sub-rules"));
}
