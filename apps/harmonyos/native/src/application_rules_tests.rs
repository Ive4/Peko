use super::*;
use peko_client_core::config::Settings;

const SOURCE: &str = "proxies: [{name: Node, type: socks5, server: example.test, port: 1080}]\nproxy-groups: [{name: Group, type: select, proxies: [Node]}]\nrules: ['MATCH,DIRECT']\n";

#[test]
fn harmony_owner_capability_requires_api_and_permission() {
    for (api, network, bundles, complete, core, expected) in [
        (22, true, true, true, true, false),
        (23, false, true, true, true, false),
        (23, true, false, true, true, false),
        (23, true, true, false, true, false),
        (23, true, true, true, false, false),
        (23, true, true, true, true, true),
    ] {
        assert_eq!(
            OwnerCapability {
                api,
                network_permission: network,
                bundle_permission: bundles,
                complete_mapping: complete
            }
            .authorized(core),
            expected
        );
    }
}

#[test]
fn harmony_application_outbound_preserves_policy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = root.join(crate::profile::IMPORTED_PROFILE);
    std::fs::create_dir_all(source.parent().unwrap()).unwrap();
    std::fs::write(&source, SOURCE).unwrap();
    let original = editor(root).unwrap();
    let make_rule = |name: &str, package: &str, reject_missing| Rule {
        package: package.into(),
        target: original
            .targets
            .iter()
            .find(|target| target.name == name)
            .unwrap()
            .clone(),
        reject_missing,
        group: None,
    };
    let rules = vec![
        make_rule("Node", "test.node", true),
        make_rule("Group", "test.group", false),
    ];
    let request = SaveRules {
        profile_id: original.version.profile_id.clone(),
        expected_source_digest: original.version.source_digest.clone(),
        expected_rules_revision: original.version.rules_revision.clone(),
        rules: rules.clone(),
    };
    let commits = std::thread::scope(|threads| {
        let concurrent = request.clone();
        let other = threads.spawn(move || save(root, concurrent).unwrap());
        let first = save(root, request.clone()).unwrap();
        usize::from(first.is_some()) + usize::from(other.join().unwrap().is_some())
    });
    assert_eq!(commits, 1);
    let saved = editor(root).unwrap();
    assert_eq!(saved.rules, rules);
    assert!(save(root, request).unwrap().is_none());
    assert!(current(root, &saved.version).unwrap());

    let scope = Scope {
        mode: ScopeMode::Only,
        app_ids: ["test.node".into()].into(),
    };
    let (_, fallback, _, policy) = crate::profile::prepare_saved_with_owners(root, &scope).unwrap();
    assert_eq!(policy.version, Some(saved.version.clone()));
    assert!(policy.owner_policies.contains_key("test.node"));
    assert!(!policy.owner_policies.contains_key("test.group"));
    assert!(!fallback.contains("PROCESS-NAME-REGEX"));
    let generation = "0123456789abcdef0123456789abcdef";
    crate::receipt::reserve(root, generation, crate::scope::ScopeCandidate::default()).unwrap();
    let mut lease = crate::receipt::Lease::begin(root, generation).unwrap();
    lease.publish_ready(policy.version).unwrap();
    let receipt = crate::receipt::read_receipt(root).unwrap().unwrap();
    assert_eq!(
        receipt.applied_application_rules,
        Some(saved.version.clone())
    );
    lease.publish(crate::receipt::Phase::Stopping).unwrap();
    let receipt = crate::receipt::read_receipt(root).unwrap().unwrap();
    assert_eq!(receipt.applied_application_rules, None);
    let prefs = Settings::default();
    let output = project(SOURCE, SOURCE, &prefs, &rules, true).unwrap().0;
    assert!(output.contains(r"PROCESS-NAME-REGEX,(?-i:^test\.node$)"));
    assert!(output.contains(r"PROCESS-NAME-REGEX,(?-i:^test\.group$)"));
    assert!(output.contains("MATCH,DIRECT"));
    assert_eq!(
        project(SOURCE, SOURCE, &prefs, &rules, false).unwrap().0,
        SOURCE
    );
    for mode in ["direct", "global"] {
        let prefs = Settings {
            run_mode: mode.into(),
            ..prefs.clone()
        };
        assert_eq!(
            project(SOURCE, SOURCE, &prefs, &rules, true).unwrap().0,
            SOURCE
        );
    }
    let duplicate = SOURCE.replace(
        "port: 1080}]",
        "port: 1080}, {name: Node, type: socks5, server: other.test, port: 1081}]",
    );
    let guarded = project(&duplicate, &duplicate, &prefs, &rules, true).unwrap();
    assert_eq!(
        guarded.1.get("test.node").map(String::as_str),
        Some("REJECT")
    );
    assert!(
        !available_targets(&duplicate)
            .unwrap()
            .iter()
            .any(|target| target.name == "Node")
    );
    let reserved = SOURCE.replace("Node", "DIRECT");
    assert!(
        !available_targets(&reserved)
            .unwrap()
            .iter()
            .any(|target| target.name == "DIRECT")
    );
    const MODULE: &str = "{name: local, enabled: true, rules: ['MATCH,REJECT']}";
    let with_module = format!("{SOURCE}profile-modules: [{MODULE}]\n");
    let (module_yaml, _) = project(&with_module, &with_module, &prefs, &rules, true).unwrap();
    let module_yaml: yaml_serde::Value = yaml_serde::from_str(&module_yaml).unwrap();
    assert!(
        module_yaml["profile-modules"][0]["rules"][0]
            .as_str()
            .unwrap()
            .contains("PROCESS-NAME-REGEX")
    );
    assert_eq!(module_yaml["rules"][0].as_str(), Some("MATCH,DIRECT"));

    let protected = Settings {
        active_profile: Some("01234567-89ab-4def-8123-456789abcdef".into()),
        claude_protection: Some(Arc::new(peko_client_core::protection::Protection::new(
            "01234567-89ab-4def-8123-456789abcdef".into(),
            "Fixture".into(),
            peko_client_core::protection::Previous {
                mode: "rule".into(),
                proxy_mode: peko_client_core::model::ProxyMode::Tun,
                selectors: Default::default(),
            },
        ))),
        ..prefs.clone()
    };
    assert_eq!(
        project(SOURCE, SOURCE, &protected, &rules, true).unwrap().0,
        SOURCE
    );
    let store = Store::at(root.into()).unwrap();
    store.save_settings(&protected).unwrap();
    assert!(!current(root, &saved.version).unwrap());
    let replace = SaveRules {
        profile_id: saved.version.profile_id.clone(),
        expected_source_digest: saved.version.source_digest.clone(),
        expected_rules_revision: saved.version.rules_revision.clone(),
        rules: Vec::new(),
    };
    assert!(save(root, replace).is_err());
    store.save_settings(&prefs).unwrap();
    let updated = SOURCE
        .replace("1080", "1081")
        .replace("Group", "ChangedGroup");
    let missing = project(&updated, &updated, &prefs, &rules, true).unwrap().0;
    assert!(missing.contains(r"PROCESS-NAME-REGEX,(?-i:^test\.node$))),REJECT"));
    assert!(!missing.contains(r"PROCESS-NAME-REGEX,(?-i:^test\.group$)"));
    let saved = editor(root).unwrap();
    std::fs::write(&source, &updated).unwrap();
    let stale = SaveRules {
        profile_id: saved.version.profile_id,
        expected_source_digest: saved.version.source_digest,
        expected_rules_revision: saved.version.rules_revision,
        rules: Vec::new(),
    };
    assert!(save(root, stale.clone()).unwrap().is_none());
    let mut disallowed = stale;
    disallowed.expected_source_digest = editor(root).unwrap().version.source_digest;
    let mut provider_rule = rules[0].clone();
    provider_rule.target.provider = "provider".into();
    disallowed.rules.push(provider_rule);
    assert!(save(root, disallowed).is_err());
}
