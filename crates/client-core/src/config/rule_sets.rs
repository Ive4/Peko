use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path},
};

pub use super::rule_set_catalog::*;
use anyhow::{Context, Result, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use yaml_serde::{Mapping, Value};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct RuleSetId(pub Uuid);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RuleSetSource {
    Https(#[serde(with = "https_url")] Url),
    LocalSnapshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Format {
    Yaml,
    Text,
    Mrs,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Text => "text",
            Self::Mrs => "mrs",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Behavior {
    Domain,
    IpCidr,
    Classical,
}

impl Behavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleSet {
    pub id: RuleSetId,
    pub label: String,
    pub source: RuleSetSource,
    pub format: Format,
    pub behavior: Behavior,
    pub revision: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
}

impl RuleSet {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (self.format, self.behavior) != (Format::Mrs, Behavior::Classical),
            "规则集 {} 的 MRS 格式仅支持 domain 和 ipcidr",
            self.id.0
        );
        if let RuleSetSource::Https(url) = &self.source {
            ensure!(
                url.scheme() == "https" && url.has_host(),
                "规则集 {} 的来源必须是 HTTPS URL",
                self.id.0
            );
        }
        if let Some(preset) = &self.preset {
            ensure!(
                !preset.trim().is_empty() && !preset.chars().any(char::is_control),
                "规则集 {} 的预设标识无效",
                self.id.0
            );
        }
        Ok(())
    }

    pub fn snapshot_path(&self) -> String {
        let suffix = self
            .revision
            .map(|digest| {
                format!(
                    "-{}",
                    digest
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                )
            })
            .unwrap_or_default();
        format!("./rule-sets/{}{suffix}.{}", self.id.0, self.format.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    pub set_id: RuleSetId,
    pub target: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleSetBatchImportResult {
    pub imported: Vec<RuleSetId>,
    pub reused: Vec<RuleSetId>,
    pub skipped_unchanged: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleSetRefreshFailure {
    pub id: RuleSetId,
    pub label: String,
    pub error: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleSetRefreshAllResult {
    pub updated: usize,
    pub unchanged: usize,
    pub failed: Vec<RuleSetRefreshFailure>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RuleSetView<'a> {
    pub sets: &'a [RuleSet],
    pub bindings: &'a [Binding],
}

fn relative_provider_path(path: &str) -> Option<String> {
    let mut parts = Vec::new();
    for component in Path::new(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Normal(part) => parts.push(part.to_str()?),
            _ => return None,
        }
    }

    let mut path = parts.join("/");
    if cfg!(windows) {
        path.make_ascii_lowercase();
    }
    Some(path)
}

fn existing_provider_paths(map: &Mapping) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for section in ["rule-providers", "proxy-providers"] {
        let Some(providers) = map.get(section).and_then(Value::as_mapping) else {
            continue;
        };
        for (name, provider) in providers {
            let Some(kind @ ("file" | "http")) = provider.get("type").and_then(Value::as_str)
            else {
                continue;
            };
            let path = provider
                .get("path")
                .and_then(Value::as_str)
                .and_then(relative_provider_path);
            if let Some(path) = path {
                paths.insert(path);
            } else if provider.get("path").is_none_or(Value::is_null)
                && let Some(name) = name.as_str()
            {
                // Match the pinned Meow cache defaults for file-backed providers.
                let implicit = match (section, kind) {
                    ("rule-providers", _) => {
                        format!("rule-providers/{name}.yaml")
                    }
                    ("proxy-providers", "http") => format!("provider_{name}.yaml"),
                    _ => continue,
                };
                paths.extend(relative_provider_path(&implicit));
            }
        }
    }
    paths
}

pub fn parse_managed_yaml(raw: &str) -> Result<Value> {
    // Match Meow 0.30.0-f3 config parsing, including its depth bound and stack.
    std::thread::scope(|scope| {
        let parser = std::thread::Builder::new()
            .name("managed-config-yaml".into())
            .stack_size(8 << 20)
            .spawn_scoped(scope, move || {
                let options = serde_saphyr::options! {
                    strict_booleans: true,
                    reject_unsupported_tags: true,
                    ignore_binary_tag_for_string: true,
                    non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
                    budget: serde_saphyr::budget! { max_depth: 32 },
                };
                serde_saphyr::from_str_with_options(raw, options)
            })
            .context("无法启动 YAML 配置解析线程")?;
        parser
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .context("YAML 配置格式错误")
    })
}

pub fn serialize_managed_yaml(map: &Mapping) -> Result<String> {
    // The serializer quotes literal merge-key names such as a provider named "<<".
    let options = serde_saphyr::ser_options! { folded_wrap_chars: usize::MAX };
    serde_saphyr::to_string_with_options(map, options).context("无法序列化候选 YAML 配置")
}

// Final host payloads opt in explicitly. User-supplied YAML comments are discarded by the compiler.
pub const MANAGED_HEADER: &str = "# Peko managed rule sets\n";

pub fn emit_managed_payload(map: &Mapping) -> Result<String> {
    Ok(format!("{MANAGED_HEADER}{}", serialize_managed_yaml(map)?))
}

/// Recheck the privileged ingress after copying files into the helper-owned private directory.
pub fn private_snapshot_payload(bytes: &[u8], original: &Path) -> Result<String> {
    let managed = bytes.starts_with(MANAGED_HEADER.as_bytes());
    let mut config: Mapping = if managed {
        match parse_managed_yaml(std::str::from_utf8(bytes)?)? {
            Value::Mapping(map) => map,
            _ => anyhow::bail!("Invalid runtime mapping"),
        }
    } else {
        yaml_serde::from_slice(bytes)?
    };
    super::ingress::privileged(&mut config)?;
    super::ingress::provider_paths(&mut config, original)?;
    if managed {
        emit_managed_payload(&config)
    } else {
        Ok(yaml_serde::to_string(&config)?)
    }
}

/// Parse the config at native engine ingress, after the host has compiled it.
pub fn parse_compiled_payload(raw: &str) -> Result<Value> {
    if raw.starts_with(MANAGED_HEADER) {
        parse_managed_yaml(raw)
    } else {
        let mut value: Value = yaml_serde::from_str(raw)?;
        value.apply_merge()?;
        Ok(value)
    }
}

pub fn is_snapshot_file(path: &Path) -> bool {
    if path.parent() != Some(Path::new("rule-sets"))
        || !matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("yaml" | "text" | "mrs")
        )
    {
        return false;
    }
    let Some((id, digest)) = path
        .file_stem()
        .and_then(|s| s.to_str())
        .and_then(|s| s.rsplit_once('-'))
    else {
        return false;
    };
    Uuid::parse_str(id).is_ok_and(|value| value.to_string() == id)
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Inject into a mapping parsed with YAML merges already resolved.
pub fn inject_rule_sets(map: &mut Mapping, view: RuleSetView<'_>) -> Result<()> {
    if view.bindings.is_empty() {
        return Ok(());
    }

    let mut sets = BTreeMap::new();
    for set in view.sets {
        ensure!(
            sets.insert(set.id, set).is_none(),
            "规则集 ID 重复：{}",
            set.id.0
        );
        set.validate()?;
    }
    let existing_providers = map
        .get("rule-providers")
        .filter(|value| !value.is_null())
        .map(|value| value.as_mapping().context("rule-providers 必须是配置对象"))
        .transpose()?;
    let existing_paths = existing_provider_paths(map);
    let targets: BTreeSet<_> = ["proxies", "proxy-groups"]
        .into_iter()
        .filter_map(|key| map.get(key).and_then(Value::as_sequence))
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .chain([
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "COMPATIBLE",
            "PASS",
            "PASS-RULE",
            "GLOBAL",
        ])
        .collect();

    let mut new_providers = Mapping::new();
    let mut new_rules = Vec::with_capacity(view.bindings.len());
    for binding in view.bindings {
        let set = sets
            .get(&binding.set_id)
            .with_context(|| format!("规则集不存在：{}", binding.set_id.0))?;
        let target = binding.target.as_str();
        ensure!(
            !target.is_empty()
                && target == target.trim()
                && !target.contains([',', '\r', '\n', '\0'])
                && targets.contains(target),
            "规则集 {} 的目标策略无效：{target}",
            set.id.0
        );
        let key = format!("peko-set-{}", set.id.0);
        ensure!(
            !existing_providers.is_some_and(|providers| providers.contains_key(&key)),
            "受管规则集与现有 provider 键冲突：{key}"
        );
        let path = set.snapshot_path();
        ensure!(
            !existing_paths.contains(path.trim_start_matches("./")),
            "受管规则集快照路径与现有 provider 冲突：{path}"
        );
        new_providers
            .entry(Value::from(key.as_str()))
            .or_insert_with(|| {
                Value::Mapping(Mapping::from_iter([
                    ("type".into(), "file".into()),
                    ("path".into(), path.into()),
                    ("format".into(), set.format.as_str().into()),
                    ("behavior".into(), set.behavior.as_str().into()),
                ]))
            });
        new_rules.push(Value::from(format!("RULE-SET,{key},{target}")));
    }

    let rules = map.entry(Value::from("rules")).or_insert(Value::Null);
    if rules.is_null() {
        *rules = Value::Sequence(Vec::new());
    }
    let rules = rules
        .as_sequence_mut()
        .context("订阅 rules 必须是规则列表")?;
    let fallback = rules
        .iter()
        .position(|rule| {
            rule.as_str()
                .and_then(|text| text.split_once(','))
                .is_some_and(|(kind, _)| matches!(kind.trim(), "MATCH" | "Match"))
        })
        .unwrap_or(rules.len());
    rules.splice(fallback..fallback, new_rules);

    let providers = map
        .entry(Value::from("rule-providers"))
        .or_insert(Value::Null);
    if let Some(providers) = providers.as_mapping_mut() {
        providers.extend(new_providers);
    } else {
        *providers = Value::Mapping(new_providers);
    }
    Ok(())
}

mod https_url {
    use super::*;
    pub fn serialize<S: serde::Serializer>(url: &Url, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(url.as_str())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Url, D::Error> {
        Url::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        Settings, overrides::GlobalOverride, runtime_config_with_override,
        runtime_config_with_rule_sets,
    };
    use super::*;

    const PROFILE: &str = "
proxies: [{name: node, type: direct}]
proxy-groups: [{name: 选择, type: select, proxies: [DIRECT]}]
rules:
  - DOMAIN,lan.example.test,DIRECT
  - MATCH,选择
  - MATCH,DIRECT
";

    fn settings() -> Settings {
        Settings {
            secret: "fixed-test-secret".into(),
            dns_override: false,
            ..Settings::default()
        }
    }

    fn rule_set(id: u128, format: Format, behavior: Behavior) -> RuleSet {
        RuleSet {
            id: RuleSetId(Uuid::from_u128(id)),
            label: "../same label".into(),
            source: RuleSetSource::LocalSnapshot,
            format,
            behavior,
            revision: None,
            preset: None,
        }
    }

    fn binding(set: &RuleSet, target: &str) -> Binding {
        Binding {
            set_id: set.id,
            target: target.to_owned(),
        }
    }

    #[test]
    fn rule_sets_insert_before_match_and_prevent_key_collision() {
        let sets = [
            RuleSet {
                source: RuleSetSource::Https(
                    Url::parse("https://rules.example.test/ignored.txt").unwrap(),
                ),
                ..rule_set(1, Format::Yaml, Behavior::Domain)
            },
            rule_set(2, Format::Text, Behavior::Classical),
            rule_set(3, Format::Mrs, Behavior::IpCidr),
        ];
        let bindings = [
            binding(&sets[0], "选择"),
            binding(&sets[1], "DIRECT"),
            binding(&sets[2], "node"),
            binding(&sets[1], "选择"),
        ];
        let view = RuleSetView {
            sets: &sets,
            bindings: &bindings,
        };
        let compile = |raw, overlay| {
            runtime_config_with_rule_sets(raw, &settings(), None, false, overlay, Some(view))
        };
        let result: Value = yaml_serde::from_str(&compile(PROFILE, None).unwrap()).unwrap();
        let keys = sets.each_ref().map(|set| format!("peko-set-{}", set.id.0));
        let rules = result["rules"].as_sequence().unwrap();
        assert_eq!(rules[0], "DOMAIN,lan.example.test,DIRECT");
        assert_eq!(rules[1], format!("RULE-SET,{},选择", keys[0]));
        assert_eq!(rules[2], format!("RULE-SET,{},DIRECT", keys[1]));
        assert_eq!(rules[3], format!("RULE-SET,{},node", keys[2]));
        assert_eq!(rules[4], format!("RULE-SET,{},选择", keys[1]));
        assert_eq!(rules[5], "MATCH,选择");
        assert_eq!(rules[6], "MATCH,DIRECT");
        let providers = result["rule-providers"].as_mapping().unwrap();
        assert_eq!(providers.len(), 3);
        for (index, (format, behavior)) in
            [("yaml", "domain"), ("text", "classical"), ("mrs", "ipcidr")]
                .into_iter()
                .enumerate()
        {
            let provider = &providers[&keys[index]];
            assert_eq!(provider["type"], "file");
            assert_eq!(
                provider["path"],
                format!("./rule-sets/{}.{format}", sets[index].id.0)
            );
            assert_eq!(provider["format"], format);
            assert_eq!(provider["behavior"], behavior);
            assert!(provider.get("url").is_none());
        }
        let collision = format!(
            "{PROFILE}\nrule-providers:\n  {}: {{type: inline}}",
            keys[0]
        );
        assert!(
            compile(&collision, None)
                .unwrap_err()
                .to_string()
                .contains(&keys[0])
        );

        let overlay = GlobalOverride::parse(
            "prepend-rules: ['DOMAIN,prepend.example.test,DIRECT']\nappend-rules: ['DOMAIN,append.example.test,DIRECT']",
        ).unwrap();
        let result: Value =
            yaml_serde::from_str(&compile(PROFILE, Some(&overlay)).unwrap()).unwrap();
        assert_eq!(result["rules"][0], "DOMAIN,prepend.example.test,DIRECT");
        assert_eq!(result["rules"][1], "DOMAIN,lan.example.test,DIRECT");
        assert_eq!(result["rules"][2], "DOMAIN,append.example.test,DIRECT");
        assert_eq!(result["rules"][3], format!("RULE-SET,{},选择", keys[0]));

        let no_fallback = PROFILE.split("  - MATCH").next().unwrap();
        let result: Value = yaml_serde::from_str(&compile(no_fallback, None).unwrap()).unwrap();
        assert_eq!(result["rules"][4], format!("RULE-SET,{},选择", keys[1]));
    }

    #[test]
    fn rule_sets_reject_invalid_views_without_mutating_yaml() {
        let set = rule_set(1, Format::Yaml, Behavior::Domain);
        let duplicate = rule_set(1, Format::Text, Behavior::Classical);
        let invalid_format = rule_set(2, Format::Mrs, Behavior::Classical);
        let invalid_source = RuleSet {
            source: RuleSetSource::Https(Url::parse("http://rules.example.test").unwrap()),
            ..set.clone()
        };
        let mut map: Mapping = yaml_serde::from_str(PROFILE).unwrap();
        let original = map.clone();
        for (sets, bindings) in [
            (vec![set.clone(), duplicate], vec![binding(&set, "DIRECT")]),
            (vec![set.clone()], vec![binding(&set, "missing")]),
            (vec![set.clone()], vec![binding(&invalid_format, "DIRECT")]),
            (vec![invalid_source], vec![binding(&set, "DIRECT")]),
            (
                vec![invalid_format.clone()],
                vec![binding(&invalid_format, "DIRECT")],
            ),
        ] {
            assert!(
                inject_rule_sets(
                    &mut map,
                    RuleSetView {
                        sets: &sets,
                        bindings: &bindings
                    }
                )
                .is_err()
            );
            assert_eq!(map, original);
        }
    }

    #[test]
    fn rule_sets_insert_before_the_first_match_meow_accepts() {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        for kind in ["MATCH", "Match"] {
            let raw = format!(
                "proxies: []\nrules:\n  - match,DIRECT\n  - DOMAIN,later.example.test,DIRECT\n  - {kind},DIRECT\n"
            );
            let mut map: Mapping = yaml_serde::from_str(&raw).unwrap();
            inject_rule_sets(
                &mut map,
                RuleSetView {
                    sets: &sets,
                    bindings: &bindings,
                },
            )
            .unwrap();
            assert_eq!(
                map["rules"],
                yaml_serde::to_value([
                    "match,DIRECT",
                    "DOMAIN,later.example.test,DIRECT",
                    "RULE-SET,peko-set-00000000-0000-0000-0000-000000000001,DIRECT",
                    &format!("{kind},DIRECT"),
                ])
                .unwrap()
            );
        }
    }

    #[test]
    fn rule_sets_reject_foreign_provider_snapshot_aliases() {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        let view = RuleSetView {
            sets: &sets,
            bindings: &bindings,
        };
        let id = sets[0].id.0;
        let mut aliases = vec![
            sets[0].snapshot_path(),
            format!("other/../rule-sets//./{id}.yaml"),
        ];
        if cfg!(windows) {
            aliases.push(format!(r"RULE-SETS\{id}.YAML"));
        }
        for section in ["rule-providers", "proxy-providers"] {
            for provider_type in ["file", "http"] {
                for path in &aliases {
                    let raw = format!(
                        "{PROFILE}\n{section}:\n  foreign: {{type: {provider_type}, url: 'https://rules.example.test', path: '{path}'}}"
                    );
                    let mut map: Mapping = yaml_serde::from_str(&raw).unwrap();
                    let original = map.clone();
                    let error = inject_rule_sets(&mut map, view).unwrap_err();
                    assert!(error.to_string().contains(&sets[0].snapshot_path()));
                    assert_eq!(map, original);
                }
            }

            let raw = format!(
                "{PROFILE}\n{section}:\n  foreign: {{type: file, path: './other/{id}.yaml'}}"
            );
            let mut map: Mapping = yaml_serde::from_str(&raw).unwrap();
            let foreign = map[section]["foreign"].clone();
            inject_rule_sets(&mut map, view).unwrap();
            assert_eq!(map[section]["foreign"], foreign);
        }
    }

    #[test]
    fn rule_sets_preserve_inline_rule_providers_with_an_unused_path() {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        let raw = format!(
            "{PROFILE}\nrule-providers:\n  foreign:\n    type: inline\n    behavior: domain\n    payload: ['example.test']\n    path: '{}'",
            sets[0].snapshot_path()
        );
        let mut map: Mapping = yaml_serde::from_str(&raw).unwrap();
        let foreign = map["rule-providers"]["foreign"].clone();
        inject_rule_sets(
            &mut map,
            RuleSetView {
                sets: &sets,
                bindings: &bindings,
            },
        )
        .unwrap();
        assert_eq!(map["rule-providers"]["foreign"], foreign);
        assert_eq!(
            map["rule-providers"][format!("peko-set-{}", sets[0].id.0)]["path"],
            sets[0].snapshot_path()
        );
    }

    #[test]
    fn rule_sets_reject_foreign_provider_default_path_aliases() {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        let id = sets[0].id.0;
        for (section, name) in [
            ("rule-providers", format!("../rule-sets/{id}")),
            ("proxy-providers", format!("foreign/../rule-sets/{id}")),
        ] {
            let raw = format!("{PROFILE}\n{section}:\n  '{name}': {{type: http}}");
            let mut map: Mapping = yaml_serde::from_str(&raw).unwrap();
            let original = map.clone();
            let error = inject_rule_sets(
                &mut map,
                RuleSetView {
                    sets: &sets,
                    bindings: &bindings,
                },
            )
            .unwrap_err();
            assert!(error.to_string().contains(&sets[0].snapshot_path()));
            assert_eq!(map, original);
        }
    }

    #[test]
    fn rule_sets_check_inherited_provider_path_collisions() {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        let view = RuleSetView {
            sets: &sets,
            bindings: &bindings,
        };
        for section in ["rule-providers", "proxy-providers"] {
            let raw = format!(
                "{PROFILE}\nprovider-defaults: &provider {{type: file, behavior: domain, path: '{}'}}\nnested: &nested {{<<: *provider}}\n{section}:\n  foreign: {{<<: [*nested, {{path: 'different.yaml'}}]}}",
                sets[0].snapshot_path()
            );
            let error =
                runtime_config_with_rule_sets(&raw, &settings(), None, false, None, Some(view))
                    .unwrap_err();
            assert!(error.to_string().contains(&sets[0].snapshot_path()));
        }
    }

    #[test]
    fn rule_sets_resolve_inherited_rules_before_applying_the_overlay() {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        let overlay =
            GlobalOverride::parse("append-rules: ['DOMAIN,overlay.example.test,DIRECT']").unwrap();
        let raw = "
proxies: []
profile-defaults: &defaults
  rules:
    - DOMAIN,inherited.example.test,DIRECT
    - MATCH,DIRECT
unrelated: {<<: null}
<<: *defaults
";
        let output = runtime_config_with_rule_sets(
            raw,
            &settings(),
            None,
            false,
            Some(&overlay),
            Some(RuleSetView {
                sets: &sets,
                bindings: &bindings,
            }),
        )
        .unwrap();
        let result: Value = yaml_serde::from_str(&output).unwrap();
        assert_eq!(result["rules"][0], "DOMAIN,inherited.example.test,DIRECT");
        assert_eq!(result["rules"][1], "DOMAIN,overlay.example.test,DIRECT");
        assert_eq!(
            result["rules"][2],
            format!("RULE-SET,peko-set-{},DIRECT", sets[0].id.0)
        );
        assert_eq!(result["rules"][3], "MATCH,DIRECT");
        assert!(result.get("<<").is_none());
    }

    fn compile_managed_profile(raw: &str) -> Result<Value> {
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let bindings = [binding(&sets[0], "DIRECT")];
        let output = runtime_config_with_rule_sets(
            raw,
            &settings(),
            None,
            false,
            None,
            Some(RuleSetView {
                sets: &sets,
                bindings: &bindings,
            }),
        )?;
        parse_managed_yaml(&output)
    }

    #[test]
    fn rule_sets_accept_null_members_of_yaml_merges() {
        let result =
            compile_managed_profile("proxies: []\n<<: [null, {rules: ['MATCH,DIRECT']}]").unwrap();
        assert_eq!(result["rules"][1], "MATCH,DIRECT");
    }

    #[test]
    fn rule_sets_preserve_a_quoted_literal_merge_key_as_a_provider_name() {
        let raw = "
proxies: []
rule-providers:
  '<<': {type: inline, behavior: domain, payload: ['example.test']}
rules: ['RULE-SET,<<,DIRECT', 'MATCH,DIRECT']
";
        let result = compile_managed_profile(raw).unwrap();
        assert_eq!(result["rule-providers"]["<<"]["type"], "inline");
        assert_eq!(result["rules"][0], "RULE-SET,<<,DIRECT");
    }

    #[test]
    fn rule_sets_expand_an_explicit_merge_tag() {
        let raw = "
proxies: []
defaults: &defaults {rules: ['MATCH,DIRECT']}
!!merge <<: *defaults
";
        let result = compile_managed_profile(raw).unwrap();
        assert_eq!(result["rules"][1], "MATCH,DIRECT");
    }

    #[test]
    fn rule_sets_preserve_explicit_dns_policy_order_and_append_merged_keys() {
        let raw = "
proxies: []
defaults: &defaults {shared.test: 1.0.0.1, inherited.test: 9.9.9.9}
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    first.test: 1.1.1.1
    <<: *defaults
    shared.test: 8.8.8.8
    last.test: 1.0.0.1
";
        let result = compile_managed_profile(raw).unwrap();
        let policy = result["dns"]["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(
            policy
                .keys()
                .map(|key| key.as_str().unwrap())
                .collect::<Vec<_>>(),
            ["first.test", "shared.test", "last.test", "inherited.test"]
        );
        assert_eq!(policy["shared.test"], "8.8.8.8");
    }

    #[test]
    fn rule_sets_enforce_the_managed_yaml_depth_budget() {
        let raw = format!("proxies: []\nextra: {}0{}", "[".repeat(40), "]".repeat(40));
        let error = compile_managed_profile(&raw).unwrap_err();
        assert!(format!("{error:#}").contains("depth"));
    }

    #[test]
    fn rule_sets_empty_preserves_existing_runtime_yaml() {
        let overlay = GlobalOverride::parse("prepend-rules: ['DOMAIN,local.test,DIRECT']").unwrap();
        let settings = settings();
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        let raw = format!("{PROFILE}\nextra: {{<<: {{enabled: true}}}}");
        for builtin in [true, false] {
            let old = runtime_config_with_override(&raw, &settings, None, builtin, Some(&overlay))
                .unwrap();
            assert!(old.contains("<<:"));
            for view in [
                None,
                Some(RuleSetView {
                    sets: &sets,
                    bindings: &[],
                }),
            ] {
                assert_eq!(
                    runtime_config_with_rule_sets(
                        &raw,
                        &settings,
                        None,
                        builtin,
                        Some(&overlay),
                        view
                    )
                    .unwrap(),
                    old
                );
            }
        }
    }
}
