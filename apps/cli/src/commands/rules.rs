use super::*;
use crate::messages;
use peko_client_core::config::Language;
use peko_client_core::config::rule_set_presets::{
    DUSTINWIN_PRESETS, DUSTINWIN_SCHEMES, PresetTargetRole, RuleSetScheme, find_preset, find_scheme,
};
use peko_client_core::config::rule_sets::{
    Behavior, Binding, Catalog, Format, RuleSetId, RuleSetImport, RuleSetSource,
};
use peko_client_runtime::{
    control::RuleChange,
    rule_manager::{Document, ProfileRules, ShortcutStatus, warning_in},
};
const SHORTCUTS: [&str; 5] = ["ads", "private-domain", "private-ip", "cn-domain", "cn-ip"];

pub(super) async fn execute(args: &Args) -> Result<()> {
    let meta = backend::meta(args).await?;
    let p = super::profile(&meta, args.get("profile"), args.language())?;
    let id = p.id.clone();
    if args.path == "rule list" || (args.path == "rule shortcut" && args.positional.len() < 2) {
        let summary_only = args.path == "rule shortcut";
        let command = Command::RuleDocument {
            id: id.clone(),
            summary_only,
        };
        if args.path == "rule shortcut" {
            let status: ShortcutStatus = backend::request(args, command).await?;
            let draft = ProfileRules::for_profile(&meta.settings, &id, status.builtin);
            let selected = args.positional.first();
            if let Some(name) = selected {
                ensure!(
                    SHORTCUTS.contains(&name.as_str()),
                    "{}",
                    args.language()
                        .text("未知快捷规则", "Unknown rule shortcut")
                );
            }
            let rules = peko_client_core::config::subscription_rules_for(meta.settings.geo_source);
            return output::emit(args,json!(SHORTCUTS.iter().enumerate().filter(|(_,name)|selected.is_none_or(|v|v==*name))
                .map(|(i,name)|json!({"name":name,"enabled":draft.enabled[i],"already_in_subscription":status.included[i],"rule":rules[i]})).collect::<Vec<_>>()));
        }
        let doc: Document = backend::request(args, command).await?;
        let draft = ProfileRules::for_profile(&meta.settings, &id, doc.builtin);
        let (rows, warnings) = doc.rows_for(&draft, meta.settings.geo_source);
        let has_warnings = !warnings.is_empty();
        for warning in warnings {
            if !args.flag("quiet") {
                eprintln!("{}", warning_in(&warning, args.language()));
            }
        }
        if has_warnings {
            crate::diagnostics::failure_hint(Some(args));
        }
        let filter = args.get("filter").unwrap_or("").to_lowercase();
        let rows=rows.iter().enumerate().filter(|(_,r)|r.raw.to_lowercase().contains(&filter)||r.id.contains(&filter))
            .map(|(i,r)|json!({"position":i+1,"id":r.id,"rule":r.raw,"source":r.source,"enabled":r.enabled,"duplicate":r.duplicate})).collect();
        return output::emit(args, output::page(args, rows)?);
    }
    let first = &args.positional[0];
    let change = match args.path.as_str() {
        "rule add" => RuleChange::Add {
            raw: first.clone(),
            position: args.number("position", 1, usize::MAX)?,
            enabled: !args.flag("disabled"),
        },
        "rule edit" => RuleChange::Edit {
            rule: first.clone(),
            raw: args.positional[1].clone(),
        },
        "rule remove" => {
            output::confirm(
                args,
                args.language()
                    .text("删除这条自定义规则？", "Delete this custom rule?"),
            )
            .await?;
            RuleChange::Remove {
                rule: first.clone(),
            }
        }
        "rule move" => RuleChange::Move {
            rule: first.clone(),
            position: args.positional[1].parse()?,
        },
        "rule enable" => RuleChange::Enable {
            rule: first.clone(),
            enabled: output::on_off(&args.positional[1], args.language())?,
        },
        "rule shortcut" => RuleChange::Shortcut {
            index: SHORTCUTS.iter().position(|s| s == first).ok_or_else(|| {
                anyhow::anyhow!(
                    "{}",
                    args.language()
                        .text("未知快捷规则", "Unknown rule shortcut")
                )
            })?,
            enabled: output::on_off(&args.positional[1], args.language())?,
        },
        _ => unreachable!(),
    };
    let _: Value = backend::request(
        args,
        Command::RuleChange {
            id: id.clone(),
            change,
        },
    )
    .await?;
    output::emit(args, json!({"saved":true,"profile":id}))
}

fn rule_set_draft(args: &Args) -> Result<RuleSetImport> {
    let language = args.language();
    let label = args.get("name").unwrap_or_default().trim();
    ensure!(
        !label.is_empty(),
        "{}",
        language.text("请输入规则集名称", "Enter a rule set name")
    );
    let input = &args.positional[0];
    let source = if input.contains("://") {
        let invalid = || {
            anyhow::anyhow!(
                "{}",
                language.text(
                    "规则集来源必须是有效的 HTTPS 地址或本地文件",
                    "Use a valid HTTPS URL or local file for the rule set source"
                )
            )
        };
        let source = RuleSetSource::Https(input.parse().map_err(|_| invalid())?);
        if let RuleSetSource::Https(url) = &source {
            ensure!(url.scheme() == "https" && url.has_host(), invalid());
        }
        source
    } else {
        RuleSetSource::LocalSnapshot
    };
    let format = match args.get("format") {
        Some("yaml") => Format::Yaml,
        Some("text") => Format::Text,
        Some("mrs") => Format::Mrs,
        _ => anyhow::bail!(
            "{}",
            messages::argument_choices(language, "yaml / text / mrs", "rule-set import")
        ),
    };
    let behavior = match args.get("behavior") {
        Some("domain") => Behavior::Domain,
        Some("ipcidr") => Behavior::IpCidr,
        Some("classical") => Behavior::Classical,
        _ => anyhow::bail!(
            "{}",
            messages::argument_choices(language, "domain / ipcidr / classical", "rule-set import")
        ),
    };
    ensure!(
        (format, behavior) != (Format::Mrs, Behavior::Classical),
        "{}",
        language.text(
            "MRS 格式仅支持 domain 和 ipcidr",
            "MRS supports domain and ipcidr only"
        )
    );
    Ok(RuleSetImport {
        id: None,
        label: label.into(),
        source,
        format,
        behavior,
        preset: None,
    })
}

fn rule_set_id(args: &Args) -> Result<RuleSetId> {
    Ok(RuleSetId(args.positional[0].parse().map_err(|_| {
        anyhow::anyhow!(
            "{}",
            args.language()
                .text("规则集 ID 必须是 UUID", "The rule set ID must be a UUID")
        )
    })?))
}

fn rule_set_target(args: &Args) -> Result<Option<&str>> {
    let target = args.get("target");
    let language = args.language();
    ensure!(
        target.is_some() != args.flag("unbind"),
        "{}",
        language.text(
            "请选择 --target 或 --unbind",
            "Specify either --target or --unbind"
        )
    );
    if let Some(target) = target {
        ensure!(
            !target.is_empty()
                && target == target.trim()
                && !target.contains([',', '\r', '\n', '\0']),
            "{}",
            language.text("规则集的目标策略无效", "Invalid rule set target policy")
        );
    }
    Ok(target)
}

fn parse_dustinwin_format(args: &Args, path: &str) -> Result<Format> {
    let language = args.language();
    match args.get("format").unwrap_or("mrs") {
        "mrs" => Ok(Format::Mrs),
        "text" => Ok(Format::Text),
        _ => anyhow::bail!(
            "{}",
            messages::argument_choices(language, "mrs / text", path)
        ),
    }
}

fn rule_set_presets_keys(args: &Args) -> Result<Vec<String>> {
    let language = args.language();
    let raw = args.get("preset").unwrap_or_default();
    let mut keys = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let preset = find_preset(item).ok_or_else(|| {
            anyhow::anyhow!(
                "{}",
                language.text(
                    &format!("未知 DustinWin 预设规则集：{item}"),
                    &format!("Unknown DustinWin rule set preset: {item}")
                )
            )
        })?;
        ensure!(
            preset.routing_eligible,
            "{}",
            language.text(
                &format!(
                    "预设 {} 仅用于 DNS Fake-IP 过滤，请使用 fake-ip preset 命令",
                    preset.slug
                ),
                &format!(
                    "Preset {} is only for DNS Fake-IP filtering; use `fake-ip preset`",
                    preset.slug
                )
            )
        );
        keys.push(preset.slug.to_owned());
    }
    ensure!(
        !keys.is_empty(),
        "{}",
        language.text(
            "请通过 --preset 指定至少一个预设规则集",
            "Provide at least one preset with --preset"
        )
    );
    Ok(keys)
}

fn validate_scheme_target(raw: &str, language: Language) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && !trimmed.contains([',', '\r', '\n', '\0']),
        "{}",
        language.text(
            "规则集目标策略不能为空且不能包含逗号或换行符",
            "Rule set target policy cannot be empty or contain commas or line breaks"
        )
    );
    Ok(trimmed.to_owned())
}

struct RuleSetSchemeArgs {
    scheme: &'static RuleSetScheme,
    proxy: String,
    direct: Option<String>,
    reject: Option<String>,
    format: Format,
}

fn rule_set_scheme_args(args: &Args) -> Result<RuleSetSchemeArgs> {
    let language = args.language();
    let raw_scheme = args
        .positional
        .first()
        .map(String::as_str)
        .unwrap_or_default();
    let scheme = find_scheme(raw_scheme).ok_or_else(|| {
        anyhow::anyhow!(
            "{}",
            language.text(
                &format!("未知 DustinWin 分流方案：{raw_scheme}"),
                &format!("Unknown DustinWin routing scheme: {raw_scheme}")
            )
        )
    })?;
    let proxy = validate_scheme_target(args.get("proxy").unwrap_or_default(), language)?;
    let direct = args
        .get("direct")
        .map(|v| validate_scheme_target(v, language))
        .transpose()?;
    let reject = args
        .get("reject")
        .map(|v| validate_scheme_target(v, language))
        .transpose()?;
    let format = parse_dustinwin_format(args, "rule-set apply-scheme")?;
    Ok(RuleSetSchemeArgs {
        scheme,
        proxy,
        direct,
        reject,
        format,
    })
}

pub(crate) fn validate_rule_set(args: &Args) -> Result<()> {
    let language = args.language();
    match args.path.as_str() {
        "rule-set list" | "rule-set presets" => {}
        "rule-set import" => {
            if args.get("preset").is_some() {
                ensure!(
                    args.positional.is_empty(),
                    "{}",
                    language.text(
                        "--preset 模式不接受位置参数 SOURCE",
                        "--preset mode does not accept positional SOURCE"
                    )
                );
                ensure!(
                    args.get("name").is_none() && args.get("behavior").is_none(),
                    "{}",
                    language.text(
                        "--preset 模式不需要 --name 或 --behavior",
                        "--preset mode does not take --name or --behavior"
                    )
                );
                let _ = parse_dustinwin_format(args, "rule-set import")?;
                let _ = rule_set_presets_keys(args)?;
            } else {
                ensure!(
                    args.positional.len() == 1,
                    "{}",
                    language.text(
                        "请提供规则集来源 SOURCE 或使用 --preset",
                        "Provide rule set SOURCE or pass --preset"
                    )
                );
                for (key, placeholder) in [
                    ("name", "NAME"),
                    ("format", "FORMAT"),
                    ("behavior", "BEHAVIOR"),
                ] {
                    ensure!(
                        args.get(key).is_some(),
                        messages::option_required(language, key, placeholder)
                    );
                }
                rule_set_draft(args)?;
            }
        }
        "rule-set apply-scheme" => {
            let _ = rule_set_scheme_args(args)?;
        }
        "rule-set bind" => {
            rule_set_id(args)?;
            rule_set_target(args)?;
        }
        "rule-set refresh" => {
            ensure!(
                !(args.flag("all") && !args.positional.is_empty()),
                "{}",
                language.text(
                    "--all 不能与规则集 ID 同时指定",
                    "--all cannot be combined with a rule set ID"
                )
            );
            if !args.flag("all") {
                ensure!(
                    !args.positional.is_empty(),
                    "{}",
                    language.text(
                        "请提供规则集 ID 或指定 --all",
                        "Provide a rule set ID or --all"
                    )
                );
                rule_set_id(args)?;
            }
        }
        _ => {
            rule_set_id(args)?;
        }
    }
    Ok(())
}

pub(super) async fn execute_rule_set(args: &Args) -> Result<()> {
    let language = args.language();
    if args.path == "rule-set presets" {
        let presets: Vec<_> = DUSTINWIN_PRESETS
            .iter()
            .filter(|preset| preset.routing_eligible)
            .map(|preset| {
                json!({
                    "key": preset.key,
                    "slug": preset.slug,
                    "name": preset.name(language),
                    "description": preset.description(language),
                    "category": preset.category.label(language),
                    "behavior": match preset.behavior {
                        Behavior::Domain => "domain",
                        Behavior::IpCidr => "ipcidr",
                        Behavior::Classical => "classical",
                    },
                    "default_target": match preset.default_role {
                        PresetTargetRole::Direct => "DIRECT",
                        PresetTargetRole::Reject => "REJECT",
                        PresetTargetRole::Proxy => "PROXY",
                    },
                })
            })
            .collect();
        let schemes: Vec<_> = DUSTINWIN_SCHEMES
            .iter()
            .map(|scheme| {
                json!({
                    "id": scheme.id,
                    "name": scheme.name(language),
                    "description": scheme.description(language),
                    "keys": scheme.keys,
                })
            })
            .collect();
        return output::emit(args, json!({ "presets": presets, "schemes": schemes }));
    }
    if args.path == "rule-set preview" {
        let preview: Value = backend::request(
            args,
            Command::RuleSetPreview {
                id: rule_set_id(args)?,
                include_revision: false,
            },
        )
        .await?;
        return output::emit(args, preview);
    }
    if args.path == "rule-set refresh" && args.flag("all") {
        let summary: Value = backend::request(args, Command::RuleSetRefreshAll).await?;
        return output::emit(args, summary);
    }
    if args.path == "rule-set refresh" && args.positional.len() == 1 {
        let status: Value = backend::request(
            args,
            Command::RuleSetRefresh {
                id: rule_set_id(args)?,
            },
        )
        .await?;
        return output::emit(args, status);
    }
    let catalog: Catalog = backend::request(args, Command::RuleSetList).await?;
    let expected = catalog.generation;
    let command = match args.path.as_str() {
        "rule-set list" => {
            let sets: Vec<_> = catalog.sets.iter().map(|set| {
                let status = catalog.status.get(&set.id);
                json!({
                    "id": set.id, "name": set.label, "format": set.format.as_str(),
                    "behavior": set.behavior.as_str(),
                    "preset": set.preset,
                    "source": match &set.source { RuleSetSource::Https(_) => "https", RuleSetSource::LocalSnapshot => "local" },
                    "references": catalog.references(set.id),
                    "last_success_unix": status.and_then(|s| s.last_success_unix),
                    "last_error": status.and_then(|s| s.last_error.as_deref()),
                    "pending_activation": status.is_some_and(|s| s.pending_activation),
                })
            }).collect();
            return output::emit(args, json!(sets));
        }
        "rule-set import" if args.get("preset").is_some() => Command::RuleSetImportPresets {
            keys: rule_set_presets_keys(args)?,
            format: parse_dustinwin_format(args, "rule-set import")?,
            expected,
        },
        "rule-set import" => {
            let draft = rule_set_draft(args)?;
            let file = matches!(draft.source, RuleSetSource::LocalSnapshot)
                .then(|| backend::absolute(&args.positional[0]))
                .transpose()?;
            Command::RuleSetImport {
                draft,
                file,
                expected,
            }
        }
        "rule-set apply-scheme" => {
            let parsed = rule_set_scheme_args(args)?;
            let meta = backend::meta(args).await?;
            let profile_id = super::profile(&meta, args.get("profile"), language)?
                .id
                .clone();
            Command::RuleSetApplyScheme {
                scheme_id: parsed.scheme.id.to_owned(),
                profile_id,
                proxy_target: parsed.proxy,
                direct_target: parsed.direct,
                reject_target: parsed.reject,
                format: parsed.format,
                expected,
            }
        }
        "rule-set refresh" => {
            let id = rule_set_id(args)?;
            let set = catalog.find(id)?;
            ensure!(
                matches!(set.source, RuleSetSource::LocalSnapshot),
                "{}",
                args.language().text(
                    "只有本地规则集可以从文件替换快照",
                    "Only a local rule set can be replaced from a file"
                )
            );
            Command::RuleSetImport {
                draft: RuleSetImport {
                    id: Some(id),
                    label: set.label.clone(),
                    source: set.source.clone(),
                    format: set.format,
                    behavior: set.behavior,
                    preset: set.preset.clone(),
                },
                file: Some(backend::absolute(&args.positional[1])?),
                expected,
            }
        }
        "rule-set bind" => {
            let id = rule_set_id(args)?;
            catalog.find(id)?;
            let target = rule_set_target(args)?;
            let meta = backend::meta(args).await?;
            let selected = super::profile(&meta, args.get("profile"), args.language())?;
            let mut bindings = catalog.view(&selected.id).bindings.to_vec();
            if let Some(target) = target {
                if let Some(existing) = bindings.iter_mut().find(|binding| binding.set_id == id) {
                    existing.target = target.into();
                } else {
                    bindings.push(Binding {
                        set_id: id,
                        target: target.into(),
                    });
                }
            } else {
                bindings.retain(|binding| binding.set_id != id);
            }
            Command::RuleSetBindings {
                profile_id: selected.id.clone(),
                bindings,
                expected,
            }
        }
        "rule-set remove" => {
            let id = rule_set_id(args)?;
            catalog.find(id)?;
            output::confirm(
                args,
                args.language()
                    .text("移除此规则集？", "Remove this rule set?"),
            )
            .await?;
            Command::RuleSetRemove { id, expected }
        }
        _ => unreachable!(),
    };
    let result: Value = backend::request(args, command).await?;
    output::emit(args, result)
}
