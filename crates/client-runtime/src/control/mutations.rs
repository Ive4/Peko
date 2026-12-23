//! Mutations are applied to the owner's latest state while its lock is held.
use crate::{
    config::Settings,
    rule_manager::{CustomRule, Document, ProfileRules, Source},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum RuleChange {
    Add {
        raw: String,
        position: usize,
        enabled: bool,
    },
    Edit {
        rule: String,
        raw: String,
    },
    Remove {
        rule: String,
    },
    Move {
        rule: String,
        position: usize,
    },
    Enable {
        rule: String,
        enabled: bool,
    },
    Shortcut {
        index: usize,
        enabled: bool,
    },
}

impl RuleChange {
    pub fn apply(self, document: &Document, draft: &mut ProfileRules) -> Result<()> {
        rule(document, draft, self)
    }

    pub(crate) fn apply_for(
        self,
        document: &Document,
        draft: &mut ProfileRules,
        geo_source: peko_client_core::geodata::GeoSource,
    ) -> Result<()> {
        rule_for(document, draft, self, geo_source)
    }
}

pub(super) fn setting(settings: &Settings, key: &str, value: Value) -> Result<Settings> {
    ensure!(
        crate::config::MUTABLE_SETTINGS.contains(&key),
        "该设置不能直接修改；订阅、规则、模式和保护请使用对应命令"
    );
    let mut next = serde_json::to_value(settings)?;
    let value = if key == "auto_switch_policy"
        && let Some(raw) = value.as_str()
        && let Some(policy) = crate::config::AutoSwitchPolicy::parse(raw)
    {
        serde_json::to_value(policy)?
    } else if key == "dns_mode" {
        let raw = value
            .as_str()
            .context("DNS 解析模式应为 smart-real-ip 或 fake-ip")?;
        let mode = crate::config::DnsResolutionMode::parse(raw)
            .context("DNS 解析模式应为 smart-real-ip 或 fake-ip")?;
        serde_json::to_value(mode)?
    } else if key == "desktop_application_proxy_mode" {
        let raw = value
            .as_str()
            .context("应用代理模式应为 off、whitelist、blacklist 或 rules")?;
        let mode = peko_client_core::desktop_application_rules::ApplicationProxyMode::parse(raw)
            .context("应用代理模式应为 off、whitelist、blacklist 或 rules")?;
        serde_json::to_value(mode)?
    } else if key == "log_level" {
        let raw = value
            .as_str()
            .context("日志级别应为 debug、info、warning、error 或 silent")?;
        let level = crate::config::LogLevel::parse(raw)
            .context("日志级别应为 debug、info、warning、error 或 silent")?;
        serde_json::to_value(level)?
    } else {
        value
    };
    next[key] = value;
    let mut next: Settings = serde_json::from_value(next)?;
    if key == "dns_mode" {
        if !next.dns_override {
            anyhow::bail!("请先开启 DNS 覆盖，再切换 DNS 解析模式");
        }
        next.set_dns_mode(next.dns_mode);
    }
    if key == "fake_ip" && next.fake_ip && !next.dns_override {
        anyhow::bail!("请先开启 DNS 覆盖，再启用 Fake-IP");
    }
    if key == "dns_anti_pollution" && next.dns_anti_pollution && !next.dns_override {
        anyhow::bail!("请先开启 DNS 覆盖，再启用防污染分流 DNS");
    }
    if matches!(key, "fake_ip_exclude_cn" | "fake_ip_exclude_private")
        && ((key == "fake_ip_exclude_cn" && next.fake_ip_exclude_cn)
            || (key == "fake_ip_exclude_private" && next.fake_ip_exclude_private))
        && !next.dns_override
    {
        anyhow::bail!("请先开启 DNS 覆盖");
    }
    if key == "dns_override" {
        if !next.dns_override {
            next.fake_ip = false;
            next.dns_anti_pollution = false;
        } else if !settings.dns_override {
            next.dns_anti_pollution =
                matches!(next.dns_mode, crate::config::DnsResolutionMode::SmartRealIp);
            next.fake_ip = false;
        }
    }
    next.normalize();
    next.validate()?;
    Ok(next)
}

pub(super) fn rule(
    document: &Document,
    draft: &mut ProfileRules,
    change: RuleChange,
) -> Result<()> {
    rule_for(
        document,
        draft,
        change,
        peko_client_core::geodata::GeoSource::MetaCubeX,
    )
}

pub(super) fn rule_for(
    document: &Document,
    draft: &mut ProfileRules,
    change: RuleChange,
    geo_source: peko_client_core::geodata::GeoSource,
) -> Result<()> {
    let (rows, _) = document.rows_for(draft, geo_source);
    let locate = |value: &str| -> Result<usize> {
        if let Ok(number) = value.parse::<usize>() {
            ensure!(number > 0 && number <= rows.len(), "规则序号超出范围");
            return Ok(number - 1);
        }
        rows.iter()
            .position(|row| row.id == value || row.id.strip_prefix("c:") == Some(value))
            .context("未找到规则；使用 rule list 查看稳定 ID")
    };
    match change {
        RuleChange::Add {
            raw,
            position,
            enabled,
        } => {
            crate::rule_manager::parts(&raw)?;
            ensure!((1..=rows.len() + 1).contains(&position), "规则位置超出范围");
            if enabled {
                crate::rule_manager::ensure_unique_enabled(&rows, &raw, None)?;
            }
            let id = uuid::Uuid::new_v4().to_string();
            draft.custom.push(CustomRule {
                id: id.clone(),
                rule: raw,
                enabled,
            });
            draft.order = rows.iter().map(|row| row.id.clone()).collect();
            draft.order.insert(position - 1, format!("c:{id}"));
        }
        RuleChange::Move { rule, position } => {
            let at = locate(&rule)?;
            ensure!((1..=rows.len()).contains(&position), "规则位置超出范围");
            draft.order = rows.iter().map(|row| row.id.clone()).collect();
            let id = draft.order.remove(at);
            draft.order.insert(position - 1, id);
        }
        RuleChange::Shortcut { index, enabled } => {
            ensure!(index < 5 && !document.builtin, "快捷规则只适用于非内置订阅");
            draft.enabled[index] = enabled;
        }
        change => {
            let id = match &change {
                RuleChange::Edit { rule, .. }
                | RuleChange::Remove { rule }
                | RuleChange::Enable { rule, .. } => rule,
                _ => unreachable!(),
            };
            let row = &rows[locate(id)?];
            ensure!(
                row.source == Source::Custom,
                "订阅原规则只能调整顺序；快捷规则请使用 rule shortcut"
            );
            let id = row.id.strip_prefix("c:").context("自定义规则 ID 无效")?;
            let at = draft
                .custom
                .iter()
                .position(|item| item.id == id)
                .context("未找到自定义规则")?;
            match change {
                RuleChange::Edit { raw, .. } => {
                    crate::rule_manager::parts(&raw)?;
                    if draft.custom[at].enabled {
                        crate::rule_manager::ensure_unique_enabled(&rows, &raw, Some(&row.id))?;
                    }
                    draft.custom[at].rule = raw;
                }
                RuleChange::Remove { .. } => {
                    draft.custom.remove(at);
                    draft.order.retain(|id| id != &row.id);
                }
                RuleChange::Enable { enabled, .. } => {
                    if enabled {
                        crate::rule_manager::ensure_unique_enabled(
                            &rows,
                            &draft.custom[at].rule,
                            Some(&row.id),
                        )?;
                    }
                    draft.custom[at].enabled = enabled;
                }
                _ => unreachable!(),
            }
        }
    }
    draft.validate()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_check_interval_accepts_zero_and_rejects_invalid_patches() {
        let settings = Settings::default();
        for minutes in [0, 1, 360, 10080] {
            let next = setting(
                &settings,
                "update_check_interval_minutes",
                serde_json::json!(minutes),
            )
            .unwrap();
            assert_eq!(next.update_check_interval_minutes, minutes);
            assert_eq!(
                next.subscription_update_interval_minutes,
                settings.subscription_update_interval_minutes
            );
            assert_eq!(next.update_prereleases, settings.update_prereleases);
        }
        for value in [
            serde_json::json!(-1),
            serde_json::json!(10081),
            serde_json::json!(1.5),
            serde_json::json!("abc"),
            serde_json::Value::Null,
        ] {
            assert!(setting(&settings, "update_check_interval_minutes", value).is_err());
        }
        assert_eq!(settings.update_check_interval_minutes, 360);
    }

    #[test]
    fn subscription_interval_preserves_preferences_and_rejects_invalid_values() {
        let settings = Settings::default();
        assert_eq!(settings.subscription_update_interval_minutes, 360);
        for minutes in [0, 1, 360, 10080] {
            let next = setting(
                &settings,
                "subscription_update_interval_minutes",
                serde_json::json!(minutes),
            )
            .unwrap();
            assert_eq!(next.subscription_update_interval_minutes, minutes);
            assert_eq!(next.delay_interval_minutes, settings.delay_interval_minutes);
        }
        for value in [
            serde_json::json!(-1),
            serde_json::json!(10081),
            serde_json::json!("abc"),
        ] {
            assert!(setting(&settings, "subscription_update_interval_minutes", value).is_err());
        }
        let legacy: Settings = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(legacy.subscription_update_interval_minutes, 360);
    }
    #[test]
    fn patches_keep_unrelated_and_protected_settings() {
        let settings = Settings {
            udp: false,
            ..Default::default()
        };
        let next = setting(&settings, "ipv6", Value::Bool(false)).unwrap();
        assert!(!next.udp && !next.ipv6);
        assert_eq!(next.secret, settings.secret);
        assert!(setting(&next, "claude_protection", Value::Null).is_err());
        assert!(setting(&next, "mixed_port", Value::from(0)).is_err());
        assert!(setting(&next, "controller_port", Value::from(9091)).is_err());
    }

    #[test]
    fn fake_ip_patches_respect_dns_override_and_normalize_exclusions() {
        let settings = Settings::default();
        let next = setting(
            &settings,
            "fake_ip_exclusions",
            serde_json::json!([" +.example.test ", "DS.example.test", "+.example.test"]),
        )
        .unwrap();
        assert_eq!(
            next.fake_ip_exclusions,
            vec!["+.example.test".to_owned(), "DS.example.test".to_owned()]
        );
        let removed = setting(
            &next,
            "fake_ip_disabled_defaults",
            serde_json::json!([" +.TAILSCALE.COM ", "+.tailscale.com", ""]),
        )
        .unwrap();
        assert_eq!(removed.fake_ip_disabled_defaults, ["+.tailscale.com"]);
        assert_eq!(removed.fake_ip_exclusions, next.fake_ip_exclusions);
        assert!(
            setting(
                &next,
                "fake_ip_disabled_defaults",
                serde_json::json!(["custom.example"]),
            )
            .is_err()
        );
        let restored =
            setting(&removed, "fake_ip_disabled_defaults", serde_json::json!([])).unwrap();
        assert!(restored.fake_ip_disabled_defaults.is_empty());
        assert_eq!(restored.fake_ip_exclusions, next.fake_ip_exclusions);
        let off = setting(&removed, "dns_override", Value::Bool(false)).unwrap();
        assert!(!off.dns_override && !off.fake_ip);
        assert_eq!(
            off.fake_ip_disabled_defaults,
            removed.fake_ip_disabled_defaults
        );
        assert_eq!(off.fake_ip_exclusions, removed.fake_ip_exclusions);
        assert!(setting(&off, "fake_ip", Value::Bool(true)).is_err());
    }

    #[test]
    fn dns_quick_toggles_respect_dns_override() {
        let settings = Settings::default();
        let on = setting(&settings, "dns_anti_pollution", Value::Bool(true)).unwrap();
        let on = setting(&on, "fake_ip_exclude_cn", Value::Bool(true)).unwrap();
        let on = setting(&on, "fake_ip_exclude_private", Value::Bool(true)).unwrap();
        assert!(on.dns_anti_pollution && on.fake_ip_exclude_cn && on.fake_ip_exclude_private);

        let off = setting(&on, "dns_override", Value::Bool(false)).unwrap();
        assert!(!off.dns_override && !off.fake_ip && !off.dns_anti_pollution);
        assert!(off.fake_ip_exclude_cn && off.fake_ip_exclude_private);

        assert!(setting(&off, "dns_anti_pollution", Value::Bool(true)).is_err());
        assert!(setting(&off, "fake_ip_exclude_cn", Value::Bool(true)).is_err());
        assert!(setting(&off, "fake_ip_exclude_private", Value::Bool(true)).is_err());
        let cleared = setting(&off, "fake_ip_exclude_cn", Value::Bool(false)).unwrap();
        assert!(!cleared.fake_ip_exclude_cn);
        let cleared = setting(&cleared, "fake_ip_exclude_private", Value::Bool(false)).unwrap();
        assert!(!cleared.fake_ip_exclude_private);
    }

    #[test]
    fn dns_mode_mutation_validates_switches_modes_and_respects_dns_override() {
        let mut settings = Settings::default();
        settings.fake_ip_exclusions = vec!["+.custom.example".into()];
        settings.fake_ip_disabled_defaults = vec!["+.tailscale.com".into()];
        settings.fake_ip_filter_preset = crate::config::FakeIpFilterPreset::DustinWin;
        settings.fake_ip_exclude_cn = true;
        settings.fake_ip_exclude_private = false;
        assert_eq!(
            settings.dns_mode,
            crate::config::DnsResolutionMode::SmartRealIp
        );
        assert!(!settings.fake_ip && settings.dns_anti_pollution);

        for alias in ["fake-ip", "hybrid-fake-ip", "global-fake-ip", "hybrid"] {
            let fake = setting(&settings, "dns_mode", serde_json::json!(alias)).unwrap();
            assert_eq!(fake.dns_mode, crate::config::DnsResolutionMode::FakeIp);
            assert!(fake.fake_ip);
            assert!(!fake.dns_anti_pollution);
            assert!(fake.fake_ip_exclude_cn);
            assert!(!fake.fake_ip_exclude_private);
        }

        let fake = setting(&settings, "dns_mode", serde_json::json!("fake-ip")).unwrap();
        let smart = setting(&fake, "dns_mode", serde_json::json!("redir-host")).unwrap();
        assert_eq!(
            smart.dns_mode,
            crate::config::DnsResolutionMode::SmartRealIp
        );
        assert!(!smart.fake_ip && smart.dns_anti_pollution);
        assert!(smart.fake_ip_exclude_cn);
        assert!(!smart.fake_ip_exclude_private);
        assert_eq!(smart.fake_ip_exclusions, ["+.custom.example"]);
        assert_eq!(smart.fake_ip_disabled_defaults, ["+.tailscale.com"]);
        assert_eq!(
            smart.fake_ip_filter_preset,
            crate::config::FakeIpFilterPreset::DustinWin
        );

        for invalid in [
            serde_json::json!("unknown"),
            serde_json::json!(42),
            serde_json::Value::Null,
        ] {
            assert!(setting(&settings, "dns_mode", invalid).is_err());
        }

        let off = setting(&fake, "dns_override", Value::Bool(false)).unwrap();
        assert!(!off.dns_override && !off.fake_ip && !off.dns_anti_pollution);
        assert_eq!(off.dns_mode, crate::config::DnsResolutionMode::SmartRealIp);
        let err = setting(&off, "dns_mode", serde_json::json!("fake-ip"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("请先开启 DNS 覆盖，再切换 DNS 解析模式"),
            "{err}"
        );

        let back_on = setting(&off, "dns_override", Value::Bool(true)).unwrap();
        assert!(back_on.dns_override);
        assert!(!back_on.fake_ip);
        assert!(back_on.dns_anti_pollution);
        assert_eq!(
            back_on.dns_mode,
            crate::config::DnsResolutionMode::SmartRealIp
        );
    }

    #[test]
    fn desktop_application_proxy_mode_mutation_validates_and_switches() {
        use peko_client_core::desktop_application_rules::ApplicationProxyMode;
        let settings = Settings::default();
        assert_eq!(
            settings.desktop_application_proxy_mode,
            ApplicationProxyMode::Rules
        );
        for (raw, expected) in [
            ("off", ApplicationProxyMode::Off),
            ("whitelist", ApplicationProxyMode::Whitelist),
            ("blacklist", ApplicationProxyMode::Blacklist),
            ("rules", ApplicationProxyMode::Rules),
        ] {
            let next = setting(
                &settings,
                "desktop_application_proxy_mode",
                serde_json::json!(raw),
            )
            .unwrap();
            assert_eq!(next.desktop_application_proxy_mode, expected);
        }
        assert!(
            setting(
                &settings,
                "desktop_application_proxy_mode",
                serde_json::json!("invalid"),
            )
            .is_err()
        );
    }
    #[test]
    fn original_rules_are_read_only_and_new_rules_keep_order() {
        let doc =
            Document::from_raw("test", false, "proxies: []\nrules: [\"MATCH,DIRECT\"]").unwrap();
        let mut draft = ProfileRules::default();
        assert!(rule(&doc, &mut draft, RuleChange::Remove { rule: "1".into() }).is_err());
        rule(
            &doc,
            &mut draft,
            RuleChange::Add {
                raw: "DOMAIN,a.test,DIRECT".into(),
                position: 1,
                enabled: true,
            },
        )
        .unwrap();
        rule(
            &doc,
            &mut draft,
            RuleChange::Add {
                raw: "DOMAIN,b.test,REJECT".into(),
                position: 2,
                enabled: true,
            },
        )
        .unwrap();
        let rows = doc.rows(&draft).0;
        assert!(rows[0].raw.contains("a.test"));
        assert!(rows[1].raw.contains("b.test"));
        rule(
            &doc,
            &mut draft,
            RuleChange::Enable {
                rule: rows[0].id.clone(),
                enabled: false,
            },
        )
        .unwrap();
        assert!(!doc.rows(&draft).0[0].enabled);
    }

    #[test]
    fn cli_rejects_duplicate_add_edit_and_enable_without_changing_the_draft() {
        let doc = Document::from_raw(
            "test",
            false,
            "proxies: []\nrules: [\"DOMAIN,a.test,DIRECT\", \"MATCH,DIRECT\"]",
        )
        .unwrap();
        let mut draft = ProfileRules::default();
        let initial = draft.clone();
        assert!(
            rule(
                &doc,
                &mut draft,
                RuleChange::Add {
                    raw: "DOMAIN,a.test,DIRECT".into(),
                    position: 1,
                    enabled: true,
                },
            )
            .is_err()
        );
        assert_eq!(draft, initial);
        rule(
            &doc,
            &mut draft,
            RuleChange::Add {
                raw: "DOMAIN,b.test,DIRECT".into(),
                position: 1,
                enabled: true,
            },
        )
        .unwrap();
        let unique = format!("c:{}", draft.custom[0].id);
        let before = draft.clone();
        assert!(
            rule(
                &doc,
                &mut draft,
                RuleChange::Edit {
                    rule: unique,
                    raw: "DOMAIN,a.test,DIRECT".into(),
                },
            )
            .is_err()
        );
        assert_eq!(draft, before);
        rule(
            &doc,
            &mut draft,
            RuleChange::Add {
                raw: "DOMAIN,a.test,DIRECT".into(),
                position: 1,
                enabled: false,
            },
        )
        .unwrap();
        let disabled = format!("c:{}", draft.custom[1].id);
        let before = draft.clone();
        assert!(
            rule(
                &doc,
                &mut draft,
                RuleChange::Enable {
                    rule: disabled,
                    enabled: true,
                },
            )
            .is_err()
        );
        assert_eq!(draft, before);
    }

    #[test]
    fn log_level_setting_accepts_aliases_and_rejects_invalid_values() {
        let settings = Settings::default();
        assert_eq!(settings.log_level, crate::config::LogLevel::Warn);
        for (raw, expected) in [
            ("debug", crate::config::LogLevel::Debug),
            ("INFO", crate::config::LogLevel::Info),
            ("warn", crate::config::LogLevel::Warn),
            ("warning", crate::config::LogLevel::Warn),
            ("error", crate::config::LogLevel::Error),
            ("silent", crate::config::LogLevel::Silent),
            ("off", crate::config::LogLevel::Silent),
        ] {
            let next = setting(&settings, "log_level", serde_json::json!(raw)).unwrap();
            assert_eq!(next.log_level, expected);
        }
        for invalid in [
            serde_json::json!("trace"),
            serde_json::json!("verbose"),
            serde_json::json!(123),
            serde_json::Value::Null,
        ] {
            assert!(setting(&settings, "log_level", invalid).is_err());
        }
    }
}
