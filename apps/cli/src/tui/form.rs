use crate::args::{Args, COMMANDS, Spec, VALUES};
use crate::messages;
use anyhow::{Result, ensure};
use peko_client_core::config::Language;

pub(super) struct Field {
    pub label: String,
    pub value: String,
    pub option: Option<&'static str>,
    pub secret: bool,
    pub locked: bool,
    pub choices: Vec<(String, String)>,
}

pub(super) struct Form {
    pub spec: &'static Spec,
    language: Language,
    pub fields: Vec<Field>,
    pub selected: usize,
    pub editing: bool,
    pub draft: String,
    pub setting: Option<String>,
    pub page_action: Option<(super::page_actions::PageAction, Option<String>, bool)>,
    pub network: Option<super::network::Editor>,
}

pub(super) fn commands() -> impl Iterator<Item = &'static Spec> {
    COMMANDS
        .iter()
        .filter(|spec| !matches!(spec.path, "ui" | "run") && !spec.retired())
}

pub(super) fn setting_title(key: &str, language: Language) -> &str {
    match key {
        "mixed_port" => messages::tui_setting_title_mixed_port(language),
        "direct_download_port" => messages::tui_setting_title_direct_download_port(language),
        "secret" => messages::tui_setting_title_secret(language),
        "dark" => messages::tui_setting_title_dark(language),
        "theme_mode" => messages::tui_setting_title_theme(language),
        "accent_color" => messages::tui_setting_title_accent_color(language),
        "text_scale" => messages::tui_setting_title_text_scale(language),
        "hardware_acceleration" => messages::tui_setting_title_hardware_acceleration(language),
        "tray_speed" => messages::tui_setting_title_tray_speed(language),
        "tray_speed_hide_icon" => messages::tui_setting_title_tray_speed_hide_icon(language),
        "log_level" => messages::tui_setting_title_log_level(language),
        "update_prereleases" => messages::tui_setting_title_update_prereleases(language),
        "update_check_interval_minutes" => messages::tui_setting_title_update_interval(language),
        "geo_update_interval_minutes" => messages::tui_setting_title_geo_update_interval(language),
        "pac_update_interval_minutes" => messages::tui_setting_title_pac_update_interval(language),
        "webdav_backup_url" => messages::tui_setting_title_webdav_backup_url(language),
        "dns_override" => messages::tui_setting_title_dns_override(language),
        "dns_mode" => messages::tui_setting_title_dns_mode(language),
        "dns_anti_pollution" => messages::tui_setting_title_dns_anti_pollution(language),
        "fake_ip" => "Fake-IP",
        "fake_ip_exclude_cn" => messages::tui_setting_title_fake_ip_exclude_cn(language),
        "fake_ip_exclude_private" => messages::tui_setting_title_fake_ip_exclude_private(language),
        "fake_ip_exclusions" => messages::tui_setting_title_fake_ip_exclusions(language),
        "fake_ip_disabled_defaults" => {
            messages::tui_setting_title_fake_ip_disabled_defaults(language)
        }
        "ipv6" => messages::tui_setting_title_ipv6(language),
        "udp" => messages::tui_setting_title_udp(language),
        "claude_protection" => messages::tui_setting_title_claude_protection(language),
        "delay_interval_minutes" => messages::tui_setting_title_delay_interval(language),
        "auto_switch_policy" => messages::tui_setting_title_auto_switch_policy(language),
        "subscription_update_interval_minutes" => {
            messages::tui_setting_title_subscription_update_interval(language)
        }
        "subscription_group_conflict_policy" => {
            messages::tui_setting_title_subscription_group_conflict(language)
        }
        "active_profile" => messages::tui_setting_title_active_profile(language),
        "run_mode" => messages::tui_setting_title_run_mode(language),
        "proxy_mode" => messages::tui_setting_title_proxy_mode(language),
        "node_sort" => messages::tui_setting_title_node_sort(language),
        "tui_node_sort" => messages::tui_setting_title_tui_node_sort(language),
        "language" => peko_client_core::messages::settings_language_title(language),
        "rule_overrides" => messages::tui_settings_category_rule_shortcuts(language),
        "rule_profiles" => messages::tui_setting_title_rule_profiles(language),
        "application_rules" => messages::tui_setting_title_application_rules(language),
        "desktop_application_proxy_mode" => {
            messages::tui_setting_title_desktop_application_proxy_mode(language)
        }
        _ => key,
    }
}

impl Form {
    #[cfg(test)]
    pub fn new(spec: &'static Spec) -> Self {
        Self::new_in(spec, Language::SimplifiedChinese)
    }

    pub fn new_in(spec: &'static Spec, language: Language) -> Self {
        let mut fields = spec
            .usage
            .split_whitespace()
            .skip(spec.path.split_whitespace().count())
            .take(spec.max)
            .enumerate()
            .map(|(index, word)| {
                let required = if spec.path == "profile add" {
                    index == 1
                } else {
                    index < spec.min
                };
                let label = word.trim_matches(['[', ']']);
                Field {
                    label: if required {
                        messages::tui_form_required(language, label)
                    } else {
                        messages::tui_form_optional(language, label)
                    },
                    value: String::new(),
                    option: None,
                    secret: false,
                    locked: false,
                    choices: Vec::new(),
                }
            })
            .collect::<Vec<_>>();
        fields.extend(spec.options.split_whitespace().map(|key| Field {
            label: {
                if spec
                    .required_options()
                    .iter()
                    .any(|(required, _)| *required == key)
                {
                    messages::tui_form_required(language, format_args!("--{key}"))
                } else if VALUES.split_whitespace().any(|value| value == key) {
                    messages::tui_form_optional(language, format_args!("--{key}"))
                } else {
                    messages::tui_form_boolean(language, format_args!("--{key}"))
                }
            },
            value: String::new(),
            option: Some(key),
            secret: matches!(key, "source"),
            locked: false,
            choices: if matches!(key, "view" | "state") {
                crate::args::option_values(spec.path, key)
                    .iter()
                    .map(|value| ((*value).into(), (*value).into()))
                    .collect()
            } else {
                Vec::new()
            },
        }));
        if matches!(spec.path, "profile add" | "config set") {
            fields[1].secret = true;
        }
        Self {
            spec,
            language,
            fields,
            selected: 0,
            editing: false,
            draft: String::new(),
            setting: None,
            page_action: None,
            network: None,
        }
    }

    pub fn setting(key: &str, value: &serde_json::Value, language: Language) -> Self {
        let mut form = Self::new_in(
            commands().find(|spec| spec.path == "config set").unwrap(),
            language,
        );
        form.fields[0].value = key.into();
        form.fields[0].secret = false;
        form.fields[0].locked = true;
        form.setting = Some(key.into());
        form.fields[1].label = messages::tui_settings_value(language).into();
        form.fields[1].secret = key == "secret";
        form.fields[1].value = if key == "secret" {
            String::new()
        } else {
            match value.as_str() {
                Some(value) => value.to_owned(),
                None => value.to_string(),
            }
        };
        form.selected = 1;
        form
    }

    pub fn navigate(&mut self, backwards: bool) {
        let mut current = self.selected;
        loop {
            let next = if backwards {
                current.saturating_sub(1)
            } else {
                (current + 1).min(self.fields.len())
            };
            if next == current {
                break;
            }
            current = next;
            if self.fields.get(next).is_none_or(|field| !field.locked) {
                self.selected = next;
                break;
            }
        }
    }

    pub fn cycle(&mut self, backwards: bool) -> bool {
        let Some(field) = self
            .fields
            .get_mut(self.selected)
            .filter(|field| !field.locked && !field.choices.is_empty())
        else {
            return false;
        };
        let count = field.choices.len();
        let index = field
            .choices
            .iter()
            .position(|(value, _)| *value == field.value);
        let next = index.map_or(0, |index| {
            if backwards {
                (index + count - 1) % count
            } else {
                (index + 1) % count
            }
        });
        field.value.clone_from(&field.choices[next].0);
        true
    }

    pub fn begin_edit(&mut self) {
        if let Some(field) = self.fields.get(self.selected).filter(|field| !field.locked) {
            self.draft.clone_from(&field.value);
            self.editing = true;
        }
    }

    pub fn apply_edit(&mut self) {
        self.fields[self.selected].value = std::mem::take(&mut self.draft);
        self.editing = false;
    }

    pub fn append(&mut self, text: &str) {
        for character in text.chars().filter(|character| !character.is_control()) {
            if self.draft.len() + character.len_utf8() > 8192 {
                break;
            }
            self.draft.push(character);
        }
    }

    pub fn args(&self, context: &Args) -> Result<Args> {
        let mut words = self
            .spec
            .path
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        for key in [
            "user",
            "data-dir",
            "resources",
            "timeout",
            "no-color",
            "lang",
        ] {
            if let Some(value) = context.get(key) {
                words.push(if VALUES.split_whitespace().any(|item| item == key) {
                    format!("--{key}={value}")
                } else {
                    format!("--{key}")
                });
            }
        }
        for field in &self.fields {
            if let Some(key) = field.option {
                if field.value.is_empty()
                    || field.value == "false" && !VALUES.split_whitespace().any(|item| item == key)
                {
                    continue;
                }
                if VALUES.split_whitespace().any(|item| item == key) {
                    words.push(format!("--{key}={}", field.value));
                } else {
                    ensure!(
                        field.value == "true",
                        "{}",
                        messages::tui_form_invalid_boolean(self.language, key)
                    );
                    words.push(format!("--{key}"));
                }
            }
        }
        words.push("--".into());
        if self.spec.path == "profile add" {
            ensure!(
                !self.fields[1].value.trim().is_empty(),
                "{}",
                self.fields[1].label
            );
        }
        let mut missing = false;
        for (index, field) in self
            .fields
            .iter()
            .filter(|field| field.option.is_none())
            .enumerate()
        {
            if field.value.is_empty() {
                missing = self.spec.path != "profile add" || index != 0;
            } else {
                ensure!(
                    !missing,
                    "{}",
                    messages::tui_form_missing_earlier_argument(self.language)
                );
                let value = if self.setting.as_deref().is_some_and(|key| {
                    matches!(key, "fake_ip_exclusions" | "fake_ip_disabled_defaults")
                }) && self.spec.path == "config set"
                    && index == 1
                    && !field.value.trim_start().starts_with('[')
                {
                    serde_json::to_string(&peko_client_core::config::parse_fake_ip_exclusions(
                        &field.value,
                    )?)?
                } else {
                    field.value.clone()
                };
                words.push(value);
            }
        }
        ensure!(
            words.iter().map(String::len).sum::<usize>() <= 65536,
            "{}",
            messages::tui_form_contents_too_large(self.language)
        );
        crate::args::parse(words)
    }

    pub fn visible_value(&self, index: usize) -> String {
        let field = &self.fields[index];
        let value = if self.editing && self.selected == index {
            &self.draft
        } else {
            &field.value
        };
        if field.secret && !value.is_empty() {
            "••••••".into()
        } else if let Some((_, label)) = field.choices.iter().find(|(choice, _)| choice == value) {
            label.clone()
        } else {
            value.clone()
        }
    }
}

pub(super) fn setting_value(
    settings: &peko_client_core::config::Settings,
    key: &str,
    language: Language,
) -> serde_json::Value {
    use serde_json::json;
    match key {
        "mixed_port" => json!(settings.mixed_port),
        "direct_download_port" => json!(settings.direct_download_port),
        "secret" => json!(messages::tui_setting_hidden_secret(language)),
        "dark" => json!(settings.dark),
        "theme_mode" => json!(settings.theme_mode),
        "geo_source" => json!(settings.geo_source),
        "geo_update_interval_minutes" => json!(settings.geo_update_interval_minutes),
        "pac_update_interval_minutes" => json!(settings.pac_update_interval_minutes),
        "webdav_backup_url" => json!(settings.webdav_backup_url),
        "fake_ip_filter_preset" => json!(settings.fake_ip_filter_preset),
        "accent_color" => json!(settings.accent_color),
        "text_scale" => json!(settings.text_scale),
        "hardware_acceleration" => json!(settings.hardware_acceleration),
        "tray_speed" => json!(settings.tray_speed),
        "tray_speed_hide_icon" => json!(settings.tray_speed_hide_icon),
        "log_level" => json!(settings.log_level),
        "update_prereleases" => json!(settings.update_prereleases),
        "update_check_interval_minutes" => json!(settings.update_check_interval_minutes),
        "dns_override" => json!(settings.dns_override),
        "dns_mode" => json!(settings.dns_mode),
        "dns_anti_pollution" => json!(settings.dns_anti_pollution),
        "fake_ip" => json!(settings.fake_ip),
        "fake_ip_exclude_cn" => json!(settings.fake_ip_exclude_cn),
        "fake_ip_exclude_private" => json!(settings.fake_ip_exclude_private),
        "fake_ip_exclusions" => json!(settings.fake_ip_exclusions),
        "fake_ip_disabled_defaults" => json!(settings.fake_ip_disabled_defaults),
        "ipv6" => json!(settings.ipv6),
        "udp" => json!(settings.udp),
        "claude_protection" => json!(settings.claude_protection.is_some()),
        "delay_interval_minutes" => json!(settings.delay_interval_minutes),
        "auto_switch_policy" => json!(settings.auto_switch_policy),
        "subscription_update_interval_minutes" => {
            json!(settings.subscription_update_interval_minutes)
        }
        "subscription_group_conflict_policy" => {
            json!(settings.subscription_group_conflict_policy)
        }
        "active_profile" => json!(settings.active_profile),
        "run_mode" => json!(settings.run_mode),
        "proxy_mode" => json!(settings.proxy_mode),
        "node_sort" => json!(settings.node_sort),
        "tui_node_sort" => json!(settings.tui_node_sort),
        "language" => json!(settings.language),
        "proxy_groups_paginated" => json!(settings.proxy_groups_paginated),
        "profiles_paginated" => json!(settings.profiles_paginated),
        "traffic_stats_enabled" => json!(settings.traffic_stats_enabled),
        "traffic_stats_record_hosts" => json!(settings.traffic_stats_record_hosts),
        "traffic_stats_record_apps" => json!(settings.traffic_stats_record_apps),
        "rule_overrides" => json!(settings.rule_overrides),
        "rule_profiles" => json!(messages::tui_setting_rule_profile_count(
            language,
            settings.rule_profiles.len()
        )),
        "application_rules" => json!(messages::tui_setting_application_rule_profile_count(
            language,
            settings.application_rules.len()
        )),
        "desktop_application_proxy_mode" => json!(settings.desktop_application_proxy_mode),
        _ => serde_json::Value::Null,
    }
}
