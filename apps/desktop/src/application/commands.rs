//! Serialized engine commands; no window, toolkit or drawing types.
use super::*;
use peko_client_core::subscription::{AgeKeyUpdate, AgeSecretKey};
use peko_client_runtime::control::Command;
use rule_library::Effect;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProxyMethod {
    System,
    Tun,
    Pac,
}

#[derive(Debug, Clone)]
pub(super) enum Action {
    Refresh,
    Start,
    Stop,
    SavePorts(u16),
    SaveRules(String, ProfileRules, Arc<ProfileRules>),
    LoadRules(String),
    RuleLibrary(Box<Command>),
    RestoreBackup {
        ticket: uuid::Uuid,
        expected: u64,
    },
    Appearance(ThemeMode),
    ThemeChoice(peko_client_core::config::appearance::ThemeChoice),
    HideSeasonalGreeting,
    Accent(AccentColor),
    TextScale(u16),
    HardwareAcceleration(bool),
    DisableHardwareAccelerationFallback,
    TraySpeed(bool),
    TraySpeedHideIcon(bool),
    SetLanguage(LanguagePreference),
    UpdatePrereleases(bool),
    DnsOverride(bool),
    DnsMode(peko_client_core::config::DnsResolutionMode),
    DnsAntiPollution(bool),
    FakeIp(bool),
    FakeIpExcludeCn(bool),
    FakeIpExcludePrivate(bool),
    FakeIpAdd(Vec<String>),
    FakeIpRemove(String),
    FakeIpRestoreDefaults,
    FakeIpFilterPreset(peko_client_core::config::FakeIpFilterPreset),
    Ipv6(bool),
    Udp(bool),
    AutoSwitchPolicy(peko_client_core::config::AutoSwitchPolicy),
    GroupAutoSwitchPolicy(String, Option<peko_client_core::config::AutoSwitchPolicy>),
    LogLevel(peko_client_core::config::LogLevel),
    ClaudeProtection(bool),
    Autostart(bool),
    DelayInterval(u32),
    SubscriptionInterval(u32),
    SubscriptionGroupConflict(peko_client_core::config::SubscriptionGroupConflictPolicy),
    UpdateInterval(u32),
    GeoInterval(u32),
    PacInterval(u32),
    BackupWebDavUrl(String),
    NodeSort(NodeSort),
    GroupPagination(bool),
    ProfilePagination(bool),
    Import(String, String, Option<AgeSecretKey>),
    ImportWithPlugin {
        plugin_id: String,
        name: String,
        raw_input: Option<String>,
        fields: BTreeMap<String, String>,
    },
    EditProfile(String, String, String, AgeKeyUpdate),
    EditProfilePlugin {
        request: peko::engine::EditProfilePluginRequest,
        retry_activate: bool,
    },
    RefreshTray,
    Activate(String),
    UpdateProfile(String),
    DeleteProfile(String),
    OpenProfiles,
    Mode(String),
    ProxyMode(ProxyMode),
    ToggleProxy(ProxyMethod),
    Select(String, String),
    Close(String),
    CloseAll,
    RequestDiagnostics {
        enabled: bool,
        revision: u64,
    },
    ClearLogs,
    TrafficStatsEnabled(bool),
    TrafficStatsRecordHosts(bool),
    TrafficStatsRecordApps(bool),
    RoutingPipelineOrder(peko_client_core::rule_manager::RoutingPipelineOrder),
    ApplicationProxyMode(peko_client_core::desktop_application_rules::ApplicationProxyMode),
}

impl Action {
    pub(super) fn allowed_during_protection(&self) -> bool {
        matches!(
            self,
            Self::Refresh
                | Self::Start
                | Self::Appearance(_)
                | Self::ThemeChoice(_)
                | Self::HideSeasonalGreeting
                | Self::Accent(_)
                | Self::TextScale(_)
                | Self::HardwareAcceleration(_)
                | Self::DisableHardwareAccelerationFallback
                | Self::TraySpeed(_)
                | Self::TraySpeedHideIcon(_)
                | Self::SetLanguage(_)
                | Self::NodeSort(_)
                | Self::GroupPagination(_)
                | Self::ProfilePagination(_)
                | Self::LoadRules(_)
                | Self::RefreshTray
                | Self::OpenProfiles
                | Self::ClearLogs
                | Self::ClaudeProtection(false)
        ) || matches!(
            self,
            Self::RuleLibrary(command)
                if matches!(
                    command.as_ref(),
                    Command::RuleSetList | Command::RuleSetPreview { .. }
                )
        )
    }

    /// Preview only local appearance; persistence still uses the serialized engine queue.
    pub(super) fn preview_appearance(&self, settings: &mut Settings) -> bool {
        match self {
            Self::Appearance(mode) => settings.theme_mode = Some(*mode),
            Self::ThemeChoice(choice) => choice.apply(settings),
            Self::Accent(color) => settings.accent_color = *color,
            Self::TextScale(scale) => settings.text_scale = *scale,
            Self::HardwareAcceleration(enabled) => settings.hardware_acceleration = *enabled,
            Self::DisableHardwareAccelerationFallback => settings.hardware_acceleration = false,
            _ => return false,
        }
        true
    }
}

#[derive(Debug, Clone)]
pub(super) struct Reply {
    pub(super) view_revision: u64,
    pub(super) request_diagnostics_enabled: bool,
    pub(super) request_diagnostics_unconfirmed: bool,
    pub(super) remote: bool,
    pub(super) profile_edit: bool,
    pub(super) profile_import: bool,
    pub(super) profile_updated: bool,
    pub(super) selected_node: Option<String>,
    pub(super) scope: Scope,
    pub(super) recovery_failed: bool,
    pub(super) start_requested: bool,
    pub(super) stop_requested: bool,
    pub(super) settings: Settings,
    pub(super) profiles: Option<Vec<Profile>>,
    pub(super) snapshot: Option<Snapshot>,
    pub(super) rule_document: Option<Arc<rule_manager::Document>>,
    pub(super) rules_applied: bool,
    pub(super) rule_library: Option<rule_library::Reply>,
    pub(super) application_capture: Option<peko::control::CaptureState>,
    pub(super) notice: Result<String, String>,
    pub(super) running: bool,
    pub(super) geo_status: String,
    pub(super) autostart: bool,
    pub(super) protection_changed: bool,
    pub(super) tray_nodes: Option<Option<tray::Nodes>>,
    pub(super) reauth_profile: Option<String>,
}

pub(super) struct ViewContext {
    pub(super) revision: u64,
    pub(super) rule_profile: Option<String>,
    pub(super) active_profile: Option<String>,
    pub(super) protected: bool,
    pub(super) editing_rules: bool,
    pub(super) load_rule_library: bool,
}

impl ViewContext {
    fn refresh_rule(
        &self,
        changed: bool,
        scope: Scope,
        active: Option<&str>,
        exists: impl Fn(&str) -> bool,
    ) -> Option<String> {
        if !changed || scope != Scope::Rules {
            return None;
        }
        let selected = self.rule_profile.as_deref();
        if self.editing_rules && selected.is_some_and(|id| !exists(id)) {
            return None;
        }
        if (!self.editing_rules && selected == self.active_profile.as_deref())
            || selected.is_none_or(|id| !exists(id))
        {
            active.map(str::to_owned)
        } else {
            self.rule_profile.clone()
        }
    }
}

pub(super) async fn execute(
    engine: Arc<Mutex<Engine>>,
    action: Action,
    scope: Scope,
    header: bool,
    context: ViewContext,
    language: Language,
) -> Reply {
    let profile_edit = matches!(&action, Action::EditProfile(..));
    let profile_import = matches!(&action, Action::Import(..));
    let updated_profile_id = match &action {
        Action::UpdateProfile(id) => Some(id.clone()),
        _ => None,
    };
    let updating_profile = updated_profile_id.is_some();
    let selected_node = match &action {
        Action::Select(_, node) => Some(node.clone()),
        _ => None,
    };
    let refresh_tray = matches!(
        action,
        Action::RefreshTray
            | Action::Start
            | Action::Stop
            | Action::ClaudeProtection(_)
            | Action::Activate(_)
            | Action::DeleteProfile(_)
            | Action::Mode(_)
            | Action::Select(..)
            | Action::SaveRules(..)
            | Action::RestoreBackup { .. }
    );
    let start_requested = matches!(action, Action::Start);
    let stop_requested = matches!(action, Action::Stop);
    let include_profiles = !matches!(action, Action::Refresh | Action::LoadRules(_));
    let rule_id = match &action {
        Action::LoadRules(id) | Action::SaveRules(id, _, _) => Some(id.clone()),
        _ => None,
    };
    let saving_rules = matches!(action, Action::SaveRules(..));
    let protection_requested = matches!(action, Action::ClaudeProtection(_));
    let start_requested_flag = matches!(action, Action::Start);
    let activate_target = match &action {
        Action::Activate(id) => Some(id.clone()),
        _ => None,
    };
    let import_result = match &action {
        Action::Import(name, source, age_key) => Some(
            Engine::import_shared(&engine, name.clone(), source.clone(), None, age_key.clone())
                .await
                .map(|()| messages::action_config_imported(language).into()),
        ),
        Action::UpdateProfile(id) => {
            let profile = engine
                .lock()
                .await
                .profiles
                .iter()
                .find(|profile| &profile.id == id)
                .cloned();
            Some(match profile {
                Some(profile) => Engine::import_shared(
                    &engine,
                    profile.name,
                    profile.source,
                    Some(profile.id),
                    None,
                )
                .await
                .map(|()| messages::action_subscription_updated(language).into()),
                None => Err(anyhow::anyhow!("配置不存在")),
            })
        }
        _ => None,
    };
    let fake_ip_preset_result = if let Action::FakeIpFilterPreset(preset) = action {
        Some(
            Engine::set_fake_ip_filter_preset(&engine, preset, None)
                .await
                .map(|()| messages::action_fake_ip_filter_preset_saved(language).into()),
        )
    } else {
        None
    };
    let library_command = matches!(action, Action::RuleLibrary(_));
    let mut library_effect = if let Action::RuleLibrary(command) = &action {
        match command.as_ref() {
            Command::RuleSetImport { .. } | Command::RuleSetRefresh { .. } => {
                let importing = matches!(
                    command.as_ref(),
                    Command::RuleSetImport { draft, .. } if draft.id.is_none()
                );
                Some(
                    Engine::acquire_rule_set(&engine, command.as_ref().clone(), None)
                        .await
                        .map(|status| {
                            if importing {
                                Effect::Imported(status.id)
                            } else {
                                Effect::Refreshed(status.id)
                            }
                        }),
                )
            }
            Command::RuleSetImportPresets {
                keys,
                format,
                expected,
            } => Some(
                Engine::import_rule_set_presets(&engine, keys.clone(), *format, *expected, None)
                    .await
                    .map(Effect::BatchImported),
            ),
            Command::RuleSetApplyScheme {
                scheme_id,
                profile_id,
                proxy_target,
                direct_target,
                reject_target,
                format,
                expected,
            } => Some(
                Engine::apply_rule_set_scheme(
                    &engine,
                    scheme_id.clone(),
                    profile_id.clone(),
                    proxy_target.clone(),
                    direct_target.clone(),
                    reject_target.clone(),
                    *format,
                    *expected,
                    None,
                )
                .await
                .map(Effect::BatchImported),
            ),
            Command::RuleSetRefreshAll => Some(
                Engine::refresh_all_rule_sets(&engine, None)
                    .await
                    .map(Effect::RefreshedAll),
            ),
            _ => None,
        }
    } else {
        None
    };
    let mut engine = engine.lock().await;
    let active_before = engine.settings.active_profile.clone();
    if matches!(
        &action,
        Action::Start
            | Action::Stop
            | Action::SavePorts(_)
            | Action::DnsOverride(_)
            | Action::DnsMode(_)
            | Action::DnsAntiPollution(_)
            | Action::FakeIp(_)
            | Action::FakeIpExcludeCn(_)
            | Action::FakeIpExcludePrivate(_)
            | Action::FakeIpAdd(_)
            | Action::FakeIpRemove(_)
            | Action::FakeIpRestoreDefaults
            | Action::FakeIpFilterPreset(_)
            | Action::Ipv6(_)
            | Action::Udp(_)
            | Action::AutoSwitchPolicy(_)
            | Action::LogLevel(_)
            | Action::TrafficStatsEnabled(_)
            | Action::TrafficStatsRecordHosts(_)
            | Action::TrafficStatsRecordApps(_)
            | Action::ClaudeProtection(_)
            | Action::SaveRules(..)
            | Action::Activate(_)
            | Action::DeleteProfile(_)
            | Action::Mode(_)
            | Action::ProxyMode(_)
            | Action::Select(..)
            | Action::RoutingPipelineOrder(_)
            | Action::ApplicationProxyMode(_)
    ) {
        engine.invalidate_views();
    }
    let result: anyhow::Result<String> = async {
        if !library_command && !action.allowed_during_protection() {
            engine.settings.require_mutable()?;
        }
        match action {
            Action::Refresh => Ok(String::new()),
            Action::RefreshTray => Ok(String::new()),
            Action::Start => {
                if !engine.running() {
                    engine.start_with_proxy_mode().await?;
                }
                Ok(messages::action_core_started(language).into())
            }
            Action::Stop => {
                if engine.running() {
                    engine.stop().await?;
                }
                Ok(messages::action_core_stopped(language).into())
            }
            Action::SavePorts(mixed) => {
                engine.save_ports(mixed).await?;
                Ok(messages::action_port_saved(language).into())
            }
            Action::LoadRules(_) => Ok(String::new()),
            Action::RestoreBackup { ticket, expected } => {
                engine.apply_restore(ticket, expected).await?;
                Ok(messages::action_backup_restored(language).into())
            }
            Action::RuleLibrary(command) => {
                match *command {
                    Command::RuleSetPreview {
                        id,
                        include_revision,
                    } => {
                        library_effect = Some(
                            engine
                                .rule_set_preview(id, include_revision)
                                .await
                                .and_then(|value| {
                                    Ok(Effect::Previewed(serde_json::from_value(value)?))
                                }),
                        );
                    }
                    Command::RuleSetBindings {
                        profile_id,
                        bindings,
                        expected,
                    } => {
                        library_effect = Some(
                            engine
                                .bind_rule_sets(&profile_id, bindings, expected)
                                .await
                                .map(|()| Effect::Changed),
                        );
                    }
                    Command::RuleSetRemove { id, expected } => {
                        library_effect = Some(
                            engine
                                .remove_rule_set(id, expected)
                                .await
                                .map(|()| Effect::Changed),
                        );
                    }
                    Command::RuleSetList
                    | Command::RuleSetImport { .. }
                    | Command::RuleSetRefresh { .. }
                    | Command::RuleSetImportPresets { .. }
                    | Command::RuleSetApplyScheme { .. }
                    | Command::RuleSetRefreshAll => {}
                    _ => unreachable!("rule library action must use rule set commands"),
                }
                Ok(String::new())
            }
            Action::SaveRules(id, rules, saved) => {
                engine
                    .save_profile_rules_checked(&id, rules, Some(rule_manager::revision(&saved)?))
                    .await?;
                Ok(if engine.settings.active_profile.as_deref() == Some(&id) {
                    messages::action_active_rules_saved(language)
                } else {
                    messages::action_inactive_rules_saved(language)
                }
                .into())
            }
            Action::Appearance(theme_mode) => {
                let settings = Settings {
                    theme_mode: Some(theme_mode),
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_appearance_saved(language).into())
            }
            Action::ThemeChoice(choice) => {
                let mut settings = engine.settings.clone();
                choice.apply(&mut settings);
                engine.save_settings(settings).await?;
                Ok(messages::action_appearance_saved(language).into())
            }
            Action::HideSeasonalGreeting => {
                let settings = Settings {
                    hide_seasonal_greeting: true,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(String::new())
            }
            Action::Accent(accent_color) => {
                let settings = Settings {
                    accent_color,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_accent_saved(language).into())
            }
            Action::TextScale(text_scale) => {
                let settings = Settings {
                    text_scale,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_text_size_saved(language).into())
            }
            Action::HardwareAcceleration(hardware_acceleration) => {
                let settings = Settings {
                    hardware_acceleration,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(if hardware_acceleration {
                    messages::action_hardware_acceleration_enabled(language)
                } else {
                    messages::action_hardware_acceleration_disabled(language)
                }
                .into())
            }
            Action::DisableHardwareAccelerationFallback => {
                let settings = Settings {
                    hardware_acceleration: false,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(String::new())
            }
            Action::TraySpeed(tray_speed) => {
                let settings = Settings {
                    tray_speed,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_tray_display_saved(language).into())
            }
            Action::TraySpeedHideIcon(tray_speed_hide_icon) => {
                let settings = Settings {
                    tray_speed_hide_icon,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_tray_display_saved(language).into())
            }
            Action::LogLevel(log_level) => {
                let settings = Settings {
                    log_level,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_log_level_saved(language).into())
            }
            Action::SetLanguage(language) => {
                if engine.settings.language != language {
                    let settings = Settings {
                        language,
                        ..engine.settings.clone()
                    };
                    engine.save_settings(settings).await?;
                }
                Ok(String::new())
            }
            Action::UpdatePrereleases(update_prereleases) => {
                let settings = Settings {
                    update_prereleases,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_update_channel_saved(language).into())
            }
            Action::DnsOverride(dns_override) => {
                // DNS override owns Fake-IP and anti-pollution split DNS:
                // turning it off also turns off dependent preferences instead
                // of leaving a stale on state. Turning it back on restores
                // anti-pollution DNS for Smart Real-IP mode.
                let fake_ip =
                    dns_override && engine.settings.dns_override && engine.settings.fake_ip;
                let dns_anti_pollution = if !dns_override {
                    false
                } else if !engine.settings.dns_override {
                    matches!(
                        engine.settings.dns_mode,
                        peko_client_core::config::DnsResolutionMode::SmartRealIp
                    )
                } else {
                    engine.settings.dns_anti_pollution
                };
                let mut settings = Settings {
                    dns_override,
                    dns_anti_pollution,
                    fake_ip,
                    ..engine.settings.clone()
                };
                settings.dns_mode = settings.effective_dns_mode();
                engine.save_settings(settings).await?;
                Ok(match (dns_override, fake_ip) {
                    (true, true) => messages::action_dns_override_fake_ip_on(language),
                    (true, false) => messages::action_dns_override_fake_ip_off(language),
                    (false, _) => messages::action_dns_override_disabled(language),
                }
                .into())
            }
            Action::DnsMode(mode) => {
                if !engine.settings.dns_override {
                    anyhow::bail!("请先开启 DNS 覆盖，再切换 DNS 解析模式");
                }
                let mut settings = engine.settings.clone();
                settings.set_dns_mode(mode);
                engine.save_settings(settings).await?;
                Ok(messages::action_dns_mode_saved(language).into())
            }
            Action::DnsAntiPollution(dns_anti_pollution) => {
                if dns_anti_pollution && !engine.settings.dns_override {
                    anyhow::bail!("请先开启 DNS 覆盖，再启用防污染分流 DNS");
                }
                let settings = Settings {
                    dns_anti_pollution,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(if dns_anti_pollution {
                    messages::action_dns_anti_pollution_enabled(language)
                } else {
                    messages::action_dns_anti_pollution_disabled(language)
                }
                .into())
            }
            Action::FakeIp(fake_ip) => {
                if fake_ip && !engine.settings.dns_override {
                    anyhow::bail!("请先开启 DNS 覆盖，再启用 Fake-IP");
                }
                let settings = Settings {
                    fake_ip,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(if fake_ip {
                    messages::action_fake_ip_enabled(language)
                } else {
                    messages::action_fake_ip_disabled(language)
                }
                .into())
            }
            Action::FakeIpExcludeCn(fake_ip_exclude_cn) => {
                if fake_ip_exclude_cn && !engine.settings.dns_override {
                    anyhow::bail!("请先开启 DNS 覆盖");
                }
                let settings = Settings {
                    fake_ip_exclude_cn,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(if fake_ip_exclude_cn {
                    messages::action_fake_ip_exclude_cn_enabled(language)
                } else {
                    messages::action_fake_ip_exclude_cn_disabled(language)
                }
                .into())
            }
            Action::FakeIpExcludePrivate(fake_ip_exclude_private) => {
                if fake_ip_exclude_private && !engine.settings.dns_override {
                    anyhow::bail!("请先开启 DNS 覆盖");
                }
                let settings = Settings {
                    fake_ip_exclude_private,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(if fake_ip_exclude_private {
                    messages::action_fake_ip_exclude_private_enabled(language)
                } else {
                    messages::action_fake_ip_exclude_private_disabled(language)
                }
                .into())
            }
            Action::FakeIpAdd(values) => {
                let mut settings = engine.settings.clone();
                settings.add_fake_ip_exclusions(&values)?;
                engine.save_settings(settings).await?;
                Ok(messages::action_fake_ip_exclusions_saved(language).into())
            }
            Action::FakeIpRemove(domain) => {
                let mut settings = engine.settings.clone();
                settings.remove_fake_ip_exclusion(&domain)?;
                engine.save_settings(settings).await?;
                Ok(messages::action_fake_ip_exclusions_saved(language).into())
            }
            Action::FakeIpRestoreDefaults => {
                let mut settings = engine.settings.clone();
                settings.restore_fake_ip_defaults()?;
                engine.save_settings(settings).await?;
                Ok(messages::action_dns_exclusions_restored(language).into())
            }
            Action::FakeIpFilterPreset(_) => {
                fake_ip_preset_result.expect("fake-ip preset action handled before locking")
            }
            Action::Ipv6(ipv6) => {
                let settings = Settings {
                    ipv6,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_ipv6_saved(language).into())
            }
            Action::Udp(udp) => {
                let settings = Settings {
                    udp,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_udp_saved(language).into())
            }
            Action::AutoSwitchPolicy(auto_switch_policy) => {
                let settings = Settings {
                    auto_switch_policy,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_auto_switch_policy_saved(language).into())
            }
            Action::GroupAutoSwitchPolicy(group, policy) => {
                let mut settings = engine.settings.clone();
                if settings.set_group_auto_switch_policy(&group, policy) {
                    engine.save_settings(settings).await?;
                }
                Ok(match policy {
                    Some(policy) => messages::action_group_auto_switch_policy_saved(
                        language,
                        &group,
                        policy.short_label(language),
                    ),
                    None => messages::action_group_auto_switch_policy_reset(language, &group),
                })
            }
            Action::ClaudeProtection(enabled) => {
                engine.claude_protection(enabled).await?;
                Ok(if enabled {
                    messages::action_claude_protection_enabled(language)
                } else {
                    messages::action_claude_protection_disabled(language)
                }
                .into())
            }
            Action::Autostart(enabled) => {
                tokio::task::spawn_blocking(move || platform::set_autostart(enabled)).await??;
                Ok(if enabled {
                    messages::action_autostart_enabled(language)
                } else {
                    messages::action_autostart_disabled(language)
                }
                .into())
            }
            Action::DelayInterval(minutes) => {
                let settings = Settings {
                    delay_interval_minutes: minutes,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_delay_interval_saved(language).into())
            }
            Action::SubscriptionInterval(minutes) => {
                let settings = Settings {
                    subscription_update_interval_minutes: minutes,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_subscription_interval_saved(language).into())
            }
            Action::SubscriptionGroupConflict(policy) => {
                let settings = Settings {
                    subscription_group_conflict_policy: policy,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_subscription_group_conflict_saved(language).into())
            }
            Action::UpdateInterval(minutes) => {
                let settings = Settings {
                    update_check_interval_minutes: minutes,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_update_interval_saved(language).into())
            }
            Action::GeoInterval(minutes) => {
                let settings = Settings {
                    geo_update_interval_minutes: minutes,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_geo_interval_saved(language).into())
            }
            Action::PacInterval(minutes) => {
                let settings = Settings {
                    pac_update_interval_minutes: minutes,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_pac_interval_saved(language).into())
            }
            Action::BackupWebDavUrl(url) => {
                let settings = Settings {
                    webdav_backup_url: url,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_backup_webdav_url_saved(language).into())
            }
            Action::NodeSort(node_sort) => {
                let settings = Settings {
                    node_sort,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_node_sort_saved(language).into())
            }
            Action::GroupPagination(proxy_groups_paginated) => {
                let settings = Settings {
                    proxy_groups_paginated,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_group_view_saved(language).into())
            }
            Action::ProfilePagination(profiles_paginated) => {
                let settings = Settings {
                    profiles_paginated,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_subscription_view_saved(language).into())
            }
            Action::DeleteProfile(id) => {
                engine.delete_profile(&id).await?;
                Ok(messages::action_subscription_deleted(language).into())
            }
            Action::OpenProfiles => {
                platform::open_directory(&engine.store.root.join("profiles"))?;
                Ok(messages::action_subscription_directory_opened(language).into())
            }
            Action::Import(..)
            | Action::ImportWithPlugin { .. }
            | Action::EditProfilePlugin { .. }
            | Action::UpdateProfile(_) => {
                import_result.expect("import actions are handled before locking")
            }
            Action::EditProfile(id, name, source, age) => {
                engine.edit_profile_with_age(&id, &name, &source, age)?;
                Ok(messages::action_subscription_edited(language).into())
            }
            Action::Activate(id) => {
                engine.activate(id).await?;
                Ok(messages::action_active_profile_changed(language).into())
            }
            Action::Mode(mode) => {
                engine.select_mode(&mode).await?;
                Ok(messages::action_routing_mode_changed(language).into())
            }
            Action::RoutingPipelineOrder(order) => {
                engine.set_routing_pipeline_order(order).await?;
                Ok(messages::action_routing_pipeline_order_changed(language).into())
            }
            Action::ApplicationProxyMode(mode) => {
                let settings = Settings {
                    desktop_application_proxy_mode: mode,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_application_proxy_mode_saved(language).into())
            }
            Action::ProxyMode(mode) => {
                engine.select_proxy_mode(mode).await?;
                Ok(match mode {
                    ProxyMode::System => messages::action_system_proxy_enabled(language),
                    ProxyMode::Tun => messages::action_tun_enabled(language),
                    ProxyMode::Pac => messages::action_pac_enabled(language),
                    ProxyMode::Off => messages::action_proxy_mode_disabled(language),
                }
                .into())
            }
            Action::ToggleProxy(method) => {
                let current = engine.current_proxy_selection().await?;
                let next = match method {
                    ProxyMethod::System => current.toggle_system_proxy(),
                    ProxyMethod::Tun => current.toggle_tun(),
                    ProxyMethod::Pac => current.toggle_pac(),
                };
                engine.select_proxy_selection(next).await?;
                Ok(match method {
                    ProxyMethod::System => {
                        if next.system_proxy {
                            messages::action_system_proxy_enabled(language)
                        } else {
                            messages::action_system_proxy_disabled(language)
                        }
                    }
                    ProxyMethod::Tun => {
                        if next.tun {
                            messages::action_tun_enabled(language)
                        } else {
                            messages::action_tun_disabled(language)
                        }
                    }
                    ProxyMethod::Pac => {
                        if next.pac {
                            messages::action_pac_enabled(language)
                        } else {
                            messages::action_pac_disabled(language)
                        }
                    }
                }
                .into())
            }
            Action::Select(group, node) => {
                engine.select_node(&group, &node).await?;
                Ok(messages::action_node_selected(language, node))
            }
            Action::Close(id) => {
                engine.api.close_connection(&id).await?;
                Ok(messages::action_connection_closed(language).into())
            }
            Action::CloseAll => {
                engine.api.close_connections().await?;
                Ok(messages::action_connections_closed(language).into())
            }
            Action::RequestDiagnostics { enabled, revision } => {
                let result = engine
                    .set_request_diagnostics_for_view(enabled, revision)
                    .await;
                let unsupported = result.as_ref().err().is_some_and(|error| {
                    error.to_string().starts_with("当前内核不支持请求诊断开关")
                });
                if unsupported {
                    anyhow::bail!(messages::connection_recording_unsupported(language));
                }
                result.map(|()| String::new())
            }
            Action::ClearLogs => {
                engine.clear_logs()?;
                Ok(messages::action_logs_cleared(language).into())
            }
            Action::TrafficStatsEnabled(traffic_stats_enabled) => {
                let settings = Settings {
                    traffic_stats_enabled,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(if traffic_stats_enabled {
                    messages::action_traffic_stats_enabled(language)
                } else {
                    messages::action_traffic_stats_disabled(language)
                }
                .into())
            }
            Action::TrafficStatsRecordHosts(traffic_stats_record_hosts) => {
                let settings = Settings {
                    traffic_stats_record_hosts,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_traffic_record_hosts_saved(language).into())
            }
            Action::TrafficStatsRecordApps(traffic_stats_record_apps) => {
                let settings = Settings {
                    traffic_stats_record_apps,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
                Ok(messages::action_traffic_record_apps_saved(language).into())
            }
        }
    }
    .await;
    let rules_applied = saving_rules && result.is_ok();
    let profile_updated = updating_profile && result.is_ok();
    let protection_changed = protection_requested && result.is_ok();
    let recovery_failed = result.as_ref().is_err_and(|e| {
        e.downcast_ref::<peko_client_core::config::documents::Recovery>()
            .is_some_and(|r| r.critical())
    });
    let reauth_error = result
        .as_ref()
        .err()
        .and_then(peko_client_core::import_plugins::reauth_error_message)
        .is_some();
    let mut notice = result.map_err(|e| format!("{e:#}"));
    // The editor uses the original YAML, not the lossy core rule API. Avoid
    // retaining a second complete rule list on this page.
    let poll_scope = if scope == Scope::Rules {
        Scope::Other
    } else {
        scope
    };
    let skip_live_poll = should_skip_live_poll(
        profile_import,
        profile_edit,
        updated_profile_id.as_deref(),
        engine.settings.active_profile.as_deref(),
    );
    let was_running = engine.running();
    let snapshot = if skip_live_poll {
        None
    } else {
        match engine.poll_with_header(poll_scope, header).await {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                let error = format!("{error:#}");
                if was_running && !engine.running() && notice.is_ok() {
                    notice = Err(error);
                } else {
                    engine.record_failure(&error);
                }
                None
            }
        }
    };
    // A remote poll refreshes metadata as well. Compare revisions afterwards,
    // so console edits do not need an unrelated GUI action to become visible.
    let external_change = context.revision != engine.view_revision();
    let library_failure = library_effect
        .as_ref()
        .and_then(|effect| effect.as_ref().err());
    let library_critical = library_failure
        .and_then(|error| error.downcast_ref::<peko_client_core::config::documents::Recovery>())
        .is_some_and(|recovery| recovery.critical());
    if let Some(error) = library_failure {
        engine.record_failure(&format!("{error:#}"));
    }
    let rule_library = if library_command
        || (scope == Scope::Rules && (context.load_rule_library || external_change))
    {
        Some(rule_library::Reply {
            catalog: engine
                .rule_set_list()
                .await
                .map_err(|error| format!("{error:#}")),
            critical: library_critical,
            effect: library_effect.map(|effect| effect.map_err(|error| format!("{error:#}"))),
        })
    } else {
        None
    };
    let protection_changed =
        protection_changed || context.protected != engine.settings.claude_protection.is_some();
    let rule_id = rule_id.or_else(|| {
        context.refresh_rule(
            external_change,
            scope,
            engine.settings.active_profile.as_deref(),
            |id| engine.profiles.iter().any(|profile| profile.id == id),
        )
    });
    let rule_document = rule_id.and_then(|id| match engine.rule_document(&id) {
        Ok(doc) => Some(Arc::new(doc)),
        Err(e) => {
            notice = Err(format!("{e:#}"));
            None
        }
    });
    if let Err(error) = &notice {
        engine.record_failure(error);
    }
    let tray_nodes = if !skip_live_poll && (refresh_tray || external_change || profile_updated) {
        Some(engine.tray_nodes().await.unwrap_or(None))
    } else {
        None
    };
    let application_capture = engine.application_capture_state();
    let reauth_profile = if notice.is_err() && reauth_error {
        activate_target.or_else(|| start_requested_flag.then_some(active_before).flatten())
    } else {
        None
    };
    Reply {
        view_revision: engine.view_revision(),
        request_diagnostics_enabled: engine.request_diagnostics_enabled(),
        request_diagnostics_unconfirmed: engine.request_diagnostics_unconfirmed(),
        remote: engine.is_remote(),
        profile_edit,
        profile_import,
        profile_updated,
        selected_node: notice.is_ok().then_some(selected_node).flatten(),
        tray_nodes,
        scope,
        recovery_failed,
        start_requested,
        stop_requested,
        settings: engine.settings.clone(),
        profiles: (include_profiles || external_change).then(|| engine.profiles.clone()),
        snapshot,
        rule_document,
        rules_applied,
        rule_library,
        application_capture,
        notice,
        running: engine.running(),
        geo_status: engine.geo_manifest.display_status(),
        autostart: platform::autostart_enabled().unwrap_or(false),
        protection_changed,
        reauth_profile,
    }
}

fn should_skip_live_poll(
    profile_import: bool,
    profile_edit: bool,
    updated_profile_id: Option<&str>,
    active_profile: Option<&str>,
) -> bool {
    let updating_inactive_profile = updated_profile_id.is_some_and(|id| active_profile != Some(id));
    profile_import || profile_edit || updating_inactive_profile
}

#[cfg(test)]
mod synchronization_tests {
    use super::*;

    #[test]
    fn protection_allows_observation_and_disable_but_rejects_mutations() {
        for allowed in [
            Action::Refresh,
            Action::Start,
            Action::LoadRules("fixture".into()),
            Action::OpenProfiles,
            Action::ClearLogs,
            Action::ClaudeProtection(false),
            Action::Appearance(peko_client_core::config::ThemeMode::Dark),
            Action::Accent(peko_client_core::config::AccentColor::Blue),
            Action::TextScale(125),
            Action::HardwareAcceleration(true),
            Action::TraySpeed(true),
            Action::TraySpeedHideIcon(true),
            Action::SetLanguage(LanguagePreference::English),
            Action::NodeSort(proxy_order::NodeSort::Name),
            Action::GroupPagination(true),
        ] {
            assert!(allowed.allowed_during_protection());
        }
        for blocked in [
            Action::SavePorts(7897),
            Action::UpdatePrereleases(true),
            Action::DnsOverride(true),
            Action::DnsMode(peko_client_core::config::DnsResolutionMode::SmartRealIp),
            Action::DnsAntiPollution(true),
            Action::FakeIp(true),
            Action::FakeIpExcludeCn(true),
            Action::FakeIpExcludePrivate(true),
            Action::FakeIpAdd(vec!["example.test".into()]),
            Action::FakeIpRemove("example.test".into()),
            Action::FakeIpRestoreDefaults,
            Action::Ipv6(true),
            Action::Udp(true),
            Action::RoutingPipelineOrder(
                peko_client_core::rule_manager::RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
            ),
            Action::ApplicationProxyMode(
                peko_client_core::desktop_application_rules::ApplicationProxyMode::Whitelist,
            ),
            Action::AutoSwitchPolicy(peko_client_core::config::AutoSwitchPolicy::Conservative),
            Action::Import("fixture".into(), "https://example.test".into(), None),
            Action::EditProfile(
                "fixture".into(),
                "fixture".into(),
                "https://example.test".into(),
                AgeKeyUpdate::Keep,
            ),
            Action::UpdateProfile("fixture".into()),
            Action::Autostart(true),
            Action::DelayInterval(30),
            Action::SubscriptionInterval(360),
            Action::UpdateInterval(360),
            Action::GeoInterval(1440),
            Action::PacInterval(360),
            Action::BackupWebDavUrl(peko_client_core::config::DEFAULT_WEBDAV_BACKUP_URL.into()),
            Action::Mode("rule".into()),
            Action::ProxyMode(ProxyMode::Tun),
            Action::Stop,
            Action::Select("GLOBAL".into(), "DIRECT".into()),
            Action::Close("fixture".into()),
            Action::CloseAll,
            Action::ClaudeProtection(true),
            Action::TrafficStatsEnabled(true),
            Action::TrafficStatsRecordHosts(false),
            Action::TrafficStatsRecordApps(false),
        ] {
            assert!(!blocked.allowed_during_protection());
        }
    }

    #[test]
    fn console_profile_changes_follow_the_active_profile_without_discarding_drafts() {
        let mut context = ViewContext {
            revision: 1,
            rule_profile: Some("old".into()),
            active_profile: Some("old".into()),
            protected: false,
            load_rule_library: false,
            editing_rules: false,
        };
        assert_eq!(
            context
                .refresh_rule(true, Scope::Rules, Some("new"), |_| true)
                .as_deref(),
            Some("new")
        );
        assert!(
            context
                .refresh_rule(false, Scope::Rules, Some("new"), |_| true)
                .is_none()
        );
        context.editing_rules = true;
        assert_eq!(
            context
                .refresh_rule(true, Scope::Rules, Some("new"), |_| true)
                .as_deref(),
            Some("old")
        );
        assert!(
            context
                .refresh_rule(true, Scope::Rules, Some("new"), |id| id != "old")
                .is_none()
        );
    }

    #[test]
    fn subscription_import_edit_and_inactive_update_skip_blocking_live_poll() {
        assert!(should_skip_live_poll(true, false, None, Some("active")));
        assert!(should_skip_live_poll(false, true, None, Some("active")));
        assert!(should_skip_live_poll(
            false,
            false,
            Some("other"),
            Some("active")
        ));
        assert!(!should_skip_live_poll(
            false,
            false,
            Some("active"),
            Some("active")
        ));
        assert!(!should_skip_live_poll(false, false, None, Some("active")));
    }
}
