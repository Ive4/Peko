use super::*;
use peko_desktop_protocol::Intent;

fn parse_context_index(raw: &str) -> Option<(u64, usize)> {
    let (context, index) = raw.split_once(':')?;
    Some((context.parse().ok()?, index.parse().ok()?))
}

fn parse_route_mode(raw: &str) -> Option<peko_client_core::application_rules::RouteMode> {
    raw.parse::<usize>()
        .ok()
        .and_then(peko_client_core::application_rules::RouteMode::from_index)
}

fn allowed_during_protection(intent: Intent, value: &str) -> bool {
    matches!(
        intent,
        Intent::Navigate
            | Intent::RestartCore
            | Intent::Appearance
            | Intent::ThemeChoice
            | Intent::ImportTheme
            | Intent::RemoveTheme
            | Intent::ExportThemePrompt
            | Intent::DismissSeasonalGreeting
            | Intent::AccentPicker
            | Intent::AccentColor
            | Intent::TextScale
            | Intent::HardwareAcceleration
            | Intent::TraySpeed
            | Intent::TraySpeedHideIcon
            | Intent::Language
            | Intent::NodeSort
            | Intent::GroupPagination
            | Intent::ProfilePagination
            | Intent::WindowWidth
            | Intent::WindowHeight
            | Intent::ResetWindow
            | Intent::RuleSelect
            | Intent::RuleSetToggle
            | Intent::RuleSetList
            | Intent::RuleSetSelect
            | Intent::RuleSetPreview
            | Intent::RuleFilter
            | Intent::RuleProfile
            | Intent::RuleConfirmProfile
            | Intent::ApplicationRulesOpen
            | Intent::ApplicationRulesProfile
            | Intent::ApplicationRulesSearch
            | Intent::ApplicationRulesFilter
            | Intent::ApplicationRulesPickerToggle
            | Intent::ApplicationRulesPickerSearch
            | Intent::ApplicationRulesPickerRefresh
            | Intent::ApplicationRulesRevert
            | Intent::ApplicationRulesTestNodes
            | Intent::ConnectionRouteApp
            | Intent::TrafficDetailRouteApp
            | Intent::ProxySubFilter
            | Intent::ApplicationCaptureOpen
            | Intent::ApplicationCaptureSearch
            | Intent::ApplicationCaptureRevert
            | Intent::ApplicationCaptureRefresh
            | Intent::Query
            | Intent::DismissNotice
            | Intent::SystemNotification
            | Intent::ToggleGroup
            | Intent::GroupDelay
            | Intent::GroupHealthOpen
            | Intent::GroupHealthRetest
            | Intent::GroupHealthRefresh
            | Intent::GroupHealthClose
            | Intent::GroupPage
            | Intent::NodeDelay
            | Intent::ListPage
            | Intent::ConnectionSort
            | Intent::ConnectionDetail
            | Intent::ConnectionView
            | Intent::ConnectionFilter
            | Intent::OpenProfiles
            | Intent::CloseProfile
            | Intent::ExportLogs
            | Intent::ExportDiagnostics
            | Intent::ReportIssue
            | Intent::LogLevel
            | Intent::ClearLogs
            | Intent::LogDetail
            | Intent::TestUrl
            | Intent::Probe
            | Intent::PacStatus
            | Intent::PacTarget
            | Intent::PacPreview
            | Intent::NetworkTool
            | Intent::ProbeCancel
            | Intent::SiteAll
            | Intent::SiteCancel
            | Intent::SiteCategory
            | Intent::SiteOpenCategory
            | Intent::SiteStatus
            | Intent::SiteRegion
            | Intent::SiteDetail
            | Intent::SiteReset
            | Intent::SiteReport
            | Intent::SiteRetest
            | Intent::SiteProbe
            | Intent::ClaudeStart
            | Intent::ClaudeCancel
            | Intent::ClaudeCloseSession
            | Intent::ClaudeFilter
            | Intent::ClaudePage
            | Intent::ClaudeGuide
            | Intent::ClaudeBrowser
            | Intent::ClaudeCopyScript
            | Intent::ClaudeExport
            | Intent::RuleCloseEditor
            | Intent::RuleCancelProfile
            | Intent::Confirm
            | Intent::CancelConfirm
            | Intent::CloseDetail
            | Intent::Copy
            | Intent::Escape
            | Intent::FocusSearch
            | Intent::Quit
            | Intent::CancelUpdate
            | Intent::OpenRelease
            | Intent::OpenGuide
            | Intent::OpenWebsite
            | Intent::OverviewNetworkRefresh
            | Intent::OverviewServicesRefresh
            | Intent::OverviewPrivacy
            | Intent::DoctorOpen
            | Intent::DoctorRun
            | Intent::DoctorOnline
            | Intent::DoctorCategory
            | Intent::DoctorOnlyIssues
            | Intent::DoctorToggleItem
            | Intent::DoctorFixPreview
            | Intent::DoctorJump
            | Intent::DoctorDismissFix
            | Intent::TrafficRefresh
            | Intent::TrafficToggleSettings
            | Intent::TrafficToggleDim
            | Intent::TrafficApplyPreset
            | Intent::TrafficSetRange
            | Intent::TrafficSetScope
            | Intent::TrafficSetSearch
            | Intent::TrafficSetSort
            | Intent::TrafficSetPage
            | Intent::TrafficAddFilter
            | Intent::TrafficRemoveFilter
            | Intent::TrafficClearFilters
            | Intent::TrafficOpenDetail
            | Intent::BrowserExtensionStatus
            | Intent::BrowserExtensionOpenRepo
            | Intent::PluginFilter
            | Intent::PluginTab
            | Intent::PluginSearch
    ) || (intent == Intent::ApplicationRulesRefresh && value != "reapply")
        || (intent == Intent::ClaudeProtection && value == "false")
        || (intent == Intent::FakeIpEditor && value == "false")
        || (intent == Intent::PluginAction
            && matches!(value, "open-dir" | "open-root" | "open-repo"))
}

impl App {
    fn category(&self, text: &str) -> CategoryFilter {
        ip_report::Report::from_results(&self.site_results)
            .categories
            .into_iter()
            .find(|category| category.name == text)
            .map_or(CategoryFilter::All, |category| {
                CategoryFilter::Group(category.name)
            })
    }
    fn region(&self, text: &str) -> RegionFilter {
        if text == "未识别地区" {
            return RegionFilter::Unidentified;
        }
        self.site_results
            .iter()
            .filter_map(|result| ip_report::region(result.as_ref()))
            .find(|code| RegionFilter::Country(code).to_string() == text)
            .map_or(RegionFilter::All, RegionFilter::Country)
    }
    pub(super) fn intent(&mut self, intent: Intent, a: &str, b: &str) -> Task<Message> {
        use application_capture_view::Event as AC;
        use application_rules_view::Event as A;
        use claude_view::Event as C;
        use rules_view::Event as R;
        if (self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some())
            && !allowed_during_protection(intent, a)
        {
            return Task::none();
        }
        let boolean = |value: &str| value == "true";
        let message = match intent {
            Intent::BackupExport => Message::PickBackup(true),
            Intent::BackupPreview => Message::PickBackup(false),
            Intent::BackupScope => {
                if self.page == Page::Settings
                    && !self.picking_file
                    && !self.backup_busy
                    && self.confirmation.is_none()
                {
                    match a {
                        "profiles" => self.backup_scope = RestoreScope::ProfilesOnly,
                        "portable" => self.backup_scope = RestoreScope::PortableSettingsAndProfiles,
                        _ => {}
                    }
                }
                return Task::none();
            }
            Intent::BackupWebdavUrl => Message::BackupWebdavUrlInput(a.into()),
            Intent::SaveBackupWebdavUrl => {
                if !a.is_empty() {
                    self.backup_webdav_url_input = a.into();
                }
                Message::SaveBackupWebdavUrl
            }
            Intent::ApplicationRulesOpen => Message::ApplicationRules(A::Open),
            Intent::ApplicationRulesProfile => Message::ApplicationRules(A::Profile(a.into())),
            Intent::ApplicationRulesSearch => Message::ApplicationRules(A::Search(a.into())),
            Intent::ApplicationRulesFilter => Message::ApplicationRules(A::Filter(a.into())),
            Intent::ApplicationRulesPick => Message::ApplicationRules(A::Pick),
            Intent::ApplicationRulesPickerToggle => Message::ApplicationRules(A::PickerToggle),
            Intent::ApplicationRulesPickerSearch => {
                Message::ApplicationRules(A::PickerSearch(a.into()))
            }
            Intent::ApplicationRulesPickerRefresh => Message::ApplicationRules(A::PickerRefresh),
            Intent::ApplicationRulesPickerAdd => Message::ApplicationRules(A::PickerAdd(a.into())),
            Intent::ApplicationRulesGroupName => Message::ApplicationRules(A::GroupName(a.into())),
            Intent::ApplicationRulesGroupAssign => Message::ApplicationRules(A::GroupAssign {
                path: a.into(),
                group_name: b.into(),
            }),
            Intent::ApplicationRulesGroupTarget => {
                let Some((context, index)) = b.split_once(':') else {
                    return Task::none();
                };
                let (Ok(context), Ok(index)) = (context.parse(), index.parse()) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::GroupTarget {
                    group_id: a.into(),
                    context,
                    index,
                })
            }
            Intent::ApplicationRulesGroupMissing => Message::ApplicationRules(A::GroupMissing {
                group_id: a.into(),
                reject: boolean(b),
            }),
            Intent::ApplicationRulesGroupRouteMode => {
                let Some(mode) = parse_route_mode(b) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::GroupRouteMode {
                    group_id: a.into(),
                    mode,
                })
            }
            Intent::ApplicationRulesSave => Message::ApplicationRules(A::Save),
            Intent::ConnectionRouteApp => Message::ConnectionRouteApp(a.into()),
            Intent::ProxySubFilter => Message::ProxySubFilter(a.into()),
            Intent::ApplicationRulesMatchMode => {
                let Some(mode) = b
                    .parse::<usize>()
                    .ok()
                    .and_then(peko_client_core::desktop_application_rules::MatchMode::from_index)
                else {
                    return Task::none();
                };
                Message::ApplicationRules(A::MatchMode {
                    path: a.into(),
                    mode,
                })
            }
            Intent::ApplicationRulesMatchDir => match b {
                "up" => Message::ApplicationRules(A::MatchDir {
                    path: a.into(),
                    reset: false,
                }),
                "reset" => Message::ApplicationRules(A::MatchDir {
                    path: a.into(),
                    reset: true,
                }),
                _ => return Task::none(),
            },
            Intent::ApplicationRulesTarget => {
                let Some((context, index)) = b.split_once(':') else {
                    return Task::none();
                };
                let (Ok(context), Ok(index)) = (context.parse(), index.parse()) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::Target {
                    path: a.into(),
                    context,
                    index,
                })
            }
            Intent::ApplicationRulesMissing => {
                Message::ApplicationRules(A::Missing(a.into(), boolean(b)))
            }
            Intent::ApplicationRulesRouteMode => {
                let Some(mode) = parse_route_mode(b) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::RouteMode {
                    path: a.into(),
                    mode,
                })
            }
            Intent::ApplicationRulesDefaultTarget => {
                let Some((context, index)) = parse_context_index(a) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::DefaultTarget { context, index })
            }
            Intent::ApplicationRulesDefaultMissing => {
                Message::ApplicationRules(A::DefaultMissing(boolean(a)))
            }
            Intent::ApplicationRulesDefaultRouteMode => {
                let Some(mode) = parse_route_mode(a) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::DefaultRouteMode(mode))
            }
            Intent::ApplicationRulesCustomRuleKind => {
                let Ok(index) = a.parse::<usize>() else {
                    return Task::none();
                };
                Message::ApplicationRules(A::CustomRuleKind(index))
            }
            Intent::ApplicationRulesCustomRuleValue => {
                Message::ApplicationRules(A::CustomRuleValue(a.into()))
            }
            Intent::ApplicationRulesCustomRuleTarget => {
                let Some((context, index)) = parse_context_index(a) else {
                    return Task::none();
                };
                Message::ApplicationRules(A::CustomRuleTarget { context, index })
            }
            Intent::ApplicationRulesCustomRuleAdd => {
                Message::ApplicationRules(A::CustomRuleAdd(a.into()))
            }
            Intent::ApplicationRulesCustomRuleRemove => {
                let Ok(index) = b.parse::<usize>() else {
                    return Task::none();
                };
                Message::ApplicationRules(A::CustomRuleRemove {
                    path: a.into(),
                    index,
                })
            }
            Intent::ApplicationRulesRemove => Message::ApplicationRules(A::Remove(a.into())),
            Intent::ApplicationRulesRevert => Message::ApplicationRules(A::Revert),
            Intent::ApplicationRulesRefresh => {
                if a == "reapply" {
                    Message::ApplicationRules(A::Reapply)
                } else {
                    Message::ApplicationRules(A::Refresh)
                }
            }
            Intent::ApplicationRulesTestNodes => Message::ApplicationRulesTestNodes(a.into()),
            Intent::ApplicationCaptureOpen => Message::ApplicationCapture(AC::Open),
            Intent::ApplicationCaptureMode => Message::ApplicationCapture(AC::Mode(a.into())),
            Intent::ApplicationCaptureSearch => Message::ApplicationCapture(AC::Search(a.into())),
            Intent::ApplicationCapturePick => Message::ApplicationCapture(AC::Pick),
            Intent::ApplicationCaptureRemove => Message::ApplicationCapture(AC::Remove(a.into())),
            Intent::ApplicationCaptureRevert => Message::ApplicationCapture(AC::Revert),
            Intent::ApplicationCaptureRefresh => Message::ApplicationCapture(AC::Refresh),
            Intent::PickFile => {
                if !boolean(a) {
                    self.import_open = true;
                }
                Message::PickFile(boolean(a))
            }
            Intent::RuleSetToggle
            | Intent::RuleSetList
            | Intent::RuleSetSelect
            | Intent::RuleSetName
            | Intent::RuleSetSource
            | Intent::RuleSetLocal
            | Intent::RuleSetReplacement
            | Intent::RuleSetImportMode
            | Intent::RuleSetPreset
            | Intent::RuleSetPresetImport
            | Intent::RuleSetScheme
            | Intent::RuleSetSchemeProxy
            | Intent::RuleSetSchemeDirect
            | Intent::RuleSetSchemeReject
            | Intent::RuleSetSchemeApply
            | Intent::RuleSetRefreshAll
            | Intent::RuleSetFormat
            | Intent::RuleSetBehavior
            | Intent::RuleSetImport
            | Intent::RuleSetRefresh
            | Intent::RuleSetPreview
            | Intent::RuleSetTarget
            | Intent::RuleSetBind
            | Intent::RuleSetUnbind
            | Intent::RuleSetRemove => {
                return self.rule_library_intent(intent, a);
            }
            Intent::RuleToggle => match a.parse::<usize>() {
                Ok(index) if index < 5 => Message::Rules(R::Toggle(index, boolean(b))),
                _ => Message::Noop,
            },
            Intent::RuleProfile => self.profiles.iter().find(|profile| profile.id == a).map_or(
                Message::Noop,
                |profile| {
                    Message::Rules(R::Profile(rules_view::ProfileChoice {
                        id: profile.id.clone(),
                        name: profile.name.clone(),
                    }))
                },
            ),
            Intent::ConnectionSort => Message::ConnectionSort(match a {
                "rule" => ConnectionField::Rule,
                "chain" => ConnectionField::Chain,
                "upload-rate" => ConnectionField::UploadRate,
                "download-rate" => ConnectionField::DownloadRate,
                "upload-total" => ConnectionField::UploadTotal,
                "download-total" => ConnectionField::DownloadTotal,
                "start" => ConnectionField::Start,
                _ => ConnectionField::Name,
            }),
            Intent::Confirm => return self.accept_dialog(),
            Intent::CancelConfirm | Intent::CloseDetail => return self.cancel_dialog(),
            Intent::Navigate => Message::Navigate(
                Page::ALL
                    .get(a.parse::<usize>().unwrap_or(0))
                    .copied()
                    .unwrap_or(Page::Home),
            ),
            Intent::Query => Message::Query(a.into()),
            Intent::DismissNotice => Message::DismissNotice,
            Intent::SystemNotification => Message::SystemNotification,
            Intent::RestartCore => Message::RestartCore,
            Intent::StartCore => Message::Action(Action::Start),
            Intent::StopCore => Message::Action(Action::Stop),
            Intent::Mode => Message::Action(Action::Mode(
                ["rule", "global", "direct"]
                    .get(a.parse::<usize>().unwrap_or(0))
                    .unwrap_or(&"rule")
                    .to_string(),
            )),
            Intent::ProxyMode => Message::Action(Action::ProxyMode(match a {
                "0" => ProxyMode::System,
                "1" => ProxyMode::Tun,
                "3" => ProxyMode::Pac,
                _ => ProxyMode::Off,
            })),
            Intent::ProxyToggle => match a {
                "system" => Message::Action(Action::ToggleProxy(commands::ProxyMethod::System)),
                "tun" => Message::Action(Action::ToggleProxy(commands::ProxyMethod::Tun)),
                "pac" => Message::Action(Action::ToggleProxy(commands::ProxyMethod::Pac)),
                _ => Message::Noop,
            },
            Intent::NodeSort => Message::NodeSort(
                NodeSort::ALL
                    .get(a.parse::<usize>().unwrap_or(0))
                    .copied()
                    .unwrap_or_default(),
            ),
            Intent::ToggleGroup => Message::ToggleGroup(a.into()),
            Intent::GroupPagination => Message::GroupPagination(boolean(a)),
            Intent::ProfilePagination => Message::ProfilePagination(boolean(a)),
            Intent::GroupDelay => Message::GroupDelay(a.into()),
            Intent::GroupPage => Message::GroupPage(a.into(), boolean(b)),
            Intent::SelectNode => Message::Action(Action::Select(a.into(), b.into())),
            Intent::NodeDelay => Message::NodeDelay(a.into()),
            Intent::ListPage => Message::ListPage(a.parse().unwrap_or(0)),
            Intent::ConnectionDetail => Message::ConnectionDetail(a.into()),
            Intent::ConnectionView => {
                return self.change_connection_view(request_diagnostics::View::from_key(a));
            }
            Intent::ConnectionFilter => {
                self.set_connection_filter(a);
                return Task::none();
            }
            Intent::ConnectionRecordsRefresh => return self.refresh_connection_records(),
            Intent::ConnectionRecording => {
                if self.page != Page::Connections
                    || !self.can_read_connection_records()
                    || b.parse::<u64>().ok() != Some(self.connection_diagnostics.recording_view)
                {
                    return Task::none();
                }
                self.invalidate_connection_view();
                Message::Action(Action::RequestDiagnostics {
                    enabled: boolean(a),
                    revision: self.view_revision,
                })
            }
            Intent::CloseConnection
                if self.page == Page::Connections
                    && self.live_connection_view()
                    && self
                        .snapshot
                        .connections
                        .connections
                        .iter()
                        .any(|connection| connection.id.as_ref() == a) =>
            {
                Message::Action(Action::Close(a.into()))
            }
            Intent::CloseAll if self.page == Page::Connections && self.live_connection_view() => {
                Message::Action(Action::CloseAll)
            }
            Intent::CloseConnection | Intent::CloseAll => Message::Noop,
            Intent::ProfileName => Message::ProfileName(a.into()),
            Intent::ProfileSource => Message::ProfileSource(a.into()),
            // A picker or dialog can clear the owner draft before the renderer receives its frame.
            Intent::ProfileAgeKey
                if self.import_open && b.parse::<i32>() == Ok(self.import_age_key_reset) =>
            {
                Message::ProfileAgeKey(a.into())
            }
            Intent::ImportProfile => Message::ImportProfile,
            Intent::OpenProfiles => Message::Action(Action::OpenProfiles),
            Intent::ActivateProfile => Message::Action(Action::Activate(a.into())),
            Intent::UpdateProfile => Message::Action(Action::UpdateProfile(a.into())),
            Intent::DeleteProfile => return self.confirm_delete(a.into()),
            Intent::EditProfile => Message::EditProfile(a.into()),
            Intent::ProfileExtension => return self.profile_extension_intent(a, b),
            Intent::AddProfile => Message::ImportDialog(true),
            Intent::EditName => Message::EditName(a.into()),
            Intent::EditSource => Message::EditSource(a.into()),
            Intent::EditAgeKey if b.parse::<i32>() == Ok(self.edit_age_key_reset) => {
                Message::EditAgeKey(a.into())
            }
            Intent::ProfileAgeKey | Intent::EditAgeKey => Message::Noop,
            Intent::ClearAgeKey => Message::ClearAgeKey(a == "true"),
            Intent::SaveProfile => Message::SaveProfileEdit,
            Intent::CloseProfile => Message::CloseProfileEdit,
            Intent::RuleConfirmProfile => Message::Rules(R::ConfirmProfile),
            Intent::RuleCancelProfile => Message::Rules(R::CancelProfile),
            Intent::RuleFilter => Message::Rules(R::Filter(match a {
                "1" => rules_view::SourceFilter::Custom,
                "2" => rules_view::SourceFilter::Shortcut,
                "3" => rules_view::SourceFilter::Subscription,
                _ => rules_view::SourceFilter::All,
            })),
            Intent::RuleSelect if b == "detail" => Message::Rules(R::ShowDetail(a.into())),
            Intent::RuleSelect => Message::Rules(R::Select(a.into())),
            Intent::RuleAdd => Message::Rules(R::Add),
            Intent::RuleEdit => Message::Rules(R::Edit),
            Intent::RuleDelete => Message::Rules(R::Delete),
            Intent::RuleEnable => Message::Rules(R::Enable),
            Intent::RuleMove => Message::Rules(R::Move(a.parse().unwrap_or(0))),
            Intent::RuleDrop => Message::Rules(R::Drop(a.into(), b.into())),
            Intent::RuleMoveOpen => Message::Rules(R::MoveOpen),
            Intent::RuleMoveInput => Message::Rules(R::MoveInput(a.into())),
            Intent::RuleMoveTo => Message::Rules(R::MoveTo),
            Intent::RuleMoveEdge => Message::Rules(R::MoveEdge(boolean(a))),
            Intent::RuleRestore => Message::Rules(R::Restore),
            Intent::RuleDiscard => Message::Rules(R::Discard),
            Intent::RuleApply => Message::Rules(R::Apply),
            Intent::RuleCloseEditor => Message::Rules(R::CloseEditor),
            Intent::RuleTextMode => Message::Rules(R::TextMode(boolean(a))),
            Intent::RuleRaw => Message::Rules(R::Raw(a.into())),
            Intent::RuleKind => Message::Rules(R::Kind(a.into())),
            Intent::RulePayload => Message::Rules(R::Payload(a.into())),
            Intent::RulePolicy => Message::Rules(R::Policy(a.into())),
            Intent::RuleNoResolve => Message::Rules(R::NoResolve(boolean(a))),
            Intent::RuleEnabled => Message::Rules(R::Enabled(boolean(a))),
            Intent::RulePosition => Message::Rules(R::Position(a.into())),
            Intent::RuleSave => Message::Rules(R::SaveEditor),
            Intent::LogLevel => Message::LogLevel(logs::Level::parse(a)),
            Intent::LogDetail => Message::LogDetail(a.into()),
            Intent::ClearLogs => Message::Action(Action::ClearLogs),
            Intent::ExportLogs => Message::ExportLogs,
            Intent::ExportDiagnostics => Message::ExportDiagnostics(a.into()),
            Intent::TestUrl => Message::TestUrl(a.into()),
            Intent::Probe => Message::Probe(b.into()),
            Intent::PacSource
            | Intent::PacUrl
            | Intent::PacAutoUpdate
            | Intent::PacSave
            | Intent::PacRefresh
            | Intent::PacTarget
            | Intent::PacPreview
            | Intent::PacStatus => return self.pac_intent(intent, a),
            Intent::NetworkTool => Message::NetworkTool(a.parse().unwrap_or(-1)),
            Intent::ProbeCancel => Message::ProbeCancel,
            Intent::OverviewNetworkRefresh => Message::OverviewNetworkRefresh,
            Intent::OverviewServicesRefresh => Message::OverviewServicesRefresh,
            Intent::OverviewPrivacy => Message::OverviewPrivacy,
            Intent::SiteAll => Message::SiteAll,
            Intent::SiteCancel => Message::SiteCancel,
            Intent::SiteCategory => Message::SiteCategory(self.category(a)),
            Intent::SiteOpenCategory => {
                Message::SiteSummaryFilter(self.category(a), StatusFilter::All)
            }
            Intent::SiteStatus => {
                let status = Status::ALL
                    .into_iter()
                    .find(|status| status.to_string() == a)
                    .map_or(StatusFilter::All, StatusFilter::Status);
                if b == "all" {
                    Message::SiteSummaryFilter(CategoryFilter::All, status)
                } else {
                    Message::SiteStatus(status)
                }
            }
            Intent::SiteRegion => Message::SiteRegion(self.region(a)),
            Intent::SiteDetail => ip_check::services()
                .iter()
                .position(|service| service.id == a)
                .map_or(Message::Noop, Message::SiteDetail),
            Intent::SiteReset => Message::SiteResetFilters,
            Intent::SiteReport => Message::SiteReport,
            Intent::SiteRetest => Message::SiteRetest,
            Intent::SiteProbe => Message::SiteProbe(a.into()),
            Intent::ClaudeStart => Message::Claude(C::Start),
            Intent::ClaudeCloseSession => Message::Claude(C::CloseSession),
            Intent::ClaudeCancel => Message::Claude(C::Cancel),
            Intent::ClaudeProtection => Message::Claude(C::Protection(boolean(a))),
            Intent::ClaudeConfirmProtection => Message::Claude(C::ConfirmProtection),
            Intent::ClaudeFilter => Message::Claude(C::ResultsFilter(
                peko::claude_check::REPORT_SECTIONS
                    .iter()
                    .position(|section| *section == a),
            )),
            Intent::ClaudePage => Message::Claude(C::ResultsPage(a.parse().unwrap_or(0))),
            Intent::ClaudeGuide => Message::Claude(C::Guide(match a {
                "supplement" => Some(claude_view::Guide::Supplement),
                _ => None,
            })),
            Intent::ClaudeBrowser => Message::Claude(C::Browser),
            Intent::ClaudeCopyScript => Message::Claude(C::CopySiteScript),
            Intent::ClaudeImport => Message::Claude(C::Import),
            Intent::ClaudeExport => Message::Claude(C::Export),
            Intent::Appearance => Message::Appearance(match a {
                "0" => ThemeMode::Dark,
                "1" => ThemeMode::Light,
                _ => ThemeMode::System,
            }),
            Intent::ImportTheme => Message::PickTheme,
            Intent::RemoveTheme => {
                self.remove_theme();
                return Task::none();
            }
            Intent::ExportThemePrompt => {
                self.export_theme_prompt();
                return Task::none();
            }
            Intent::ThemeChoice => {
                use peko_client_core::config::appearance::{Appearance, ThemeChoice};
                let appearance =
                    Appearance::current(&self.settings, self.installation_root.as_deref());
                if let Some(choice) = ThemeChoice::from_index(a)
                    .filter(|choice| choice.available(&appearance, self.theme_pack_revision != 0))
                {
                    return self.dispatch(Action::ThemeChoice(choice));
                }
                return Task::none();
            }
            Intent::DismissSeasonalGreeting => {
                self.seasonal_greeting_seen = true;
                if a == "true" {
                    return self.dispatch(Action::HideSeasonalGreeting);
                }
                return Task::none();
            }
            Intent::TextScale => Message::TextScale(a.trim_end_matches('%').parse().unwrap_or(100)),
            Intent::HardwareAcceleration => Message::HardwareAcceleration(boolean(a)),
            Intent::AccentPicker => Message::AccentDialog(true),
            Intent::AccentColor => {
                let Some(color) = a
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| AccentColor::ALL.get(i).copied())
                else {
                    return Task::none();
                };
                self.accent_open = false;
                Message::Action(Action::Accent(color))
            }
            Intent::TraySpeed => Message::TraySpeed(boolean(a)),
            Intent::TraySpeedHideIcon => Message::TraySpeedHideIcon(boolean(a)),
            Intent::Language => {
                let Some(preference) = LanguagePreference::from_tag(a) else {
                    return Task::none();
                };
                Message::Action(Action::SetLanguage(preference))
            }
            Intent::DnsOverride => Message::Action(Action::DnsOverride(boolean(a))),
            Intent::DnsMode => {
                use peko_client_core::config::DnsResolutionMode;
                let language = self.presentation_language;
                let Some(mode) = DnsResolutionMode::ALL
                    .into_iter()
                    .find(|candidate| {
                        candidate.as_str() == a
                            || candidate.label(language) == a
                            || candidate.label(Language::SimplifiedChinese) == a
                    })
                    .or_else(|| DnsResolutionMode::parse(a))
                else {
                    return Task::none();
                };
                if mode == self.settings.effective_dns_mode() {
                    return Task::none();
                }
                Message::Action(Action::DnsMode(mode))
            }
            Intent::DnsAntiPollution => Message::Action(Action::DnsAntiPollution(boolean(a))),
            Intent::FakeIp => Message::Action(Action::FakeIp(boolean(a))),
            Intent::FakeIpExcludeCn => Message::Action(Action::FakeIpExcludeCn(boolean(a))),
            Intent::FakeIpExcludePrivate => {
                Message::Action(Action::FakeIpExcludePrivate(boolean(a)))
            }
            Intent::FakeIpEditor => Message::FakeIpEditor(boolean(a)),
            Intent::FakeIpInput => Message::FakeIpInput(a.into()),
            Intent::FakeIpAdd => Message::FakeIpAdd,
            Intent::FakeIpRemove => Message::FakeIpRemove(a.into()),
            Intent::FakeIpRestoreDefaults => Message::FakeIpRestoreDefaults,
            Intent::FakeIpFilterPreset => {
                use peko_client_core::config::FakeIpFilterPreset;
                let language = self.presentation_language;
                let Some(preset) = FakeIpFilterPreset::ALL.into_iter().find(|candidate| {
                    candidate.as_str() == a
                        || candidate.label(language) == a
                        || candidate.label(Language::SimplifiedChinese) == a
                }) else {
                    return Task::none();
                };
                if preset == self.settings.fake_ip_filter_preset {
                    return Task::none();
                }
                Message::Action(Action::FakeIpFilterPreset(preset))
            }
            Intent::Ipv6 => Message::Action(Action::Ipv6(boolean(a))),
            Intent::Udp => Message::Action(Action::Udp(boolean(a))),
            Intent::AutoSwitchPolicy => {
                use peko_client_core::config::AutoSwitchPolicy;
                let language = self.presentation_language;
                let Some(policy) = AutoSwitchPolicy::ALL
                    .into_iter()
                    .find(|candidate| {
                        candidate.as_str() == a
                            || candidate.label(language) == a
                            || candidate.label(Language::SimplifiedChinese) == a
                    })
                    .or_else(|| AutoSwitchPolicy::parse(a))
                else {
                    return Task::none();
                };
                if policy == self.settings.auto_switch_policy {
                    return Task::none();
                }
                Message::Action(Action::AutoSwitchPolicy(policy))
            }
            Intent::CoreLogLevel => {
                use peko_client_core::config::LogLevel;
                let language = self.presentation_language;
                let Some(level) = LogLevel::ALL
                    .into_iter()
                    .find(|candidate| {
                        candidate.as_str() == a
                            || candidate.label(language) == a
                            || candidate.label(Language::SimplifiedChinese) == a
                    })
                    .or_else(|| LogLevel::parse(a))
                else {
                    return Task::none();
                };
                if level == self.settings.log_level {
                    return Task::none();
                }
                Message::Action(Action::LogLevel(level))
            }
            Intent::GroupAutoSwitchPolicy => {
                use peko_client_core::config::AutoSwitchPolicy;
                if a.trim().is_empty() {
                    return Task::none();
                }
                let Some(policy) = AutoSwitchPolicy::parse_override(b, self.presentation_language)
                else {
                    return Task::none();
                };
                if self.settings.group_auto_switch_policies.get(a).copied() == policy {
                    return Task::none();
                }
                Message::Action(Action::GroupAutoSwitchPolicy(a.into(), policy))
            }
            Intent::Autostart => Message::Action(Action::Autostart(boolean(a))),
            Intent::MixedPort => Message::MixedPort(a.into()),
            Intent::SavePorts => Message::SavePorts,
            Intent::WindowWidth => Message::WindowWidth(a.into()),
            Intent::WindowHeight => Message::WindowHeight(a.into()),
            Intent::ResetWindow => Message::ResetWindowSize,
            Intent::IntervalInput => Message::IntervalInput(a.into()),
            Intent::SaveInterval => {
                if !a.is_empty() {
                    self.interval_input = a.into();
                }
                Message::SaveInterval
            }
            Intent::SubscriptionIntervalInput => Message::SubscriptionIntervalInput(a.into()),
            Intent::SaveSubscriptionInterval => {
                if !a.is_empty() {
                    self.subscription_interval_input = a.into();
                }
                Message::SaveSubscriptionInterval
            }
            Intent::SubscriptionGroupConflict => {
                use peko_client_core::config::SubscriptionGroupConflictPolicy;
                let language = self.presentation_language;
                let Some(policy) = SubscriptionGroupConflictPolicy::ALL
                    .into_iter()
                    .find(|candidate| {
                        candidate.as_str() == a
                            || candidate.label(language) == a
                            || candidate.label(Language::SimplifiedChinese) == a
                    })
                    .or_else(|| SubscriptionGroupConflictPolicy::parse(a))
                else {
                    return Task::none();
                };
                if policy == self.settings.subscription_group_conflict_policy {
                    return Task::none();
                }
                Message::Action(Action::SubscriptionGroupConflict(policy))
            }
            Intent::SubscriptionConflictResolve => {
                use peko_client_core::config::SubscriptionGroupConflictPolicy;
                let Some(policy) = SubscriptionGroupConflictPolicy::parse(a) else {
                    return Task::none();
                };
                Message::ResolveSubscriptionConflict(policy)
            }
            Intent::UpdateIntervalInput => Message::UpdateIntervalInput(a.into()),
            Intent::SaveUpdateInterval => {
                if !a.is_empty() {
                    self.update_interval_input = a.into();
                }
                Message::SaveUpdateInterval
            }
            Intent::GeoIntervalInput => Message::GeoIntervalInput(a.into()),
            Intent::SaveGeoInterval => {
                if !a.is_empty() {
                    self.geo_interval_input = a.into();
                }
                Message::SaveGeoInterval
            }
            Intent::PacIntervalInput => Message::PacIntervalInput(a.into()),
            Intent::SavePacInterval => {
                if !a.is_empty() {
                    self.pac_interval_input = a.into();
                }
                Message::SavePacInterval
            }
            Intent::UpdateGeo => Message::UpdateGeo,
            Intent::GeoSource => {
                use peko_client_core::geodata::GeoSource;
                let language = self.presentation_language;
                let Some(source) = GeoSource::ALL.into_iter().find(|candidate| {
                    candidate.as_str() == a
                        || candidate.label(language) == a
                        || candidate.label(Language::SimplifiedChinese) == a
                }) else {
                    return Task::none();
                };
                if source == self.settings.geo_source {
                    return Task::none();
                }
                Message::SetGeoSource(source)
            }
            Intent::CheckUpdate => Message::CheckUpdate,
            Intent::UpdatePrereleases => Message::Action(Action::UpdatePrereleases(boolean(a))),
            Intent::InstallUpdate => Message::InstallUpdate,
            Intent::CancelUpdate => Message::CancelUpdateDownload,
            Intent::OpenRelease => Message::OpenRelease,
            Intent::OpenGuide => Message::OpenGuide,
            Intent::OpenWebsite => Message::OpenWebsite,
            Intent::ReportIssue => Message::ReportIssue(a.into()),
            Intent::LbOpen => return self.open_lb_editor(a, (!b.is_empty()).then_some(b)),
            Intent::LbAction => return self.handle_lb_action(a, b),
            Intent::GroupHealthOpen => return self.open_group_health(a),
            Intent::GroupHealthRefresh => return self.handle_group_health_refresh(),
            Intent::GroupHealthRetest => return self.handle_group_health_retest(a, b),
            Intent::GroupHealthClose => {
                self.group_health = None;
                return Task::none();
            }
            Intent::ImportPluginOpen => return self.open_import_plugins(),
            Intent::ImportPluginAction => return self.handle_import_plugin_action(a, b),
            Intent::ImportMode
            | Intent::ImportPluginSelect
            | Intent::ImportPluginInput
            | Intent::ImportPluginField
            | Intent::ImportPluginClearSecret
            | Intent::ImportPluginReauth => return self.plugin_form_intent(intent, a, b),
            Intent::DoctorOpen => Message::DoctorOpen,
            Intent::DoctorRun => Message::DoctorRun,
            Intent::DoctorOnline => Message::DoctorOnline(boolean(a)),
            Intent::DoctorCategory => Message::DoctorCategory(a.into()),
            Intent::DoctorOnlyIssues => Message::DoctorOnlyIssues(boolean(a)),
            Intent::DoctorToggleItem => Message::DoctorToggleItem(a.into()),
            Intent::DoctorFixAll => Message::DoctorFixAll,
            Intent::DoctorFixPreview => Message::DoctorFixPreview,
            Intent::DoctorFixOne => Message::DoctorFixOne(a.into(), b == "privileged"),
            Intent::DoctorJump => Message::DoctorJump(a.into(), b.into()),
            Intent::DoctorDismissFix => Message::DoctorDismissFix,
            Intent::TrafficRefresh => Message::TrafficRefresh,
            Intent::TrafficToggleSettings => Message::TrafficToggleSettings,
            Intent::TrafficToggleEnabled => {
                Message::Action(Action::TrafficStatsEnabled(boolean(a)))
            }
            Intent::TrafficToggleApps => {
                Message::Action(Action::TrafficStatsRecordApps(boolean(a)))
            }
            Intent::TrafficToggleHosts => {
                Message::Action(Action::TrafficStatsRecordHosts(boolean(a)))
            }
            Intent::TrafficClearRequest => Message::TrafficClearRequest,
            Intent::TrafficToggleDim => {
                let Some(dim) = peko_client_core::api::TrafficGroupBy::parse(a) else {
                    return Task::none();
                };
                if !peko_client_core::api::TrafficGroupBy::ALL_TABLE_DIMS.contains(&dim) {
                    return Task::none();
                }
                Message::TrafficToggleDim(dim)
            }
            Intent::TrafficApplyPreset => {
                let Ok(preset) = a.parse::<i32>() else {
                    return Task::none();
                };
                Message::TrafficApplyPreset(preset)
            }
            Intent::TrafficSetRange => {
                let Ok(index) = a.parse::<i32>() else {
                    return Task::none();
                };
                Message::TrafficSetRange(index)
            }
            Intent::TrafficSetScope => {
                let Ok(index) = a.parse::<i32>() else {
                    return Task::none();
                };
                Message::TrafficSetScope(index)
            }
            Intent::TrafficSetSearch => Message::TrafficSetSearch(a.into()),
            Intent::TrafficSetSort => {
                let Ok(index) = a.parse::<i32>() else {
                    return Task::none();
                };
                Message::TrafficSetSort(index)
            }
            Intent::TrafficSetPage => Message::TrafficSetPage(a.into()),
            Intent::TrafficAddFilter => Message::TrafficAddFilter(a.into(), b.into()),
            Intent::TrafficRemoveFilter => Message::TrafficRemoveFilter(a.into()),
            Intent::TrafficClearFilters => Message::TrafficClearFilters,
            Intent::TrafficOpenDetail => Message::TrafficOpenDetail(a.into()),
            Intent::TrafficDetailRuleTarget => {
                let Some((context, index)) = parse_context_index(a) else {
                    return Task::none();
                };
                Message::TrafficDetailRuleSelect { context, index }
            }
            Intent::TrafficDetailRuleRouteMode => {
                let Some(mode) = parse_route_mode(a) else {
                    return Task::none();
                };
                Message::TrafficDetailRuleRouteMode(mode)
            }
            Intent::TrafficDetailHostRule => Message::TrafficDetailHostRule {
                host: a.into(),
                action: b.into(),
            },
            Intent::TrafficDetailRuleSave => Message::TrafficDetailRuleSave,
            Intent::TrafficDetailRouteApp => Message::TrafficDetailRouteApp,
            Intent::BrowserExtensionStatus => Message::BrowserExtensionStatus,
            Intent::BrowserExtensionInstall => Message::BrowserExtensionInstall,
            Intent::BrowserExtensionUninstall => Message::BrowserExtensionUninstall,
            Intent::BrowserExtensionOpenRepo => Message::BrowserExtensionOpenRepo,
            Intent::PluginSource => {
                self.plugins.source_input = a.into();
                self.plugins.error.clear();
                return Task::none();
            }
            Intent::PluginFilter => {
                self.plugins.filter = match a {
                    "import_plugin" | "browser_extension" | "generic" => a.to_owned(),
                    _ => "all".to_owned(),
                };
                return Task::none();
            }
            Intent::PluginTab => return self.handle_plugin_tab(a),
            Intent::PluginSearch => {
                self.plugins.search = a.into();
                return Task::none();
            }
            Intent::PluginStoreRefresh => return self.refresh_plugin_store(),
            Intent::PluginStoreSourceInput => {
                self.plugins.store_source_input = a.into();
                self.plugins.store_error.clear();
                return Task::none();
            }
            Intent::PluginStoreSourceAdd => return self.add_plugin_store_source(a),
            Intent::PluginStoreSourceRemove => return self.remove_plugin_store_source(a),
            Intent::PluginAction => return self.handle_plugin_page_action(a, b),
            Intent::PluginSwitchRef => return self.handle_plugin_switch_ref(a, b),
            Intent::RoutingPipelineOrder => {
                use peko_client_core::rule_manager::RoutingPipelineOrder;
                let language = self.presentation_language;
                let Some(order) = RoutingPipelineOrder::from_str_id(a).or_else(|| {
                    RoutingPipelineOrder::ALL.into_iter().find(|candidate| {
                        application_rules_view::routing_pipeline_order_label(*candidate, language)
                            == a
                            || application_rules_view::routing_pipeline_order_label(
                                *candidate,
                                Language::SimplifiedChinese,
                            ) == a
                    })
                }) else {
                    return Task::none();
                };
                if order == self.settings.routing_pipeline_order {
                    return Task::none();
                }
                Message::Action(Action::RoutingPipelineOrder(order))
            }
            Intent::ApplicationProxyMode => {
                use peko_client_core::desktop_application_rules::ApplicationProxyMode;
                let language = self.presentation_language;
                let Some(mode) = ApplicationProxyMode::ALL
                    .into_iter()
                    .find(|candidate| {
                        candidate.as_str() == a
                            || candidate.label(language) == a
                            || candidate.label(Language::SimplifiedChinese) == a
                    })
                    .or_else(|| ApplicationProxyMode::parse(a))
                else {
                    return Task::none();
                };
                if mode == self.settings.desktop_application_proxy_mode {
                    return Task::none();
                }
                Message::Action(Action::ApplicationProxyMode(mode))
            }
            Intent::Copy => Message::Copy(a.into()),
            Intent::Quit => return self.request_exit(),
            Intent::FocusSearch => Message::Key(runtime::keyboard::Event::KeyPressed {
                key: runtime::keyboard::Key::Character("f".into()),
                modifiers: runtime::keyboard::Modifiers { command: true },
            }),
            Intent::Escape => Message::Key(runtime::keyboard::Event::KeyPressed {
                key: runtime::keyboard::Key::Named(runtime::keyboard::key::Named::Escape),
                modifiers: runtime::keyboard::Modifiers::default(),
            }),
        };
        self.update(message)
    }
    fn accept_dialog(&mut self) -> Task<Message> {
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            let safe_confirmation = self.confirmation.as_ref().is_some_and(|confirmation| {
                matches!(
                    &confirmation.pending,
                    desktop_view::Pending::Exit
                        | desktop_view::Pending::CloseImport
                        | desktop_view::Pending::CloseProfile
                        | desktop_view::Pending::NotificationSettings
                        | desktop_view::Pending::Rules(_)
                        | desktop_view::Pending::ApplicationRules(_)
                        | desktop_view::Pending::ApplicationCapture(_)
                )
            });
            return if safe_confirmation {
                self.update(Message::Confirm)
            } else {
                Task::none()
            };
        }
        if self.confirmation.is_some() {
            return self.update(Message::Confirm);
        }
        if let Some(editor) = &self.profile_extension {
            let action = if editor.preview.is_some() {
                "apply"
            } else {
                "preview"
            };
            return self.profile_extension_intent(action, "");
        }
        if self.lb_editor.is_some() {
            return self.apply_lb_editor();
        }
        if self.import_plugins.is_some() {
            self.import_plugins = None;
            return Task::none();
        }
        if self.profile_editor.is_some() {
            return self.update(Message::SaveProfileEdit);
        }
        if self.import_open {
            return self.update(Message::ImportProfile);
        }
        if self.application_capture.editor.is_some() {
            return self.update(Message::ApplicationCapture(
                application_capture_view::Event::Save,
            ));
        }
        if self.application_rules_modal_open() {
            return self.update(Message::ApplicationRules(
                application_rules_view::Event::Save,
            ));
        }
        if self.rule_state.pending_profile.is_some() {
            return self.update(Message::Rules(rules_view::Event::ConfirmProfile));
        }
        if self.rule_state.editor.is_some() {
            return self.update(Message::Rules(rules_view::Event::SaveEditor));
        }
        if self.rule_state.move_open {
            return self.update(Message::Rules(rules_view::Event::MoveTo));
        }
        if self.claude.guide == Some(claude_view::Guide::Protection) {
            return self.update(Message::Claude(claude_view::Event::ConfirmProtection));
        }
        if self.traffic.detail.is_some() {
            return Task::none();
        }
        self.accent_open = false;
        Task::none()
    }
    fn cancel_dialog(&mut self) -> Task<Message> {
        if self.confirmation.is_some() {
            return self.update(Message::CancelConfirm);
        }
        if self.subscription_conflict.is_some() {
            self.subscription_conflict = None;
            return Task::none();
        }
        if self.profile_extension.is_some() {
            return self.close_profile_extension();
        }
        if self.lb_editor.is_some() {
            self.lb_editor = None;
            return Task::none();
        }
        if self.group_health.is_some() {
            self.group_health = None;
            return Task::none();
        }
        if self.import_plugins.is_some() {
            self.import_plugins = None;
            return Task::none();
        }
        if self.profile_editor.is_some() {
            return self.update(Message::CloseProfileEdit);
        }
        if self.import_open {
            return self.update(Message::ImportDialog(false));
        }
        if self.application_capture.editor.is_some() {
            return self.leave_application_capture(application_capture_view::Leave::Close);
        }
        if self.application_rules_modal_open() {
            return self.leave_application_rules(application_rules_view::Leave::Close);
        }
        if self.rule_state.pending_profile.is_some() {
            return self.update(Message::Rules(rules_view::Event::CancelProfile));
        }
        if self.rule_state.modal_open() {
            return self.update(Message::Rules(rules_view::Event::CloseEditor));
        }
        if self.claude.guide.is_some() {
            return self.update(Message::Claude(claude_view::Event::Guide(None)));
        }
        if self.connection_detail.is_some() {
            return self.update(Message::CloseConnectionDetail);
        }
        if self.log_detail.is_some() {
            return self.update(Message::CloseLogDetail);
        }
        if self.traffic.detail.is_some() {
            self.traffic.detail = None;
            return Task::none();
        }
        self.site_detail = None;
        self.accent_open = false;
        Task::none()
    }
}
