use super::*;
use peko_client_core::doctor::{
    ActionKind, Category, CheckResult, DoctorOptions, DoctorReport, FixItemStatus, FixReport,
    FixRequest, FixTier, is_known_fix_id,
};
use peko_client_runtime::control::{Command, desktop_doctor_request};
use peko_desktop_protocol::{DoctorCategoryItem, DoctorCheckItem, DoctorFixItem, UiData};
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct State {
    pub(super) report: Option<DoctorReport>,
    pub(super) report_language: Option<Language>,
    pub(super) fix_report: Option<FixReport>,
    pub(super) busy: bool,
    pub(super) fixing: bool,
    pub(super) fixing_core: CoreActivity,
    pub(super) online: bool,
    pub(super) category: Option<Category>,
    pub(super) only_issues: bool,
    pub(super) expanded_overrides: BTreeMap<String, bool>,
    pub(super) error: Option<String>,
    pub(super) generation: u64,
    pub(super) task: Option<AbortHandle>,
}

fn status_tone(status: peko_client_core::doctor::Status) -> i32 {
    use peko_client_core::doctor::Status;
    match status {
        Status::Pass => 1,
        Status::Warn => 2,
        Status::Fail => 3,
        Status::Unknown | Status::Skipped => 4,
    }
}

fn category_tone(warn: usize, fail: usize, unknown: usize) -> i32 {
    if fail > 0 {
        3
    } else if warn > 0 {
        2
    } else if unknown > 0 {
        4
    } else {
        1
    }
}

fn fix_status_tone(status: FixItemStatus) -> i32 {
    match status {
        FixItemStatus::Planned => 0,
        FixItemStatus::Applied => 1,
        FixItemStatus::Skipped => 4,
        FixItemStatus::Blocked => 2,
        FixItemStatus::Failed => 3,
    }
}

fn action_kind_code(kind: ActionKind) -> i32 {
    match kind {
        ActionKind::None => 0,
        ActionKind::Fix => 1,
        ActionKind::PrivilegedFix => 2,
        ActionKind::OpenGlobalOverride => 3,
        ActionKind::OpenSubscriptions => 4,
        ActionKind::OpenRules => 5,
        ActionKind::OpenSettingsNetwork => 6,
        ActionKind::OpenSettingsUpdates => 7,
        ActionKind::OpenSettingsGeneral => 8,
        ActionKind::OpenNetworkTool => 9,
        ActionKind::OpenProtection => 10,
        ActionKind::CopyCommand => 11,
    }
}

fn action_label(kind: ActionKind, language: Language) -> &'static str {
    match kind {
        ActionKind::None => "",
        ActionKind::Fix => messages::doctor_action_fix(language),
        ActionKind::PrivilegedFix => messages::doctor_action_privileged_fix(language),
        ActionKind::OpenGlobalOverride => messages::doctor_action_open_global_override(language),
        ActionKind::OpenSubscriptions => messages::doctor_action_open_subscriptions(language),
        ActionKind::OpenRules => messages::doctor_action_open_rules(language),
        ActionKind::OpenSettingsNetwork => messages::doctor_action_open_settings_network(language),
        ActionKind::OpenSettingsUpdates => messages::doctor_action_open_settings_updates(language),
        ActionKind::OpenSettingsGeneral => messages::doctor_action_open_settings_general(language),
        ActionKind::OpenNetworkTool => messages::doctor_action_open_network_tool(language),
        ActionKind::OpenProtection => messages::doctor_action_open_protection(language),
        ActionKind::CopyCommand => messages::doctor_action_copy_command(language),
    }
}

fn check_can_act(check: &CheckResult, protected: bool) -> bool {
    let Some(remediation) = &check.remediation else {
        return false;
    };
    match remediation.action {
        ActionKind::None => false,
        ActionKind::Fix | ActionKind::PrivilegedFix => {
            !protected
                && remediation.blocked_reason.is_none()
                && !matches!(
                    remediation.tier,
                    FixTier::Manual | FixTier::DestructiveManual
                )
                && remediation.fix_id.as_deref().is_some_and(is_known_fix_id)
        }
        ActionKind::CopyCommand => remediation
            .command
            .as_deref()
            .is_some_and(|command| !command.trim().is_empty()),
        _ => true,
    }
}

fn safe_auto_fix_ids(report: &DoctorReport) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ids = Vec::new();
    for check in &report.checks {
        if !check.status.is_issue() {
            continue;
        }
        let Some(remediation) = &check.remediation else {
            continue;
        };
        if remediation.tier != FixTier::SafeAuto || remediation.blocked_reason.is_some() {
            continue;
        }
        let Some(fix_id) = remediation.fix_id.as_deref() else {
            continue;
        };
        if is_known_fix_id(fix_id) && seen.insert(fix_id.to_owned()) {
            ids.push(fix_id.to_owned());
        }
    }
    ids
}

fn format_evidence(check: &CheckResult) -> String {
    check
        .evidence
        .iter()
        .map(|entry| format!("{}: {}", entry.label, entry.value))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_steps(steps: &[String]) -> String {
    steps
        .iter()
        .enumerate()
        .map(|(index, step)| format!("{}. {step}", index + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

impl App {
    pub(super) fn doctor_options(&self) -> DoctorOptions {
        DoctorOptions {
            categories: None,
            online: self.doctor.online,
            all_users: false,
            language: self.presentation_language,
        }
    }

    pub(super) fn open_doctor(&mut self) -> Task<Message> {
        if self.notice_visible && !self.notice_update_failure {
            self.dismiss_notice();
            self.restore_update_failure();
        }
        let navigate = self.update(Message::Navigate(Page::Doctor));
        if !self.doctor.busy && !self.doctor.fixing && self.engine.is_some() {
            let run = self.run_doctor();
            return Task::batch([navigate, run]);
        }
        navigate
    }

    pub(super) fn run_doctor(&mut self) -> Task<Message> {
        if self.exiting || self.doctor.fixing {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            self.doctor.busy = false;
            self.doctor.error =
                Some(messages::doctor_engine_unavailable(self.presentation_language).to_owned());
            return Task::none();
        };
        if let Some(handle) = self.doctor.task.take() {
            handle.abort();
        }
        self.doctor.generation = self.doctor.generation.wrapping_add(1);
        let generation = self.doctor.generation;
        self.doctor.busy = true;
        self.doctor.error = None;
        let options = self.doctor_options();
        let (task, handle) = Task::perform(
            async move {
                desktop_doctor_request::<DoctorReport>(&engine, Command::DoctorRun { options })
                    .await
                    .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::DoctorLoaded(generation, result),
        )
        .abortable();
        self.doctor.task = Some(handle);
        task
    }

    pub(super) fn accept_doctor_report(
        &mut self,
        generation: u64,
        result: Result<DoctorReport, String>,
    ) {
        if generation != self.doctor.generation || self.exiting {
            return;
        }
        self.doctor.busy = false;
        self.doctor.task = None;
        match result {
            Ok(report) => {
                self.doctor.error = None;
                self.doctor.report_language = Some(self.presentation_language);
                self.doctor.report = Some(report);
            }
            Err(error) => {
                self.doctor.error = Some(error);
            }
        }
    }

    pub(super) fn request_doctor_fix(
        &mut self,
        fix_ids: Vec<String>,
        dry_run: bool,
        privileged: bool,
    ) -> Task<Message> {
        let language = self.presentation_language;
        if self.exiting || self.doctor.busy || self.doctor.fixing || self.working {
            return Task::none();
        }
        if !dry_run
            && (self.settings.claude_protection.is_some()
                || self.claude.protection_pending.is_some())
        {
            self.show_notice(messages::doctor_protected_blocked(language).into(), true);
            return Task::none();
        }
        if !fix_ids.iter().all(|id| is_known_fix_id(id)) {
            return Task::none();
        }
        if !dry_run && privileged {
            let Some(fix_id) = fix_ids.into_iter().next() else {
                return Task::none();
            };
            let remediation = self.doctor.report.as_ref().and_then(|report| {
                report.checks.iter().find_map(|check| {
                    let remediation = check.remediation.as_ref()?;
                    (remediation.fix_id.as_deref() == Some(fix_id.as_str())).then_some(remediation)
                })
            });
            let summary = remediation
                .map(|item| item.summary.as_str())
                .unwrap_or(fix_id.as_str());
            let detail = remediation
                .and_then(|item| item.command.as_deref())
                .map(|command| format!("\n\n{command}"))
                .unwrap_or_default();
            return self.ask(
                messages::doctor_privileged_confirm_title(language),
                messages::doctor_privileged_confirm_detail(language, &detail, summary),
                messages::doctor_privileged_confirm_accept(language),
                desktop_view::Pending::DoctorPrivilegedFix(fix_id),
            );
        }
        self.execute_doctor_fix(FixRequest {
            fix_ids,
            dry_run,
            allow_privileged: false,
        })
    }

    pub(super) fn request_doctor_fix_all_safe(&mut self) -> Task<Message> {
        let Some(report) = &self.doctor.report else {
            return Task::none();
        };
        let fix_ids = safe_auto_fix_ids(report);
        if fix_ids.is_empty() {
            return Task::none();
        }
        self.request_doctor_fix(fix_ids, false, false)
    }

    pub(super) fn execute_doctor_fix(&mut self, request: FixRequest) -> Task<Message> {
        let language = self.presentation_language;
        if self.exiting || self.doctor.busy || self.doctor.fixing || self.working {
            return Task::none();
        }
        if !request.dry_run
            && (self.settings.claude_protection.is_some()
                || self.claude.protection_pending.is_some())
        {
            self.show_notice(messages::doctor_protected_blocked(language).into(), true);
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            let error = messages::doctor_engine_unavailable(language).to_owned();
            self.doctor.error = Some(error.clone());
            self.show_notice(error, true);
            return Task::none();
        };
        if let Some(handle) = self.doctor.task.take() {
            handle.abort();
        }
        self.doctor.generation = self.doctor.generation.wrapping_add(1);
        let generation = self.doctor.generation;
        self.doctor.fixing = true;
        self.doctor.fixing_core = if request.dry_run {
            CoreActivity::Idle
        } else if !self.snapshot.running
            && request
                .fix_ids
                .iter()
                .any(|id| id == "runtime.restart_core")
        {
            CoreActivity::Starting
        } else if self.snapshot.running
            && request.fix_ids.iter().any(|id| {
                matches!(
                    id.as_str(),
                    "runtime.restart_core"
                        | "port.switch_mixed_port"
                        | "install.refresh_geo"
                        | "integration.sync_service"
                )
            })
        {
            CoreActivity::Reloading
        } else {
            CoreActivity::Idle
        };
        self.doctor.error = None;
        let options = self.doctor_options();
        let (task, handle) = Task::perform(
            async move {
                desktop_doctor_request::<FixReport>(
                    &engine,
                    Command::DoctorFix { options, request },
                )
                .await
                .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::DoctorFixDone(generation, result),
        )
        .abortable();
        self.doctor.task = Some(handle);
        task
    }

    pub(super) fn accept_doctor_fix(
        &mut self,
        generation: u64,
        result: Result<FixReport, String>,
    ) -> Task<Message> {
        if generation != self.doctor.generation || self.exiting {
            return Task::none();
        }
        self.doctor.fixing = false;
        self.doctor.fixing_core = CoreActivity::Idle;
        self.doctor.task = None;
        match result {
            Ok(fix_report) => {
                self.doctor.error = None;
                self.doctor.report_language = Some(self.presentation_language);
                self.doctor.report = Some(fix_report.report.clone());
                let refresh_needed = !fix_report.dry_run && fix_report.counts.applied > 0;
                self.doctor.fix_report = Some(fix_report);
                if refresh_needed {
                    return self.dispatch(Action::Refresh);
                }
            }
            Err(error) => {
                self.doctor.error = Some(error.clone());
                self.show_notice(error, true);
            }
        }
        Task::none()
    }

    pub(super) fn doctor_jump(&mut self, kind: &str, target: &str) -> Task<Message> {
        if kind != "network-tool" {
            return Task::none();
        }
        let tool = target
            .parse::<i32>()
            .ok()
            .and_then(|index| network_tools::Tool::at(index).ok())
            .or_else(|| network_tools::Tool::parse(target).ok())
            .unwrap_or(network_tools::Tool::Website);
        self.pac_settings.open = false;
        self.clear_network_test();
        self.network_tool = tool.index();
        self.update(Message::Navigate(Page::Tests))
    }

    pub(super) fn doctor_diagnose_summary(
        &self,
    ) -> Option<peko_client_core::doctor::DiagnoseSummary> {
        self.doctor
            .report
            .as_ref()
            .map(DoctorReport::diagnose_summary)
    }

    pub(super) fn present_doctor(&self, data: &UiData) {
        let language = self.presentation_language;
        data.set_doctor_busy(self.doctor.busy);
        data.set_doctor_fixing(self.doctor.fixing);
        data.set_doctor_online(self.doctor.online);
        data.set_doctor_only_issues(self.doctor.only_issues);
        data.set_doctor_category(self.doctor.category.map_or("", Category::id).into());
        data.set_doctor_error(self.doctor.error.as_deref().unwrap_or("").into());

        let issue_count = self.doctor.report.as_ref().map_or(0, |report| {
            report.counts.warn + report.counts.fail + report.counts.unknown
        });
        let issue_badge = if issue_count > 0 {
            issue_count.to_string()
        } else {
            String::new()
        };
        if data.get_doctor_issue_count().as_str() != issue_badge {
            data.set_doctor_issue_count(issue_badge.into());
        }

        if let Some(fix_report) = &self.doctor.fix_report {
            data.set_doctor_fix_visible(true);
            data.set_doctor_fix_dry_run(fix_report.dry_run);
            let summary = if fix_report.dry_run {
                messages::doctor_fix_preview_summary(
                    language,
                    fix_report.counts.blocked,
                    fix_report.counts.planned,
                    fix_report.counts.skipped,
                )
            } else {
                messages::doctor_fix_summary(
                    language,
                    fix_report.counts.applied,
                    fix_report.counts.blocked,
                    fix_report.counts.failed,
                    fix_report.counts.skipped,
                )
            };
            data.set_doctor_fix_summary(summary.into());
            let items = fix_report
                .items
                .iter()
                .map(|item| DoctorFixItem {
                    fix_id: item.fix_id.as_str().into(),
                    status_label: item.status.label(language).into(),
                    status_tone: fix_status_tone(item.status),
                    summary: item.summary.as_str().into(),
                    detail: item.detail.as_deref().unwrap_or("").into(),
                    command: item.command.as_deref().unwrap_or("").into(),
                })
                .collect();
            data.set_doctor_fix_items(presentation::model(data.get_doctor_fix_items(), items));
        } else {
            data.set_doctor_fix_visible(false);
            data.set_doctor_fix_dry_run(false);
            data.set_doctor_fix_summary("".into());
            data.set_doctor_fix_items(presentation::model(data.get_doctor_fix_items(), Vec::new()));
        }

        let Some(report) = &self.doctor.report else {
            data.set_doctor_has_report(false);
            data.set_doctor_overall_label("".into());
            data.set_doctor_overall_tone(4);
            data.set_doctor_summary("".into());
            data.set_doctor_meta("".into());
            data.set_doctor_safe_fix_count(0);
            data.set_doctor_categories(presentation::model(
                data.get_doctor_categories(),
                Vec::new(),
            ));
            data.set_doctor_checks(presentation::model(data.get_doctor_checks(), Vec::new()));
            return;
        };

        data.set_doctor_has_report(true);
        data.set_doctor_overall_label(report.overall.label(language).into());
        data.set_doctor_overall_tone(status_tone(report.overall));
        let summary = if report.counts.unknown > 0 {
            messages::doctor_summary_with_unknown(
                language,
                report.counts.fail,
                report.counts.pass,
                report.counts.unknown,
                report.counts.warn,
            )
        } else {
            messages::doctor_summary(
                language,
                report.counts.fail,
                report.counts.pass,
                report.counts.warn,
            )
        };
        data.set_doctor_summary(summary.into());
        let meta = if report.online {
            messages::doctor_meta_online(language, report.elapsed_ms)
        } else {
            messages::doctor_meta_local(language, report.elapsed_ms)
        };
        data.set_doctor_meta(meta.into());
        data.set_doctor_safe_fix_count(safe_auto_fix_ids(report).len() as i32);

        let mut categories = Vec::with_capacity(report.categories.len() + 1);
        categories.push(DoctorCategoryItem {
            id: "".into(),
            title: messages::doctor_category_all(language).into(),
            count: if issue_count > 0 {
                issue_count.to_string().into()
            } else {
                "".into()
            },
            issues: issue_count as i32,
            tone: status_tone(report.overall),
            selected: self.doctor.category.is_none(),
        });
        for category in &report.categories {
            let issues = category.warn + category.fail + category.unknown;
            categories.push(DoctorCategoryItem {
                id: category.category.id().into(),
                title: category.category.title(language).into(),
                count: if issues > 0 {
                    issues.to_string().into()
                } else {
                    "".into()
                },
                issues: issues as i32,
                tone: category_tone(category.warn, category.fail, category.unknown),
                selected: self.doctor.category == Some(category.category),
            });
        }
        data.set_doctor_categories(presentation::model(
            data.get_doctor_categories(),
            categories,
        ));

        let protected =
            self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some();
        let checks = report
            .checks
            .iter()
            .filter(|check| {
                self.doctor
                    .category
                    .is_none_or(|selected| selected == check.category)
                    && (!self.doctor.only_issues || check.status.is_issue())
            })
            .map(|check| {
                let is_issue = check.status.is_issue();
                let expanded = self
                    .doctor
                    .expanded_overrides
                    .get(&check.id)
                    .copied()
                    .unwrap_or(is_issue);
                let remediation = check.remediation.as_ref();
                let action = remediation.map_or(ActionKind::None, |item| item.action);
                DoctorCheckItem {
                    id: check.id.as_str().into(),
                    category_title: check.category.title(language).into(),
                    title: check.title.as_str().into(),
                    status_label: check.status.label(language).into(),
                    status_tone: status_tone(check.status),
                    summary: check.summary.as_str().into(),
                    elapsed: format!("{} ms", check.elapsed_ms).into(),
                    evidence: format_evidence(check).into(),
                    remediation_summary: remediation
                        .map_or("", |item| item.summary.as_str())
                        .into(),
                    remediation_steps: remediation
                        .map(|item| format_steps(&item.steps))
                        .unwrap_or_default()
                        .into(),
                    blocked_reason: remediation
                        .and_then(|item| item.blocked_reason.as_deref())
                        .unwrap_or("")
                        .into(),
                    action_kind: action_kind_code(action),
                    action_label: action_label(action, language).into(),
                    action_target: remediation
                        .and_then(|item| item.action_target.as_deref())
                        .unwrap_or("")
                        .into(),
                    fix_id: remediation
                        .and_then(|item| item.fix_id.as_deref())
                        .unwrap_or("")
                        .into(),
                    command: remediation
                        .and_then(|item| item.command.as_deref())
                        .unwrap_or("")
                        .into(),
                    can_act: check_can_act(check, protected),
                    expanded,
                    is_issue,
                }
            })
            .collect();
        data.set_doctor_checks(presentation::model(data.get_doctor_checks(), checks));
    }
}
