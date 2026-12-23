use super::*;
use peko::control::{
    DesktopApplicationRulesChange as Change, DesktopApplicationRulesDocument as Document,
    DesktopApplicationRulesReceipt as Receipt, DesktopApplicationRulesStatus as Status,
};
use peko::engine::RunningProcess;
use peko_client_core::{
    application_rules::{LIMIT, RouteMode, Target, TargetKind, groups::Label as GroupLabel},
    desktop_application_rules::{
        APP_CUSTOM_RULE_KINDS, APP_CUSTOM_RULE_LIMIT, AppCustomRule, DefaultOutbound,
        GLOBAL_PROFILE_ID, MatchMode, Rule, absolute_image_path, parent_directory,
        supports_route_mode, validate, validate_default_outbound,
    },
};
use peko_desktop_protocol::{
    AppCustomRuleItem, ApplicationRuleItem, RunningProcessItem, TargetCategoryItem,
    TargetOptionItem, UiData,
};
use std::{borrow::Cow, path::PathBuf};

#[derive(Debug, Clone)]
pub(super) enum Event {
    Open,
    Profile(String),
    Search(String),
    Filter(String),
    Pick,
    PickerToggle,
    PickerSearch(String),
    PickerRefresh,
    PickerAdd(String),
    MatchMode {
        path: String,
        mode: MatchMode,
    },
    MatchDir {
        path: String,
        reset: bool,
    },
    Target {
        path: String,
        context: u64,
        index: usize,
    },
    Missing(String, bool),
    RouteMode {
        path: String,
        mode: RouteMode,
    },
    DefaultTarget {
        context: u64,
        index: usize,
    },
    DefaultMissing(bool),
    DefaultRouteMode(RouteMode),
    GroupName(String),
    GroupAssign {
        path: String,
        group_name: String,
    },
    GroupTarget {
        group_id: String,
        context: u64,
        index: usize,
    },
    GroupMissing {
        group_id: String,
        reject: bool,
    },
    GroupRouteMode {
        group_id: String,
        mode: RouteMode,
    },
    CustomRuleKind(usize),
    CustomRuleValue(String),
    CustomRuleTarget {
        context: u64,
        index: usize,
    },
    CustomRuleAdd(String),
    CustomRuleRemove {
        path: String,
        index: usize,
    },
    Remove(String),
    Revert,
    Refresh,
    Save,
    Reapply,
}

#[derive(Clone)]
pub(super) enum Leave {
    Close,
    Profile(String),
    Navigate(Page),
    Window(runtime::window::Id),
}

pub(super) type ReadResult = Result<Option<Document>, String>;
pub(super) type SaveResult = Result<(Option<Receipt>, Option<Document>), String>;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Issue {
    Legacy,
    Load,
    Save,
    Conflict,
    Unconfirmed,
    Pick,
    InvalidPath,
    DuplicateMatch,
    InvalidDirectory,
    CustomRuleLimit,
    CustomRuleInvalid,
}

impl Issue {
    fn text(self, lang: Language) -> Cow<'static, str> {
        match self {
            Self::Legacy => Cow::Borrowed(messages::application_rules_legacy(lang)),
            Self::Load => Cow::Borrowed(messages::application_rules_load_error(lang)),
            Self::Save => Cow::Borrowed(messages::application_rules_save_error(lang)),
            Self::Conflict => Cow::Borrowed(messages::application_rules_conflict(lang)),
            Self::Unconfirmed => Cow::Borrowed(messages::application_rules_save_unconfirmed(lang)),
            Self::Pick => Cow::Borrowed(messages::application_rules_pick_error(lang)),
            Self::InvalidPath => Cow::Borrowed(messages::application_rules_invalid_path(lang)),
            Self::DuplicateMatch => {
                Cow::Borrowed(messages::application_rules_duplicate_match(lang))
            }
            Self::InvalidDirectory => {
                Cow::Borrowed(messages::application_rules_invalid_directory(lang))
            }
            Self::CustomRuleLimit => Cow::Owned(messages::application_rules_custom_rule_limit(
                lang,
                APP_CUSTOM_RULE_LIMIT,
            )),
            Self::CustomRuleInvalid => {
                Cow::Borrowed(messages::application_rules_custom_rule_invalid(lang))
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) editor: Option<Editor>,
    pub(super) generation: u64,
    pub(super) poll_unconfirmed: bool,
    pub(super) loopback_ingress_supported: bool,
    pub(super) override_prepend_rules_count: usize,
    pub(super) request: u64,
    picker_request: u64,
    pending_add_process: Option<String>,
}

#[derive(PartialEq, Eq)]
pub(super) struct LiveContext {
    revision: u64,
    active_profile: Option<String>,
    running: bool,
    proxy_mode: ProxyMode,
    mode: String,
    routing_pipeline_order: peko_client_core::rule_manager::RoutingPipelineOrder,
    application_proxy_mode: peko_client_core::desktop_application_rules::ApplicationProxyMode,
    protected: bool,
    poll_unconfirmed: bool,
}

impl State {
    pub(super) fn dirty(&self) -> bool {
        self.editor.as_ref().is_some_and(Editor::dirty)
    }

    pub(super) fn saving(&self) -> bool {
        self.editor.as_ref().is_some_and(|editor| editor.saving)
    }

    pub(super) fn saving_for(&self, active_profile: Option<&str>) -> bool {
        self.editor.as_ref().is_some_and(|editor| {
            editor.saving
                && (editor.profile == GLOBAL_PROFILE_ID
                    || active_profile == Some(editor.profile.as_str()))
        })
    }
}

#[derive(Debug)]
pub(super) struct Editor {
    profile: String,
    document: Option<Document>,
    latest: Option<Document>,
    draft: Vec<Rule>,
    default_target: Target,
    default_reject_missing: bool,
    default_route_mode: RouteMode,
    custom_rule_kind_index: usize,
    custom_rule_value: String,
    custom_rule_target: Target,
    query: String,
    filter: String,
    picker_open: bool,
    picker_loading: Option<u64>,
    picker_query: String,
    running_processes: Vec<RunningProcess>,
    new_group_name: String,
    loading: Option<u64>,
    saving: bool,
    refresh_after_save: bool,
    confirmed: bool,
    issue: Option<Issue>,
    issue_detail: Option<String>,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            profile: String::new(),
            document: None,
            latest: None,
            draft: Vec::new(),
            default_target: Target::default(),
            default_reject_missing: true,
            default_route_mode: RouteMode::default(),
            custom_rule_kind_index: 0,
            custom_rule_value: String::new(),
            custom_rule_target: Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            query: String::new(),
            filter: "all".into(),
            picker_open: false,
            picker_loading: None,
            picker_query: String::new(),
            running_processes: Vec::new(),
            new_group_name: String::new(),
            loading: None,
            saving: false,
            refresh_after_save: false,
            confirmed: false,
            issue: None,
            issue_detail: None,
        }
    }
}

fn sanitize_ui_error(raw: &str) -> Option<String> {
    let sanitized = peko_client_core::support::sanitize_single_line_detail(raw, &[], true, 240);
    (!sanitized.is_empty() && sanitized != "[已隐藏含凭据的日志行]").then_some(sanitized)
}

impl Editor {
    fn set_issue(&mut self, issue: Issue, detail: Option<String>) {
        self.issue = Some(issue);
        self.issue_detail = detail;
    }

    fn clear_issue(&mut self) {
        self.issue = None;
        self.issue_detail = None;
    }

    fn error_text(&self, lang: Language) -> String {
        if let Some(issue) = self.issue {
            if let Some(detail) = self
                .issue_detail
                .as_deref()
                .filter(|detail| !detail.is_empty())
            {
                let localized = peko_client_core::error_message::localize_diagnostic(detail, lang);
                return format!("{}\n{localized}", issue.text(lang));
            }
            return issue.text(lang).into_owned();
        }
        self.draft_issue()
            .map_or_else(String::new, |issue| issue.text(lang).into_owned())
    }

    fn dirty(&self) -> bool {
        self.document.as_ref().is_some_and(|doc| {
            doc.rules != self.draft
                || doc.default_target != self.default_target
                || doc.default_reject_missing != self.default_reject_missing
                || doc.default_route_mode != self.default_route_mode
        })
    }

    fn busy(&self) -> bool {
        self.loading.is_some() || self.saving
    }

    fn replace_document(&mut self, doc: Document) {
        self.draft.clone_from(&doc.rules);
        self.default_target.clone_from(&doc.default_target);
        self.default_reject_missing = doc.default_reject_missing;
        self.default_route_mode = doc.default_route_mode;
        self.document = Some(doc);
        self.latest = None;
        self.confirmed = true;
        self.clear_issue();
    }

    fn read(&mut self, doc: Document) {
        if self.issue == Some(Issue::Unconfirmed) {
            self.latest = Some(doc);
            return;
        }
        if self.dirty()
            && self.document.as_ref().is_some_and(|base| {
                doc.source_digest != base.source_digest || doc.rules_revision != base.rules_revision
            })
        {
            self.latest = Some(doc);
            self.set_issue(Issue::Conflict, None);
            self.confirmed = false;
        } else if self.dirty() {
            self.document = Some(doc);
            self.confirmed = true;
            if matches!(self.issue, Some(Issue::Legacy | Issue::Load)) {
                self.clear_issue();
            }
        } else {
            self.replace_document(doc);
        }
    }

    fn writable(&self) -> bool {
        self.confirmed
            && !self.busy()
            && self.editable_document()
            && !matches!(self.issue, Some(Issue::Conflict | Issue::Unconfirmed))
    }

    fn editable_document(&self) -> bool {
        self.document
            .as_ref()
            .is_some_and(|doc| !matches!(doc.status, Status::Unqualified | Status::Protected))
    }

    fn can_save(&self) -> bool {
        let default_outbound = DefaultOutbound {
            target: self.default_target.clone(),
            reject_missing: self.default_reject_missing,
            route_mode: self.default_route_mode,
        };
        self.dirty()
            && self.writable()
            && validate(&self.draft).is_ok()
            && validate_default_outbound(&default_outbound).is_ok()
    }

    fn draft_issue(&self) -> Option<Issue> {
        if self.draft.iter().any(|rule| {
            rule.match_mode == MatchMode::DirectoryImage && rule.match_directory.is_none()
        }) {
            return Some(Issue::InvalidDirectory);
        }
        let Err(error) = validate(&self.draft) else {
            return None;
        };
        let message = error.to_string();
        if message.contains("重复") || message.contains("只能有一条") {
            Some(Issue::DuplicateMatch)
        } else if message.contains("目录") {
            Some(Issue::InvalidDirectory)
        } else {
            Some(Issue::InvalidPath)
        }
    }

    fn change(&self) -> Option<Change> {
        let doc = self.document.as_ref()?;
        self.can_save().then(|| Change {
            profile: doc.profile.clone(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: self.draft.clone(),
            default_target: self.default_target.clone(),
            default_reject_missing: self.default_reject_missing,
            default_route_mode: self.default_route_mode,
            close_connections: true,
        })
    }

    fn reapply_change(&self) -> Option<Change> {
        let doc = self.document.as_ref()?;
        let default_outbound = DefaultOutbound {
            target: doc.default_target.clone(),
            reject_missing: doc.default_reject_missing,
            route_mode: doc.default_route_mode,
        };
        (doc.status == Status::RuntimeUnconfirmed
            && !self.dirty()
            && self.writable()
            && validate(&doc.rules).is_ok()
            && validate_default_outbound(&default_outbound).is_ok())
        .then(|| Change {
            profile: doc.profile.clone(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: doc.rules.clone(),
            default_target: doc.default_target.clone(),
            default_reject_missing: doc.default_reject_missing,
            default_route_mode: doc.default_route_mode,
            close_connections: true,
        })
    }

    fn rule_mut(&mut self, path: &str) -> Option<&mut Rule> {
        self.draft.iter_mut().find(|rule| rule.image_path == path)
    }
}

impl App {
    pub(super) fn application_rules_context(&self) -> Option<LiveContext> {
        self.application_rules.editor.as_ref().map(|_| LiveContext {
            revision: self.view_revision,
            active_profile: self.settings.active_profile.clone(),
            running: self.snapshot.running,
            proxy_mode: self.snapshot.proxy_mode(),
            mode: self.snapshot.mode.clone(),
            routing_pipeline_order: self.settings.routing_pipeline_order,
            application_proxy_mode: self.settings.desktop_application_proxy_mode,
            protected: self.settings.claude_protection.is_some(),
            poll_unconfirmed: self.application_rules.poll_unconfirmed,
        })
    }

    pub(super) fn refresh_application_rules(&mut self) -> Task<Message> {
        let Some(editor) = &mut self.application_rules.editor else {
            return Task::none();
        };
        if editor.profile.is_empty() || self.exiting {
            return Task::none();
        }
        editor.confirmed = false;
        if editor.saving {
            editor.refresh_after_save = true;
            return Task::none();
        }
        self.application_rules.request = self.application_rules.request.wrapping_add(1);
        let request = self.application_rules.request;
        editor.loading = Some(request);
        let profile = editor.profile.clone();
        let engine = self.engine.clone();
        let read_doc = Task::perform(
            {
                let engine = engine.clone();
                async move {
                    let Some(engine) = engine else {
                        return Ok(None);
                    };
                    let engine = engine.lock().await;
                    if !engine.supports_desktop_application_rules_document() {
                        return Ok(None);
                    }
                    engine
                        .desktop_application_rules_document(&profile)
                        .await
                        .map(Some)
                        .map_err(|error| format!("{error:#}"))
                }
            },
            move |result| Message::ApplicationRulesLoaded(request, result),
        );
        let Some(engine) = engine else {
            return read_doc;
        };
        let override_count = Task::perform(
            async move {
                let engine = engine.lock().await;
                if !engine.settings.global_override_enabled {
                    return 0;
                }
                let active_builtin =
                    engine.settings.active_profile.as_deref().is_some_and(|id| {
                        engine.profiles.iter().any(|p| p.id == id && p.is_default())
                    });
                if active_builtin {
                    return 0;
                }
                if !engine.is_remote() {
                    return active_override_prepend_count(&engine);
                }
                engine
                    .global_override_document()
                    .await
                    .ok()
                    .and_then(|doc| {
                        peko_client_core::config::overrides::GlobalOverride::parse(&doc.text).ok()
                    })
                    .map_or(0, |ov| ov.prepend_rules().len())
            },
            move |count| Message::ApplicationRulesOverridePrependCount(request, count),
        );
        Task::batch([read_doc, override_count])
    }

    pub(super) fn finish_application_rules_read(&mut self, request: u64, result: ReadResult) {
        if let Ok(Some(doc)) = &result {
            self.application_rules.loopback_ingress_supported = doc.loopback_ingress_supported;
        }
        let Some(editor) = self
            .application_rules
            .editor
            .as_mut()
            .filter(|editor| editor.loading == Some(request))
        else {
            return;
        };
        editor.loading = None;
        match result {
            Ok(Some(doc)) if doc.profile == editor.profile => {
                editor.read(doc);
                self.apply_pending_process_add();
            }
            _ if matches!(
                editor.issue,
                Some(Issue::Save | Issue::Conflict | Issue::Unconfirmed)
            ) => {}
            Ok(None) => editor.set_issue(Issue::Legacy, None),
            Err(error) => editor.set_issue(Issue::Load, sanitize_ui_error(&error)),
            Ok(Some(_)) => editor.set_issue(Issue::Load, None),
        }
    }

    pub(super) fn refresh_running_processes(&mut self) -> Task<Message> {
        let Some(editor) = &mut self.application_rules.editor else {
            return Task::none();
        };
        if self.exiting {
            return Task::none();
        }
        self.application_rules.picker_request =
            self.application_rules.picker_request.wrapping_add(1);
        let request = self.application_rules.picker_request;
        editor.picker_loading = Some(request);
        let engine = self.engine.clone();
        Task::perform(
            async move {
                if let Some(engine) = engine {
                    let engine = engine.lock().await;
                    engine
                        .list_running_processes()
                        .await
                        .map_err(|error| error.to_string())
                } else {
                    tokio::task::spawn_blocking(
                        peko::engine::running_processes::list_running_processes,
                    )
                    .await
                    .map_err(|error| error.to_string())
                }
            },
            move |result| Message::RunningProcessesLoaded(request, result),
        )
    }

    pub(super) fn finish_running_processes_read(
        &mut self,
        request: u64,
        result: Result<Vec<RunningProcess>, String>,
    ) {
        let Some(editor) = self
            .application_rules
            .editor
            .as_mut()
            .filter(|editor| editor.picker_loading == Some(request))
        else {
            return;
        };
        editor.picker_loading = None;
        if let Ok(processes) = result {
            editor.running_processes = processes;
        }
    }

    pub(super) fn default_application_rules_profile(&self) -> String {
        let has_global = self
            .settings
            .desktop_application_rules
            .contains_key(GLOBAL_PROFILE_ID)
            || self
                .settings
                .desktop_application_default_outbound
                .contains_key(GLOBAL_PROFILE_ID);
        let active = self.settings.active_profile.as_deref();
        let has_active_rules = active.is_some_and(|id| {
            self.settings.desktop_application_rules.contains_key(id)
                || self
                    .settings
                    .desktop_application_default_outbound
                    .contains_key(id)
        });
        if has_global && !has_active_rules {
            return GLOBAL_PROFILE_ID.to_owned();
        }
        self.settings
            .active_profile
            .clone()
            .or_else(|| self.profiles.first().map(|profile| profile.id.clone()))
            .unwrap_or_else(|| GLOBAL_PROFILE_ID.to_owned())
    }

    pub(super) fn open_application_rules_page(&mut self) -> Task<Message> {
        if self.application_rules.editor.is_some() {
            return self.refresh_application_rules();
        }
        let profile = self.default_application_rules_profile();
        self.open_application_rules(profile)
    }

    pub(super) fn route_connection_app(&mut self, process: String) -> Task<Message> {
        let trimmed = process.trim().to_owned();
        if trimmed.is_empty() || self.exiting {
            return Task::none();
        }
        self.application_rules.pending_add_process = Some(trimmed);
        if self.page == Page::ApplicationProxy && self.application_rules.editor.is_some() {
            self.apply_pending_process_add();
            return Task::none();
        }
        self.update(Message::Navigate(Page::ApplicationProxy))
    }

    fn apply_pending_process_add(&mut self) {
        let Some(process) = self.application_rules.pending_add_process.take() else {
            return;
        };
        let Some(editor) = self.application_rules.editor.as_ref() else {
            return;
        };
        if !self.application_rules_writable(editor) {
            return;
        }
        let editor = self.application_rules.editor.as_mut().unwrap();
        let target_name = image_name(&process).to_lowercase();
        if let Some(matched) = editor.draft.iter().find(|rule| {
            rule.image_path.eq_ignore_ascii_case(&process)
                || image_name(&rule.image_path).to_lowercase() == target_name
                || rule_matches_app(rule, &process)
        }) {
            editor.filter = "all".into();
            editor.query = image_name(&matched.image_path).to_owned();
            return;
        }
        if editor.draft.len() >= LIMIT {
            return;
        }
        let rule = if absolute_image_path(&process) {
            if let Some(dir) = peko::engine::running_processes::detect_suggested_match_dir(&process)
            {
                Rule {
                    image_path: process.clone(),
                    match_mode: MatchMode::DirectoryImage,
                    match_directory: Some(dir),
                    target: Target::default(),
                    reject_missing: true,
                    group: None,
                    route_mode: RouteMode::default(),
                    custom_rules: Vec::new(),
                }
            } else if peko::engine::running_processes::is_windows_apps_path(&process) {
                Rule {
                    image_path: process.clone(),
                    match_mode: MatchMode::ProcessName,
                    match_directory: None,
                    target: Target::default(),
                    reject_missing: true,
                    group: None,
                    route_mode: RouteMode::default(),
                    custom_rules: Vec::new(),
                }
            } else {
                Rule::exact(process.clone(), Target::default(), true)
            }
        } else {
            Rule {
                image_path: process.clone(),
                match_mode: MatchMode::ProcessName,
                match_directory: None,
                target: Target::default(),
                reject_missing: true,
                group: None,
                route_mode: RouteMode::default(),
                custom_rules: Vec::new(),
            }
        };
        if validate(std::slice::from_ref(&rule)).is_ok() {
            editor.draft.push(rule);
            editor.filter = "all".into();
            editor.query.clear();
            editor.clear_issue();
        }
    }

    fn open_application_rules(&mut self, profile: String) -> Task<Message> {
        self.application_rules.generation = self.application_rules.generation.wrapping_add(1);
        self.application_rules.editor = Some(Editor {
            profile,
            ..Default::default()
        });
        self.refresh_application_rules()
    }

    pub(super) fn leave_application_rules(&mut self, leave: Leave) -> Task<Message> {
        if self.application_rules.saving() {
            return Task::none();
        }
        if self.application_rules.dirty() {
            let lang = self.presentation_language;
            return self.ask(
                messages::application_rules_discard_title(lang),
                messages::application_rules_discard_detail(lang).into(),
                messages::discard_changes(lang),
                desktop_view::Pending::ApplicationRules(leave),
            );
        }
        self.finish_application_rules(leave)
    }

    pub(super) fn finish_application_rules(&mut self, leave: Leave) -> Task<Message> {
        self.application_rules.editor = None;
        match leave {
            Leave::Close => Task::none(),
            Leave::Profile(id) => self.open_application_rules(id),
            Leave::Navigate(page) => self.update(Message::Navigate(page)),
            Leave::Window(id) => self.update(Message::Window((
                id,
                runtime::window::Event::CloseRequested,
            ))),
        }
    }

    pub(super) fn application_rules_modal_open(&self) -> bool {
        self.page != Page::ApplicationProxy && self.application_rules.editor.is_some()
    }

    pub(super) fn close_application_rules_picker(&mut self) -> bool {
        let Some(editor) = &mut self.application_rules.editor else {
            return false;
        };
        if !editor.picker_open {
            return false;
        }
        editor.picker_open = false;
        true
    }

    fn application_rules_writable(&self, editor: &Editor) -> bool {
        editor.writable() && self.application_rules_can_edit(editor) && !self.picking_file
    }

    fn application_rules_can_edit(&self, editor: &Editor) -> bool {
        self.confirmation.is_none()
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
            && !self.working
            && !self.exiting
            && !self.updates.busy()
            && (editor.profile == GLOBAL_PROFILE_ID
                || self
                    .profiles
                    .iter()
                    .any(|profile| profile.id == editor.profile))
    }

    pub(super) fn application_rules_event(&mut self, event: Event) -> Task<Message> {
        if self.exiting
            || !matches!(self.page, Page::ApplicationProxy | Page::Settings)
            || self.confirmation.is_some()
        {
            return Task::none();
        }
        let Some(editor) = &self.application_rules.editor else {
            if matches!(event, Event::Open) {
                self.page = Page::ApplicationProxy;
                let profile = self.default_application_rules_profile();
                return Task::batch([
                    self.dispatch(Action::Refresh),
                    self.open_application_rules(profile),
                ]);
            }
            if self.page == Page::ApplicationProxy && matches!(event, Event::Refresh) {
                return self.open_application_rules_page();
            }
            return Task::none();
        };
        if matches!(event, Event::Open) {
            self.page = Page::ApplicationProxy;
            return self.dispatch(Action::Refresh);
        }
        let writable = self.application_rules_writable(editor);
        let editor = self.application_rules.editor.as_mut().unwrap();
        match event {
            Event::Profile(id)
                if id != editor.profile
                    && (id == GLOBAL_PROFILE_ID || self.profiles.iter().any(|p| p.id == id)) =>
            {
                return self.leave_application_rules(Leave::Profile(id));
            }
            Event::Search(query) => editor.query = sanitize_search_query(query),
            Event::Filter(filter) => {
                if matches!(
                    filter.as_str(),
                    "all" | "proxy" | "direct" | "reject" | "missing"
                ) {
                    editor.filter = filter;
                }
            }
            Event::Refresh => return self.refresh_application_rules(),
            Event::PickerToggle => {
                editor.picker_open = !editor.picker_open;
                if editor.picker_open && editor.running_processes.is_empty() {
                    return self.refresh_running_processes();
                }
            }
            Event::PickerSearch(query) => editor.picker_query = sanitize_search_query(query),
            Event::PickerRefresh => return self.refresh_running_processes(),
            Event::PickerAdd(path) if writable && editor.draft.len() < LIMIT => {
                if editor
                    .draft
                    .iter()
                    .any(|rule| rule.image_path.eq_ignore_ascii_case(&path))
                {
                    editor.query.clear();
                    editor.filter = "all".into();
                    return Task::none();
                }
                let suggested = editor
                    .running_processes
                    .iter()
                    .find(|p| p.path == path)
                    .and_then(|p| p.suggested_match_dir.clone())
                    .or_else(|| peko::engine::running_processes::detect_suggested_match_dir(&path));
                let rule = if let Some(dir) = suggested {
                    Rule {
                        image_path: path.clone(),
                        match_mode: MatchMode::DirectoryImage,
                        match_directory: Some(dir),
                        target: Target::default(),
                        reject_missing: true,
                        group: None,
                        route_mode: RouteMode::default(),
                        custom_rules: Vec::new(),
                    }
                } else if peko::engine::running_processes::is_windows_apps_path(&path) {
                    Rule {
                        image_path: path.clone(),
                        match_mode: MatchMode::ProcessName,
                        match_directory: None,
                        target: Target::default(),
                        reject_missing: true,
                        group: None,
                        route_mode: RouteMode::default(),
                        custom_rules: Vec::new(),
                    }
                } else {
                    Rule::exact(path.clone(), Target::default(), true)
                };
                if validate(std::slice::from_ref(&rule)).is_ok() {
                    editor.draft.push(rule);
                    editor.query.clear();
                    editor.filter = "all".into();
                    editor.clear_issue();
                } else {
                    editor.set_issue(Issue::InvalidPath, None);
                }
            }
            Event::GroupName(name) => {
                editor.new_group_name = name;
            }
            Event::GroupAssign { path, group_name } if writable => {
                let trimmed = group_name.trim();
                let no_group = messages::application_rules_no_group(self.presentation_language);
                if trimmed.is_empty() || trimmed == no_group {
                    if let Some(rule) = editor.rule_mut(&path) {
                        rule.group = None;
                        editor.clear_issue();
                    }
                } else {
                    let existing = editor.draft.iter().find_map(|r| {
                        r.group.as_ref().and_then(|g| {
                            g.name.eq_ignore_ascii_case(trimmed).then(|| {
                                (g.clone(), r.target.clone(), r.reject_missing, r.route_mode)
                            })
                        })
                    });
                    if let Some(rule) = editor.rule_mut(&path) {
                        if let Some((label, target, reject_missing, route_mode)) = existing {
                            rule.group = Some(label);
                            rule.target = target;
                            rule.reject_missing = reject_missing;
                            rule.route_mode = route_mode;
                        } else {
                            let label = GroupLabel {
                                id: uuid::Uuid::new_v4().to_string(),
                                name: trimmed.to_owned(),
                            };
                            if peko_client_core::application_rules::groups::validate_label(&label)
                                .is_ok()
                            {
                                rule.group = Some(label);
                            }
                        }
                        editor.clear_issue();
                    }
                }
            }
            Event::GroupTarget {
                group_id,
                context,
                index,
            } if writable && context == self.application_rules.request => {
                if let Some(target) = editor
                    .document
                    .as_ref()
                    .and_then(|doc| doc.targets.get(index))
                    .cloned()
                {
                    for rule in &mut editor.draft {
                        if rule.group.as_ref().is_some_and(|g| g.id == group_id) {
                            apply_rule_target(rule, target.clone());
                        }
                    }
                    editor.clear_issue();
                }
            }
            Event::GroupMissing { group_id, reject } if writable => {
                for rule in &mut editor.draft {
                    if rule.group.as_ref().is_some_and(|g| g.id == group_id) {
                        rule.reject_missing = reject;
                    }
                }
                editor.clear_issue();
            }
            Event::GroupRouteMode { group_id, mode } if writable => {
                for rule in &mut editor.draft {
                    if rule.group.as_ref().is_some_and(|g| g.id == group_id)
                        && supports_route_mode(&rule.target.kind)
                    {
                        rule.route_mode = mode;
                    }
                }
                editor.clear_issue();
            }
            Event::Revert if !editor.busy() => {
                if let Some(doc) = editor.latest.take() {
                    editor.replace_document(doc);
                } else if let Some(doc) = &editor.document {
                    editor.draft.clone_from(&doc.rules);
                    editor.default_target.clone_from(&doc.default_target);
                    editor.default_reject_missing = doc.default_reject_missing;
                    editor.default_route_mode = doc.default_route_mode;
                    editor.clear_issue();
                }
                return self.refresh_application_rules();
            }
            Event::Pick if writable && editor.draft.len() < LIMIT => {
                return self.pick_file(desktop_view::Picker::Application(
                    self.application_rules.generation,
                ));
            }
            Event::MatchMode { path, mode } if writable => {
                if let Some(rule) = editor.rule_mut(&path) {
                    rule.match_mode = mode;
                    match mode {
                        MatchMode::ExactPath | MatchMode::ProcessName => {
                            rule.match_directory = None;
                        }
                        MatchMode::DirectoryImage => {
                            if rule.match_directory.is_none() {
                                rule.match_directory = parent_directory(&rule.image_path);
                            }
                        }
                    }
                    editor.clear_issue();
                }
            }
            Event::MatchDir { path, reset } if writable => {
                if let Some(rule) = editor.rule_mut(&path)
                    && rule.match_mode == MatchMode::DirectoryImage
                {
                    if reset {
                        rule.match_directory = parent_directory(&rule.image_path);
                    } else if let Some(parent) =
                        rule.match_directory.as_deref().and_then(parent_directory)
                    {
                        rule.match_directory = Some(parent);
                    }
                    editor.clear_issue();
                }
            }
            Event::Target {
                path,
                context,
                index,
            } if writable && context == self.application_rules.request => {
                if let Some(target) = editor
                    .document
                    .as_ref()
                    .and_then(|doc| doc.targets.get(index))
                    .cloned()
                {
                    let group_id = editor
                        .draft
                        .iter()
                        .find(|r| r.image_path == path)
                        .and_then(|r| r.group.as_ref().map(|g| g.id.clone()));
                    if let Some(group_id) = group_id {
                        for rule in &mut editor.draft {
                            if rule.group.as_ref().is_some_and(|g| g.id == group_id) {
                                apply_rule_target(rule, target.clone());
                            }
                        }
                    } else if let Some(rule) = editor.rule_mut(&path) {
                        apply_rule_target(rule, target);
                    }
                    editor.clear_issue();
                }
            }
            Event::Missing(path, reject) if writable => {
                let group_id = editor
                    .draft
                    .iter()
                    .find(|r| r.image_path == path)
                    .and_then(|r| r.group.as_ref().map(|g| g.id.clone()));
                if let Some(group_id) = group_id {
                    for rule in &mut editor.draft {
                        if rule.group.as_ref().is_some_and(|g| g.id == group_id) {
                            rule.reject_missing = reject;
                        }
                    }
                } else if let Some(rule) = editor.rule_mut(&path) {
                    rule.reject_missing = reject;
                }
                editor.clear_issue();
            }
            Event::RouteMode { path, mode } if writable => {
                let group_id = editor
                    .draft
                    .iter()
                    .find(|r| r.image_path == path)
                    .and_then(|r| r.group.as_ref().map(|g| g.id.clone()));
                if let Some(group_id) = group_id {
                    for rule in &mut editor.draft {
                        if rule.group.as_ref().is_some_and(|g| g.id == group_id)
                            && supports_route_mode(&rule.target.kind)
                        {
                            rule.route_mode = mode;
                        }
                    }
                } else if let Some(rule) = editor.rule_mut(&path)
                    && supports_route_mode(&rule.target.kind)
                {
                    rule.route_mode = mode;
                }
                editor.clear_issue();
            }
            Event::DefaultTarget { context, index }
                if writable && context == self.application_rules.request =>
            {
                if let Some(target) = editor
                    .document
                    .as_ref()
                    .and_then(|doc| doc.targets.get(index))
                    .cloned()
                {
                    editor.default_target = target;
                    if editor.default_target.kind == TargetKind::Follow {
                        editor.default_reject_missing = true;
                    }
                    if !supports_route_mode(&editor.default_target.kind) {
                        editor.default_route_mode = RouteMode::FollowRules;
                    }
                    editor.clear_issue();
                }
            }
            Event::DefaultMissing(reject) if writable => {
                editor.default_reject_missing = reject;
                editor.clear_issue();
            }
            Event::DefaultRouteMode(mode) if writable => {
                if supports_route_mode(&editor.default_target.kind) {
                    editor.default_route_mode = mode;
                } else {
                    editor.default_route_mode = RouteMode::FollowRules;
                }
                editor.clear_issue();
            }
            Event::CustomRuleKind(index) if writable => {
                if index < APP_CUSTOM_RULE_KINDS.len() {
                    editor.custom_rule_kind_index = index;
                    editor.clear_issue();
                }
            }
            Event::CustomRuleValue(value) if writable => {
                editor.custom_rule_value = value;
                editor.clear_issue();
            }
            Event::CustomRuleTarget { context, index }
                if writable && context == self.application_rules.request =>
            {
                if let Some(target) = editor
                    .document
                    .as_ref()
                    .and_then(|doc| doc.targets.get(index))
                    .cloned()
                {
                    editor.custom_rule_target = target;
                    editor.clear_issue();
                }
            }
            Event::CustomRuleAdd(path) if writable => {
                let kind = APP_CUSTOM_RULE_KINDS
                    .get(editor.custom_rule_kind_index)
                    .copied()
                    .unwrap_or(APP_CUSTOM_RULE_KINDS[0])
                    .to_owned();
                let candidate_cr = AppCustomRule {
                    kind,
                    value: editor.custom_rule_value.trim().to_owned(),
                    target: editor.custom_rule_target.clone(),
                    reject_missing: true,
                };
                if let Some(rule) = editor.draft.iter().find(|r| r.image_path == path) {
                    if rule.custom_rules.len() >= APP_CUSTOM_RULE_LIMIT {
                        editor.set_issue(Issue::CustomRuleLimit, None);
                    } else {
                        let probe = Rule {
                            image_path: rule.image_path.clone(),
                            match_mode: rule.match_mode,
                            match_directory: rule.match_directory.clone(),
                            target: rule.target.clone(),
                            reject_missing: rule.reject_missing,
                            group: None,
                            route_mode: rule.route_mode,
                            custom_rules: vec![candidate_cr.clone()],
                        };
                        match validate(std::slice::from_ref(&probe)) {
                            Ok(()) => {
                                if let Some(rule_mut) = editor.rule_mut(&path) {
                                    rule_mut.custom_rules.push(candidate_cr);
                                    editor.custom_rule_value.clear();
                                    editor.clear_issue();
                                }
                            }
                            Err(err) => {
                                editor.set_issue(
                                    Issue::CustomRuleInvalid,
                                    sanitize_ui_error(&err.to_string()),
                                );
                            }
                        }
                    }
                }
            }
            Event::CustomRuleRemove { path, index } if writable => {
                if let Some(rule) = editor.rule_mut(&path)
                    && index < rule.custom_rules.len()
                {
                    rule.custom_rules.remove(index);
                    editor.clear_issue();
                }
            }
            Event::Remove(path) if writable => {
                editor.draft.retain(|rule| rule.image_path != path);
                editor.clear_issue();
            }
            Event::Save if writable => {
                if let Some(change) = editor.change() {
                    return self.save_application_rules(change);
                }
            }
            Event::Reapply if writable => {
                if let Some(change) = editor.reapply_change() {
                    return self.save_application_rules(change);
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn application_file_picked(
        &mut self,
        generation: u64,
        result: &Result<Option<PathBuf>, String>,
    ) {
        if generation != self.application_rules.generation
            || !self
                .application_rules
                .editor
                .as_ref()
                .is_some_and(|editor| {
                    !editor.saving
                        && editor.editable_document()
                        && self.application_rules_can_edit(editor)
                })
        {
            return;
        }
        let editor = self.application_rules.editor.as_mut().unwrap();
        let issue = editor.issue;
        let report_pick_problem = |editor: &mut Editor, problem| {
            if !matches!(issue, Some(Issue::Conflict | Issue::Unconfirmed)) {
                editor.set_issue(problem, None);
            }
        };
        match result {
            Ok(None) => {}
            Err(_) => report_pick_problem(editor, Issue::Pick),
            Ok(Some(path)) => {
                let Some(path) = path.to_str() else {
                    report_pick_problem(editor, Issue::InvalidPath);
                    return;
                };
                if editor.draft.iter().any(|rule| rule.image_path == path) {
                    editor.query.clear();
                    return;
                }
                let rule = Rule::exact(path, Target::default(), true);
                if editor.draft.len() >= LIMIT || validate(std::slice::from_ref(&rule)).is_err() {
                    report_pick_problem(editor, Issue::InvalidPath);
                    return;
                }
                editor.draft.push(rule);
                editor.query.clear();
                if matches!(editor.issue, Some(Issue::Pick | Issue::InvalidPath)) {
                    editor.clear_issue();
                }
            }
        }
    }

    fn save_application_rules(&mut self, change: Change) -> Task<Message> {
        let editor = self.application_rules.editor.as_mut().unwrap();
        editor.saving = true;
        editor.clear_issue();
        let generation = self.application_rules.generation;
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let engine = engine.ok_or_else(String::new)?;
                let mut engine = engine.lock().await;
                let profile = change.profile.clone();
                let receipt = engine
                    .save_desktop_application_rules(change)
                    .await
                    .map_err(|error| format!("{error:#}"))?;
                let document = engine
                    .desktop_application_rules_document(&profile)
                    .await
                    .ok();
                Ok((receipt, document))
            },
            move |result| Message::ApplicationRulesSaved(generation, result),
        )
    }

    pub(super) fn finish_application_rules_save(
        &mut self,
        generation: u64,
        result: SaveResult,
    ) -> Task<Message> {
        if generation != self.application_rules.generation {
            return Task::none();
        }
        let Some(editor) = self
            .application_rules
            .editor
            .as_mut()
            .filter(|editor| editor.saving)
        else {
            return Task::none();
        };
        editor.saving = false;
        let refresh_after_save = std::mem::take(&mut editor.refresh_after_save);
        let mut saved_ok = false;
        match result {
            Ok((Some(receipt), Some(doc)))
                if editor.document.as_ref().is_some_and(|base| {
                    receipt.profile == base.profile && receipt.source_digest == base.source_digest
                }) && receipt.profile == doc.profile
                    && receipt.source_digest == doc.source_digest
                    && receipt.rules_revision == doc.rules_revision
                    && receipt.rules == doc.rules
                    && receipt.default_target == doc.default_target
                    && receipt.default_reject_missing == doc.default_reject_missing
                    && receipt.default_route_mode == doc.default_route_mode =>
            {
                self.application_rules.loopback_ingress_supported = doc.loopback_ingress_supported;
                if editor
                    .document
                    .as_ref()
                    .is_some_and(|previous| previous.targets != doc.targets)
                {
                    self.application_rules.request = self.application_rules.request.wrapping_add(1);
                }
                editor.replace_document(doc);
                saved_ok = true;
            }
            Ok((_, observed)) => {
                if let Some(doc) = &observed {
                    self.application_rules.loopback_ingress_supported =
                        doc.loopback_ingress_supported;
                }
                editor.latest = observed.filter(|doc| doc.profile == editor.profile);
                editor.confirmed = false;
                editor.set_issue(Issue::Unconfirmed, None);
            }
            Err(error) if error.contains("已被另一客户端修改") || error.contains("订阅已刷新") =>
            {
                editor.set_issue(Issue::Conflict, None);
                return self.refresh_application_rules();
            }
            Err(error) => {
                // A failed reload can also invalidate the previous runtime receipt.
                editor.set_issue(Issue::Save, sanitize_ui_error(&error));
                return self.refresh_application_rules();
            }
        }
        if refresh_after_save && saved_ok && self.snapshot.running {
            Task::batch([
                self.refresh_application_rules(),
                self.dispatch(Action::Refresh),
            ])
        } else if refresh_after_save {
            self.refresh_application_rules()
        } else if saved_ok && self.snapshot.running {
            self.dispatch(Action::Refresh)
        } else {
            Task::none()
        }
    }

    pub(super) fn present_application_rules(&self, data: &UiData) {
        let editor = self.application_rules.editor.as_ref();
        let lang = self.presentation_language;
        let document = editor.and_then(|editor| editor.document.as_ref());
        let targets = document.map_or(&[][..], |doc| doc.targets.as_slice());
        let writable = editor.is_some_and(|editor| self.application_rules_writable(editor));
        data.set_application_rules_writable(writable);
        data.set_application_rules_can_add(
            writable && editor.is_some_and(|editor| editor.draft.len() < LIMIT),
        );
        data.set_application_rules_busy(editor.is_some_and(Editor::busy) || self.picking_file);
        data.set_application_rules_dirty(self.application_rules.dirty());
        data.set_application_rules_profile(editor.map_or("", |editor| &editor.profile).into());
        data.set_application_rules_query(editor.map_or("", |editor| &editor.query).into());
        let profiles = if editor.is_some() {
            self.profiles.as_slice()
        } else {
            &[]
        };
        let label = editor.map_or("", |editor| {
            if editor.profile == GLOBAL_PROFILE_ID {
                messages::application_rules_global_scope(lang)
            } else {
                profiles
                    .iter()
                    .find(|profile| profile.id == editor.profile)
                    .map_or_else(
                        || messages::application_rules_choose_profile(lang),
                        |profile| profile.display_name(lang),
                    )
            }
        });
        data.set_application_rules_profile_label(label.into());
        let proxy_mode = self.settings.desktop_application_proxy_mode;
        data.set_application_proxy_mode(proxy_mode.as_str().into());
        data.set_application_proxy_mode_label(proxy_mode.label(lang).into());
        data.set_application_proxy_mode_hint(proxy_mode.description(lang).into());
        data.set_application_proxy_mode_options(presentation::model(
            data.get_application_proxy_mode_options(),
            peko_client_core::desktop_application_rules::ApplicationProxyMode::ALL
                .into_iter()
                .map(|m| m.label(lang).into())
                .collect(),
        ));
        data.set_application_proxy_mode_values(presentation::model(
            data.get_application_proxy_mode_values(),
            peko_client_core::desktop_application_rules::ApplicationProxyMode::ALL
                .into_iter()
                .map(|m| m.as_str().into())
                .collect(),
        ));
        let mut profile_ids: Vec<peko_desktop_protocol::Text> = Vec::new();
        let mut profile_options: Vec<peko_desktop_protocol::Text> = Vec::new();
        if editor.is_some() {
            profile_ids.push(GLOBAL_PROFILE_ID.into());
            profile_options.push(messages::application_rules_global_scope(lang).into());
            for profile in profiles {
                profile_ids.push(profile.id.as_str().into());
                profile_options.push(profile.display_name(lang).into());
            }
        }
        data.set_application_rules_profile_ids(presentation::model(
            data.get_application_rules_profile_ids(),
            profile_ids,
        ));
        data.set_application_rules_profile_options(presentation::model(
            data.get_application_rules_profile_options(),
            profile_options,
        ));
        data.set_application_rules_targets(presentation::model(
            data.get_application_rules_targets(),
            targets
                .iter()
                .map(|target| target_label(target, profiles, lang).into())
                .collect(),
        ));
        let scope_profile = editor.map_or("", |e| e.profile.as_str());
        let current_scope_id = editor
            .map(|e| e.profile.as_str())
            .filter(|id| *id != GLOBAL_PROFILE_ID)
            .unwrap_or("");
        let target_groups = if editor.is_some() {
            self.build_target_categories(
                targets,
                current_scope_id,
                scope_profile,
                Some("app-rules"),
                lang,
            )
        } else {
            Vec::new()
        };
        let default_target = editor.map_or_else(Target::default, |e| e.default_target.clone());
        let default_delay = if editor.is_some() {
            self.target_delay_state(&default_target, scope_profile, lang)
        } else {
            TargetDelayState::default()
        };
        data.set_application_rules_can_test(
            editor.is_some()
                && self.snapshot.running
                && !self
                    .collect_application_rules_delay_targets("all")
                    .0
                    .is_empty(),
        );
        data.set_application_rules_testing(
            self.testing_target_batches.contains_key("app-rules:all"),
        );
        data.set_application_rules_default_target_proxy_name(default_delay.proxy_name.into());
        data.set_application_rules_default_target_delay(default_delay.delay.into());
        data.set_application_rules_default_target_delay_tone(default_delay.delay_tone);
        data.set_application_rules_default_target_testing(default_delay.testing);
        data.set_application_rules_default_target_testable(default_delay.testable);
        let (default_target_index, default_target_category, default_label, default_present) =
            resolve_target_selection(&default_target, targets, &target_groups, profiles, lang);
        let default_show_missing = editor.is_some()
            && !matches!(
                default_target.kind,
                TargetKind::Follow | TargetKind::Direct | TargetKind::Reject
            );
        data.set_application_rules_default_target_label(
            if editor.is_some() {
                if default_present || targets.is_empty() {
                    default_label.clone()
                } else {
                    messages::application_rules_target_missing(lang, &default_label)
                }
            } else {
                String::new()
            }
            .into(),
        );
        data.set_application_rules_default_target_index(if editor.is_some() {
            default_target_index
        } else {
            -1
        });
        data.set_application_rules_default_target_category(if editor.is_some() {
            default_target_category
        } else {
            -1
        });
        let default_reject_missing = editor.is_none_or(|e| e.default_reject_missing);
        data.set_application_rules_default_reject_missing(default_reject_missing);
        data.set_application_rules_default_show_missing(default_show_missing);
        let default_show_route_mode = editor.is_some() && supports_route_mode(&default_target.kind);
        let default_route_mode = if default_show_route_mode {
            editor.map_or(RouteMode::FollowRules, |e| e.default_route_mode)
        } else {
            RouteMode::FollowRules
        };
        data.set_application_rules_default_route_mode(default_route_mode.index() as i32);
        data.set_application_rules_default_route_mode_label(
            route_mode_label(default_route_mode, lang).into(),
        );
        data.set_application_rules_default_show_route_mode(default_show_route_mode);
        let custom_rule_kind_index = editor.map_or(0, |e| {
            e.custom_rule_kind_index
                .min(APP_CUSTOM_RULE_KINDS.len().saturating_sub(1))
        });
        data.set_application_rules_custom_rule_kinds(presentation::model(
            data.get_application_rules_custom_rule_kinds(),
            APP_CUSTOM_RULE_KINDS
                .iter()
                .copied()
                .map(Into::into)
                .collect(),
        ));
        data.set_application_rules_custom_rule_kind_index(custom_rule_kind_index as i32);
        data.set_application_rules_custom_rule_kind_label(
            APP_CUSTOM_RULE_KINDS
                .get(custom_rule_kind_index)
                .copied()
                .unwrap_or(APP_CUSTOM_RULE_KINDS[0])
                .into(),
        );
        data.set_application_rules_custom_rule_value(
            editor.map_or("", |e| e.custom_rule_value.as_str()).into(),
        );
        let custom_rule_target = editor.map_or_else(
            || Target {
                kind: TargetKind::Reject,
                ..Default::default()
            },
            |e| e.custom_rule_target.clone(),
        );
        let (cr_target_idx, cr_target_cat, cr_target_label, cr_target_present) =
            resolve_target_selection(&custom_rule_target, targets, &target_groups, profiles, lang);
        data.set_application_rules_custom_rule_target_index(if editor.is_some() {
            cr_target_idx
        } else {
            -1
        });
        data.set_application_rules_custom_rule_target_category(if editor.is_some() {
            cr_target_cat
        } else {
            -1
        });
        data.set_application_rules_custom_rule_target_label(
            if editor.is_some() {
                if cr_target_present || targets.is_empty() {
                    cr_target_label
                } else {
                    messages::application_rules_target_missing(lang, &cr_target_label)
                }
            } else {
                String::new()
            }
            .into(),
        );
        let default_chain = if editor.is_none() {
            String::new()
        } else if default_target.kind == TargetKind::Follow {
            messages::application_rules_chain_follow(lang).into()
        } else if default_show_missing {
            let fallback = if default_reject_missing {
                messages::application_rules_fallback_reject(lang)
            } else {
                messages::application_rules_fallback_pass(lang)
            };
            messages::application_rules_chain_outbound(lang, fallback, &default_label)
        } else {
            messages::application_rules_chain_direct(lang, &default_label)
        };
        data.set_application_rules_default_chain(default_chain.into());
        data.set_application_rules_filter(editor.map_or("all", |e| e.filter.as_str()).into());
        data.set_application_rules_picker_open(editor.is_some_and(|e| e.picker_open));
        data.set_application_rules_picker_busy(editor.is_some_and(|e| e.picker_loading.is_some()));
        data.set_application_rules_picker_query(
            editor.map_or("", |e| e.picker_query.as_str()).into(),
        );
        let running_items = editor
            .filter(|e| e.picker_open)
            .map_or_else(Vec::new, |editor| {
                let pq = editor.picker_query.trim().to_lowercase();
                editor
                    .running_processes
                    .iter()
                    .filter(|proc| {
                        pq.is_empty()
                            || contains_query(&proc.name, &pq)
                            || contains_query(&proc.path, &pq)
                    })
                    .take(80)
                    .map(|proc| {
                        let added = editor
                            .draft
                            .iter()
                            .any(|r| r.image_path.eq_ignore_ascii_case(&proc.path));
                        RunningProcessItem {
                            name: proc.name.as_str().into(),
                            path: proc.path.as_str().into(),
                            suggested_dir: proc.suggested_match_dir.as_deref().unwrap_or("").into(),
                            added,
                        }
                    })
                    .collect()
            });
        data.set_application_rules_running_processes(presentation::model(
            data.get_application_rules_running_processes(),
            running_items,
        ));
        data.set_application_rules_new_group_name(
            editor.map_or("", |e| e.new_group_name.as_str()).into(),
        );
        let mut group_options: Vec<peko_desktop_protocol::Text> = Vec::new();
        if let Some(editor) = editor {
            group_options.push(messages::application_rules_no_group(lang).into());
            let mut seen_groups = std::collections::BTreeSet::new();
            for rule in &editor.draft {
                if let Some(group) = &rule.group
                    && seen_groups.insert(group.name.to_lowercase())
                {
                    group_options.push(group.name.as_str().into());
                }
            }
            let pending_name = editor.new_group_name.trim();
            if !pending_name.is_empty() && seen_groups.insert(pending_name.to_lowercase()) {
                group_options.push(pending_name.into());
            }
        }
        data.set_application_rules_group_options(presentation::model(
            data.get_application_rules_group_options(),
            group_options,
        ));
        data.set_application_rules_match_modes(presentation::model(
            data.get_application_rules_match_modes(),
            MatchMode::ALL
                .into_iter()
                .map(|mode| match_mode_label(mode, lang).into())
                .collect(),
        ));
        data.set_application_rules_route_modes(presentation::model(
            data.get_application_rules_route_modes(),
            RouteMode::ALL
                .into_iter()
                .map(|mode| route_mode_label(mode, lang).into())
                .collect(),
        ));
        let context = editor
            .map(|_| self.application_rules.request.to_string())
            .unwrap_or_default();
        data.set_application_rules_target_context(context.into());

        let rows = editor.map_or_else(Vec::new, |editor| {
            let query = editor.query.trim().to_lowercase();
            let filter = editor.filter.as_str();
            editor
                .draft
                .iter()
                .filter_map(|rule| {
                    let (rule_target_index, rule_target_category, label, target_present) =
                        resolve_target_selection(
                            &rule.target,
                            targets,
                            &target_groups,
                            profiles,
                            lang,
                        );
                    let target_missing = !target_present && !targets.is_empty();
                    let matches_filter = match filter {
                        "proxy" => matches!(
                            rule.target.kind,
                            TargetKind::Profile
                                | TargetKind::LoadBalanceGroup
                                | TargetKind::Group
                                | TargetKind::Node
                        ),
                        "direct" => rule.target.kind == TargetKind::Direct,
                        "reject" => rule.target.kind == TargetKind::Reject,
                        "missing" => target_missing,
                        _ => true,
                    };
                    if !matches_filter {
                        return None;
                    }
                    let group_name = rule.group.as_ref().map_or("", |g| g.name.as_str());
                    let matches_query = query.is_empty()
                        || contains_query(&rule.image_path, &query)
                        || rule
                            .match_directory
                            .as_deref()
                            .is_some_and(|dir| contains_query(dir, &query))
                        || contains_query(group_name, &query)
                        || contains_query(&label, &query)
                        || rule.custom_rules.iter().any(|cr| {
                            contains_query(&cr.value, &query) || contains_query(&cr.kind, &query)
                        });
                    if !matches_query {
                        return None;
                    }
                    let default_dir = parent_directory(&rule.image_path);
                    let active_dir = rule.match_directory.as_deref().unwrap_or("");
                    let show_missing = !matches!(
                        rule.target.kind,
                        TargetKind::Follow | TargetKind::Direct | TargetKind::Reject
                    );
                    let passthrough = show_missing && !rule.reject_missing;
                    let show_route_mode = supports_route_mode(&rule.target.kind);
                    let effective_route_mode = if show_route_mode {
                        rule.route_mode
                    } else {
                        RouteMode::FollowRules
                    };
                    let custom_rules: Vec<AppCustomRuleItem> = rule
                        .custom_rules
                        .iter()
                        .enumerate()
                        .map(|(index, cr)| {
                            let (_, _, cr_label, cr_present) = resolve_target_selection(
                                &cr.target,
                                targets,
                                &target_groups,
                                profiles,
                                lang,
                            );
                            let cr_missing = !cr_present && !targets.is_empty();
                            let cr_delay = self.target_delay_state(&cr.target, scope_profile, lang);
                            AppCustomRuleItem {
                                index: index as i32,
                                kind: cr.normalized_kind().into(),
                                value: cr.normalized_value().into(),
                                target_label: if cr_missing {
                                    messages::application_rules_target_missing(lang, &cr_label)
                                } else {
                                    cr_label
                                }
                                .into(),
                                target_missing: cr_missing,
                                target_proxy_name: cr_delay.proxy_name.into(),
                                target_delay: cr_delay.delay.into(),
                                target_delay_tone: cr_delay.delay_tone,
                                target_testing: cr_delay.testing,
                                target_testable: cr_delay.testable,
                            }
                        })
                        .collect();
                    let rule_delay = self.target_delay_state(&rule.target, scope_profile, lang);
                    Some(ApplicationRuleItem {
                        path: rule.image_path.as_str().into(),
                        name: image_name(&rule.image_path).into(),
                        match_scope: match_scope_label(rule, lang).into(),
                        match_mode: rule.match_mode.index() as i32,
                        match_mode_label: match_mode_label(rule.match_mode, lang).into(),
                        match_directory: active_dir.into(),
                        can_parent_dir: rule.match_mode == MatchMode::DirectoryImage
                            && parent_directory(active_dir).is_some(),
                        can_reset_dir: rule.match_mode == MatchMode::DirectoryImage
                            && default_dir.is_some()
                            && rule.match_directory != default_dir,
                        target_label: if !target_missing {
                            label
                        } else {
                            messages::application_rules_target_missing(lang, &label)
                        }
                        .into(),
                        reject_missing: rule.reject_missing,
                        group_id: rule.group.as_ref().map_or("", |g| g.id.as_str()).into(),
                        group_name: group_name.into(),
                        target_missing,
                        passthrough,
                        show_missing,
                        target_index: rule_target_index,
                        target_category: rule_target_category,
                        route_mode: effective_route_mode.index() as i32,
                        route_mode_label: route_mode_label(effective_route_mode, lang).into(),
                        show_route_mode,
                        custom_rule_count: custom_rules.len() as i32,
                        custom_rules: custom_rules.into(),
                        target_proxy_name: rule_delay.proxy_name.into(),
                        target_delay: rule_delay.delay.into(),
                        target_delay_tone: rule_delay.delay_tone,
                        target_testing: rule_delay.testing,
                        target_testable: rule_delay.testable,
                    })
                })
                .collect()
        });
        data.set_application_rules_target_groups(presentation::model(
            data.get_application_rules_target_groups(),
            target_groups,
        ));
        data.set_application_rules_rows(presentation::model(
            data.get_application_rules_rows(),
            rows,
        ));
        let loopback_ingress_supported = document
            .map_or(self.application_rules.loopback_ingress_supported, |doc| {
                doc.loopback_ingress_supported
            });
        self.present_routing_pipeline(data, document, loopback_ingress_supported);
        if let Some(editor) = editor {
            let (status, applied, tone, paused_action) =
                self.application_rules_status_detail(editor);
            let error_text = editor.error_text(lang);
            let can_save = self.application_rules_writable(editor) && editor.can_save();
            let combined_hint =
                if self.snapshot.running && (self.snapshot.system_proxy || self.snapshot.pac) {
                    if loopback_ingress_supported {
                        messages::application_rules_unified_ingress_hint(lang)
                    } else if self.snapshot.tun {
                        messages::application_rules_combined_proxy_hint(lang)
                    } else {
                        ""
                    }
                } else {
                    ""
                };
            data.set_application_rules_status_text(status.into());
            data.set_application_rules_status_tone(tone);
            data.set_application_rules_paused_action(paused_action.into());
            data.set_application_rules_combined_hint(combined_hint.into());
            data.set_application_rules_error(error_text.into());
            data.set_application_rules_can_save(can_save);
            data.set_application_rules_applied(applied.into());
        } else {
            data.set_application_rules_status_text("".into());
            data.set_application_rules_status_tone(4);
            data.set_application_rules_paused_action("".into());
            data.set_application_rules_combined_hint("".into());
            data.set_application_rules_error("".into());
            data.set_application_rules_can_save(false);
            data.set_application_rules_applied("".into());
        }
    }

    fn present_routing_pipeline(
        &self,
        data: &UiData,
        document: Option<&Document>,
        loopback_ingress_supported: bool,
    ) {
        use peko_client_core::{
            desktop_application_rules::effective_rules_and_default,
            rule_manager::{PolicyBlock, RoutingPipelineOrder, SiteRuleScope},
        };
        let lang = self.presentation_language;
        let order = self.settings.routing_pipeline_order;
        let order_values: Vec<peko_desktop_protocol::Text> = RoutingPipelineOrder::ALL
            .into_iter()
            .map(|candidate| candidate.as_str().into())
            .collect();
        let order_options: Vec<peko_desktop_protocol::Text> = RoutingPipelineOrder::ALL
            .into_iter()
            .map(|candidate| routing_pipeline_order_label(candidate, lang).into())
            .collect();
        data.set_routing_pipeline_order(order.as_str().into());
        data.set_routing_pipeline_order_label(routing_pipeline_order_label(order, lang).into());
        data.set_routing_pipeline_order_values(presentation::model(
            data.get_routing_pipeline_order_values(),
            order_values,
        ));
        data.set_routing_pipeline_order_options(presentation::model(
            data.get_routing_pipeline_order_options(),
            order_options,
        ));
        let ingress_summary = if loopback_ingress_supported {
            messages::routing_pipeline_ingress_unified(lang)
        } else {
            messages::routing_pipeline_ingress_tun_only(lang)
        };
        data.set_routing_pipeline_ingress_summary(ingress_summary.into());

        let (pinned_site_count, global_site_count, app_site_count) =
            if !self.settings.browser_site_rules.is_empty() {
                let mut pinned = 0usize;
                let mut global = 0usize;
                let mut app = 0usize;
                for rule in self
                    .settings
                    .browser_site_rules
                    .iter()
                    .filter(|r| r.enabled)
                {
                    match rule.scope {
                        SiteRuleScope::Pinned => pinned += 1,
                        SiteRuleScope::Global => global += 1,
                        SiteRuleScope::App { .. } => app += 1,
                    }
                }
                (pinned, global, app)
            } else if let Some(doc) = document {
                (
                    doc.pinned_site_rules_count,
                    doc.global_site_rules_count,
                    doc.app_site_rules_count,
                )
            } else {
                (0, 0, 0)
            };

        let active_profile = self
            .settings
            .active_profile
            .as_deref()
            .unwrap_or(GLOBAL_PROFILE_ID);
        let (settings_rules, settings_default) =
            effective_rules_and_default(&self.settings, active_profile);
        let (custom_rules_count, app_default_rules_count) =
            if self.settings.desktop_application_proxy_mode
                == peko_client_core::desktop_application_rules::ApplicationProxyMode::Off
            {
                (0, 0)
            } else if !settings_rules.is_empty() || settings_default.is_some() {
                let custom: usize = settings_rules.iter().map(|r| r.custom_rules.len()).sum();
                let default_entry =
                    usize::from(settings_default.as_ref().is_some_and(|d| !d.is_follow()));
                (custom, settings_rules.len() + default_entry)
            } else if let Some(ed) = self
                .application_rules
                .editor
                .as_ref()
                .filter(|ed| ed.profile == active_profile || ed.profile == GLOBAL_PROFILE_ID)
            {
                let custom: usize = ed.draft.iter().map(|r| r.custom_rules.len()).sum();
                let default_entry = usize::from(ed.default_target.kind != TargetKind::Follow);
                (custom, ed.draft.len() + default_entry)
            } else {
                (0, 0)
            };

        let active_builtin = self
            .settings
            .active_profile
            .as_deref()
            .is_some_and(|id| self.profiles.iter().any(|p| p.id == id && p.is_default()));
        let override_prepend_count = if self.settings.global_override_enabled && !active_builtin {
            self.application_rules.override_prepend_rules_count
        } else {
            0
        };

        let blocks: Vec<peko_desktop_protocol::Text> = order
            .blocks()
            .into_iter()
            .map(|block| match block {
                PolicyBlock::Pinned => {
                    messages::routing_pipeline_block_pinned(lang, pinned_site_count).into()
                }
                PolicyBlock::AppSite => messages::routing_pipeline_block_app_site(
                    lang,
                    custom_rules_count + app_site_count,
                )
                .into(),
                PolicyBlock::GlobalSite => messages::routing_pipeline_block_global_site(
                    lang,
                    global_site_count + override_prepend_count,
                )
                .into(),
                PolicyBlock::AppDefault => {
                    messages::routing_pipeline_block_app_default(lang, app_default_rules_count)
                        .into()
                }
                PolicyBlock::Subscription => {
                    messages::routing_pipeline_block_subscription(lang).into()
                }
            })
            .collect();
        data.set_routing_pipeline_blocks(presentation::model(
            data.get_routing_pipeline_blocks(),
            blocks,
        ));
    }

    pub(super) fn present_application_rules_dialog(&self, data: &UiData, editor: &Editor) {
        let lang = self.presentation_language;
        let (status, applied, _, _) = self.application_rules_status_detail(editor);
        data.set_modal_title(messages::application_rules_title(lang).into());
        data.set_modal_description(status.into());
        data.set_modal_error(editor.error_text(lang).into());
        data.set_application_rules_applied(applied.into());
        data.set_modal_accept(messages::button_save(lang).into());
        data.set_modal_can_accept(self.application_rules_writable(editor) && editor.can_save());
    }

    pub(super) fn desktop_application_rules_status_summary<'a>(
        &self,
        profile: &str,
        document: Option<&'a Document>,
        loading: bool,
        saving: bool,
        confirmed: bool,
        poll_unconfirmed: bool,
    ) -> (&'static str, &'a str, i32, &'static str) {
        let lang = self.presentation_language;
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return (messages::application_rules_protected(lang), "", 2, "");
        }
        if profile.is_empty() {
            return (messages::application_rules_no_profile(lang), "", 4, "");
        }
        let Some(doc) = document else {
            return if loading {
                (messages::application_rules_loading(lang), "", 4, "")
            } else {
                (messages::application_rules_read_only(lang), "", 4, "")
            };
        };
        let is_global = profile == GLOBAL_PROFILE_ID;
        match doc.status {
            Status::Unqualified => (messages::application_rules_unqualified(lang), "", 2, ""),
            Status::Protected => (messages::application_rules_protected(lang), "", 2, ""),
            Status::Disabled => (messages::application_rules_disabled(lang), "", 4, ""),
            Status::Stopped => (messages::application_rules_stopped(lang), "", 2, ""),
            Status::InactiveProfile => (messages::application_rules_inactive(lang), "", 2, ""),
            Status::TunRequired => (messages::application_rules_tun_required(lang), "", 2, "tun"),
            Status::RuleModeRequired => {
                (messages::application_rules_rule_mode(lang), "", 2, "rule")
            }
            Status::NoRules => (messages::application_rules_no_rules(lang), "", 4, ""),
            Status::RuntimeUnconfirmed => (
                messages::application_rules_runtime_unconfirmed(lang),
                "",
                2,
                "reapply",
            ),
            Status::Applied if !self.snapshot.running => {
                (messages::application_rules_stopped(lang), "", 2, "")
            }
            Status::Applied
                if !is_global && self.settings.active_profile.as_deref() != Some(profile) =>
            {
                (messages::application_rules_inactive(lang), "", 2, "")
            }
            Status::Applied if is_global && self.settings.active_profile.is_none() => {
                (messages::application_rules_inactive(lang), "", 2, "")
            }
            Status::Applied if !self.snapshot.tun && !doc.loopback_ingress_supported => {
                (messages::application_rules_tun_required(lang), "", 2, "tun")
            }
            Status::Applied if !self.snapshot.mode.eq_ignore_ascii_case("rule") => {
                (messages::application_rules_rule_mode(lang), "", 2, "rule")
            }
            Status::Applied => {
                if confirmed
                    && !poll_unconfirmed
                    && !saving
                    && doc.applied_rules_revision.as_ref() == Some(&doc.rules_revision)
                {
                    return (
                        messages::application_rules_live(lang),
                        &doc.rules_revision,
                        1,
                        "",
                    );
                }
                (
                    messages::application_rules_runtime_unconfirmed(lang),
                    "",
                    2,
                    "unconfirmed",
                )
            }
        }
    }

    fn application_rules_status_detail<'a>(
        &self,
        editor: &'a Editor,
    ) -> (&'static str, &'a str, i32, &'static str) {
        self.desktop_application_rules_status_summary(
            &editor.profile,
            editor.document.as_ref(),
            editor.loading.is_some(),
            editor.saving,
            editor.confirmed,
            self.application_rules.poll_unconfirmed,
        )
    }
}

pub(super) fn rule_matches_app(rule: &Rule, app_raw: &str) -> bool {
    fn strip_app(s: &str) -> &str {
        if s.len() > 4 && s.as_bytes()[s.len() - 4..].eq_ignore_ascii_case(b".app") {
            &s[..s.len() - 4]
        } else {
            s
        }
    }
    let rule_name = image_name(&rule.image_path);
    let rule_stem = strip_app(rule_name);
    let app_stem = strip_app(app_raw);
    if rule.image_path.eq_ignore_ascii_case(app_raw)
        || rule_name.eq_ignore_ascii_case(app_raw)
        || rule_stem.eq_ignore_ascii_case(app_stem)
    {
        return true;
    }
    let rule_bundle =
        peko_client_core::desktop_application_rules::macos_app_bundle_name(&rule.image_path)
            .or_else(|| {
                (rule.match_mode == MatchMode::ProcessName
                    && !rule.image_path.contains(['/', '\\']))
                .then_some(rule_stem)
            });
    let app_bundle = peko_client_core::desktop_application_rules::macos_app_bundle_name(app_raw)
        .or_else(|| (!app_raw.contains(['/', '\\'])).then_some(app_stem));
    matches!((rule_bundle, app_bundle), (Some(rb), Some(ab)) if rb.eq_ignore_ascii_case(ab))
}

struct TargetDelayState {
    proxy_name: String,
    delay: String,
    delay_tone: i32,
    testing: bool,
    testable: bool,
}

impl Default for TargetDelayState {
    fn default() -> Self {
        Self {
            proxy_name: String::new(),
            delay: String::new(),
            delay_tone: 4,
            testing: false,
            testable: false,
        }
    }
}

fn is_testable_proxy_kind(kind: &str) -> bool {
    !matches!(
        kind.to_ascii_lowercase().as_str(),
        "direct" | "reject" | "rejectdrop" | "pass" | "compatible" | "dns" | "rematch"
    )
}

fn find_synthesized_proxy_name(
    proxies: &peko::api::Proxies,
    profile_id: &str,
    name: &str,
) -> Option<String> {
    use sha2::{Digest, Sha256};
    let hash = peko_client_core::file_hash::hex(Sha256::digest(profile_id.as_bytes()));
    let hash8 = &hash[..8];
    let suffix = format!("-{name}");
    for prefix in ["peko-sub-", "cor-sub-"] {
        let base = format!("{prefix}{hash8}");
        let exact = format!("{base}-{name}");
        if let Some(proxy) = proxies.proxies.get(exact.as_str())
            && is_testable_proxy_kind(proxy.kind.as_str())
        {
            return Some(exact);
        }
        let prefix_dash = format!("{base}-");
        if let Some((key, _)) = proxies.proxies.iter().find(|(key, proxy)| {
            let s = key.as_str();
            is_testable_proxy_kind(proxy.kind.as_str())
                && s.strip_prefix(&prefix_dash)
                    .and_then(|rest| rest.strip_suffix(&suffix))
                    .is_some_and(|mid| !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit()))
        }) {
            return Some(key.as_str().to_owned());
        }
    }
    None
}

impl App {
    pub(super) fn resolve_runtime_proxy_name(
        &self,
        target: &Target,
        scope_profile: &str,
    ) -> Option<String> {
        if !self.snapshot.running {
            return None;
        }
        let proxies = &self.snapshot.proxies;
        let active_profile = self.settings.active_profile.as_deref();
        match target.kind {
            TargetKind::Follow | TargetKind::Direct | TargetKind::Reject | TargetKind::Profile => {
                None
            }
            TargetKind::LoadBalanceGroup => {
                if scope_profile != GLOBAL_PROFILE_ID && active_profile != Some(scope_profile) {
                    return None;
                }
                proxies
                    .proxies
                    .get(target.name.as_str())
                    .filter(|proxy| is_testable_proxy_kind(proxy.kind.as_str()))
                    .map(|_| target.name.clone())
            }
            TargetKind::Group | TargetKind::Node => {
                let owner_profile = if !target.profile_id.is_empty() {
                    Some(target.profile_id.as_str())
                } else if scope_profile == GLOBAL_PROFILE_ID {
                    active_profile
                } else if !scope_profile.is_empty() {
                    Some(scope_profile)
                } else {
                    None
                };
                if owner_profile.is_some() && owner_profile == active_profile {
                    proxies
                        .proxies
                        .get(target.name.as_str())
                        .filter(|proxy| is_testable_proxy_kind(proxy.kind.as_str()))
                        .map(|_| target.name.clone())
                } else if let Some(owner) = owner_profile {
                    find_synthesized_proxy_name(proxies, owner, &target.name)
                } else {
                    None
                }
            }
        }
    }

    fn target_delay_state(
        &self,
        target: &Target,
        scope_profile: &str,
        lang: Language,
    ) -> TargetDelayState {
        let Some(proxy_name) = self.resolve_runtime_proxy_name(target, scope_profile) else {
            return TargetDelayState::default();
        };
        let testing =
            self.testing_groups.contains_key(&proxy_name) || self.node_testing(&proxy_name);
        let delay = if testing {
            None
        } else {
            self.node_delay(&proxy_name)
        };
        let delay_label = if testing {
            String::new()
        } else {
            proxy_order::delay_label_in(delay, lang)
        };
        let delay_tone = proxy_order::delay_tone(delay);
        TargetDelayState {
            proxy_name,
            delay: delay_label,
            delay_tone,
            testing,
            testable: true,
        }
    }

    pub(super) fn collect_application_rules_delay_targets(
        &self,
        scope: &str,
    ) -> (Vec<String>, String) {
        let Some(editor) = self.application_rules.editor.as_ref() else {
            return (Vec::new(), String::new());
        };
        let lang = self.presentation_language;
        let scope_profile = editor.profile.as_str();
        let current_scope_id = if scope_profile != GLOBAL_PROFILE_ID {
            scope_profile
        } else {
            ""
        };
        let targets = editor
            .document
            .as_ref()
            .map_or(&[][..], |doc| doc.targets.as_slice());
        let mut seen = std::collections::BTreeSet::new();
        let mut names = Vec::new();
        let mut push_target = |target: &Target| {
            if let Some(proxy_name) = self.resolve_runtime_proxy_name(target, scope_profile)
                && seen.insert(proxy_name.clone())
            {
                names.push(proxy_name);
            }
        };
        let is_current_target = |target: &Target| {
            target.kind != TargetKind::Profile
                && (target.profile_id.is_empty()
                    || (!current_scope_id.is_empty() && target.profile_id == current_scope_id))
        };
        let label = match scope {
            "all" => {
                for target in targets {
                    push_target(target);
                }
                push_target(&editor.default_target);
                for rule in &editor.draft {
                    push_target(&rule.target);
                    for cr in &rule.custom_rules {
                        push_target(&cr.target);
                    }
                }
                messages::application_rules_delay_scope_all(lang).to_owned()
            }
            "lb" => {
                for target in targets
                    .iter()
                    .filter(|t| t.kind == TargetKind::LoadBalanceGroup)
                {
                    push_target(target);
                }
                messages::application_rules_category_lb(lang).to_owned()
            }
            "current" => {
                for target in targets.iter().filter(|t| {
                    matches!(t.kind, TargetKind::Group | TargetKind::Node) && is_current_target(t)
                }) {
                    push_target(target);
                }
                self.profiles
                    .iter()
                    .find(|p| p.id == current_scope_id)
                    .map(|p| {
                        messages::application_rules_category_current_named(
                            lang,
                            p.display_name(lang),
                        )
                    })
                    .unwrap_or_else(|| {
                        messages::application_rules_category_current(lang).to_owned()
                    })
            }
            other if other.starts_with("sub:") => {
                let sub_id = &other[4..];
                for target in targets.iter().filter(|t| {
                    matches!(t.kind, TargetKind::Group | TargetKind::Node)
                        && !is_current_target(t)
                        && t.profile_id == sub_id
                }) {
                    push_target(target);
                }
                self.profiles
                    .iter()
                    .find(|p| p.id == sub_id)
                    .map(|p| p.display_name(lang).to_owned())
                    .unwrap_or_else(|| sub_id.to_owned())
            }
            _ => return (Vec::new(), String::new()),
        };
        (names, label)
    }

    pub(super) fn build_target_categories(
        &self,
        targets: &[Target],
        active_profile_id: &str,
        scope_profile: &str,
        batch_prefix: Option<&str>,
        lang: Language,
    ) -> Vec<TargetCategoryItem> {
        let profiles = &self.profiles;
        let mut builtin_items: Vec<TargetOptionItem> = Vec::new();
        let mut lb_items: Vec<TargetOptionItem> = Vec::new();
        let mut current_items: Vec<TargetOptionItem> = Vec::new();
        let mut sub_order: Vec<String> = Vec::new();
        let mut sub_items: std::collections::HashMap<String, (String, Vec<TargetOptionItem>)> =
            std::collections::HashMap::new();

        let make_item =
            |index: i32, label: String, badge: &str, full_label: String, target: &Target| {
                let delay = if batch_prefix.is_some() {
                    self.target_delay_state(target, scope_profile, lang)
                } else {
                    TargetDelayState::default()
                };
                TargetOptionItem {
                    index,
                    label: label.into(),
                    badge: badge.into(),
                    full_label: full_label.into(),
                    proxy_name: delay.proxy_name.into(),
                    delay: delay.delay.into(),
                    delay_tone: delay.delay_tone,
                    testing: delay.testing,
                    testable: delay.testable,
                }
            };
        let make_category = |key: String, label: String, items: Vec<TargetOptionItem>| {
            let testable = batch_prefix.is_some() && items.iter().any(|item| item.testable);
            let testing = batch_prefix.is_some_and(|prefix| {
                self.testing_target_batches
                    .contains_key(&format!("{prefix}:{key}"))
            }) || (testable
                && items
                    .iter()
                    .filter(|item| item.testable)
                    .all(|item| item.testing));
            TargetCategoryItem {
                key: key.into(),
                label: label.into(),
                count: items.len().to_string().into(),
                items: items.into(),
                testable,
                testing,
            }
        };

        for (idx, target) in targets.iter().enumerate() {
            let full_label = target_label(target, profiles, lang);
            match target.kind {
                TargetKind::Follow | TargetKind::Direct | TargetKind::Reject => {
                    builtin_items.push(make_item(
                        idx as i32,
                        full_label.clone(),
                        "",
                        full_label,
                        target,
                    ));
                }
                TargetKind::LoadBalanceGroup => {
                    lb_items.push(make_item(
                        idx as i32,
                        target.name.clone(),
                        messages::application_rules_badge_lb(lang),
                        full_label,
                        target,
                    ));
                }
                TargetKind::Profile | TargetKind::Group | TargetKind::Node => {
                    let is_current = target.kind != TargetKind::Profile
                        && (target.profile_id.is_empty()
                            || (!active_profile_id.is_empty()
                                && target.profile_id == active_profile_id));
                    if is_current {
                        let badge = match target.kind {
                            TargetKind::Group => messages::application_rules_badge_group(lang),
                            _ => messages::application_rules_badge_node(lang),
                        };
                        current_items.push(make_item(
                            idx as i32,
                            target.name.clone(),
                            badge,
                            full_label,
                            target,
                        ));
                    } else {
                        let sub_id = target.profile_id.as_str();
                        let sub_display = profiles
                            .iter()
                            .find(|p| p.id == sub_id)
                            .map(|p| p.display_name(lang).to_owned())
                            .unwrap_or_else(|| {
                                if target.kind == TargetKind::Profile && !target.name.is_empty() {
                                    target.name.clone()
                                } else {
                                    sub_id.to_owned()
                                }
                            });
                        let (label, badge) = match target.kind {
                            TargetKind::Profile => (
                                messages::application_rules_option_full_profile(lang).to_owned(),
                                messages::application_rules_badge_profile(lang),
                            ),
                            TargetKind::Group => (
                                target.name.clone(),
                                messages::application_rules_badge_group(lang),
                            ),
                            _ => (
                                target.name.clone(),
                                messages::application_rules_badge_node(lang),
                            ),
                        };
                        let entry = sub_items.entry(sub_id.to_owned()).or_insert_with(|| {
                            sub_order.push(sub_id.to_owned());
                            (sub_display, Vec::new())
                        });
                        entry
                            .1
                            .push(make_item(idx as i32, label, badge, full_label, target));
                    }
                }
            }
        }

        let mut categories = Vec::new();
        if !builtin_items.is_empty() {
            categories.push(make_category(
                "builtin".into(),
                messages::application_rules_category_builtin(lang).into(),
                builtin_items,
            ));
        }
        if !lb_items.is_empty() {
            categories.push(make_category(
                "lb".into(),
                messages::application_rules_category_lb(lang).into(),
                lb_items,
            ));
        }
        if !current_items.is_empty() {
            let current_label = profiles
                .iter()
                .find(|p| p.id == active_profile_id)
                .map(|p| {
                    messages::application_rules_category_current_named(lang, p.display_name(lang))
                })
                .unwrap_or_else(|| messages::application_rules_category_current(lang).to_owned());
            categories.push(make_category(
                "current".into(),
                current_label,
                current_items,
            ));
        }
        for sub_id in sub_order {
            if let Some((sub_label, items)) = sub_items.remove(&sub_id)
                && !items.is_empty()
            {
                categories.push(make_category(format!("sub:{sub_id}"), sub_label, items));
            }
        }
        categories
    }
}

pub(super) fn target_category_index(categories: &[TargetCategoryItem], flat_index: i32) -> i32 {
    if flat_index < 0 {
        return -1;
    }
    categories
        .iter()
        .position(|cat| {
            cat.items
                .with_rows(|rows| rows.iter().any(|item| item.index == flat_index))
        })
        .map_or(-1, |idx| idx as i32)
}

pub(super) fn find_matching_app_rule_index(rules: &[Rule], app_raw: &str) -> Option<usize> {
    rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule_matches_app(rule, app_raw))
        .min_by_key(|(idx, rule)| {
            let prio = match rule.match_mode {
                MatchMode::ExactPath => (0u8, 0usize),
                MatchMode::DirectoryImage => (
                    1u8,
                    usize::MAX - rule.match_directory.as_deref().map_or(0, str::len),
                ),
                MatchMode::ProcessName => (2u8, 0usize),
            };
            (prio, *idx)
        })
        .map(|(idx, _)| idx)
}

pub(super) fn target_label(target: &Target, profiles: &[Profile], lang: Language) -> String {
    let profile_display = (!target.profile_id.is_empty()).then(|| {
        profiles
            .iter()
            .find(|p| p.id == target.profile_id)
            .map(|p| p.display_name(lang))
            .or_else(|| {
                (!target.name.is_empty() && target.kind == TargetKind::Profile)
                    .then_some(target.name.as_str())
            })
            .unwrap_or(target.profile_id.as_str())
    });
    match target.kind {
        TargetKind::Follow => messages::application_rules_follow(lang).into(),
        TargetKind::Direct => messages::application_rules_direct(lang).into(),
        TargetKind::Reject => messages::application_rules_reject(lang).into(),
        TargetKind::Profile => {
            let name = profile_display.unwrap_or(target.name.as_str());
            messages::application_rules_profile(lang, name)
        }
        TargetKind::LoadBalanceGroup => {
            messages::application_rules_load_balance_group(lang, &target.name)
        }
        TargetKind::Group => {
            let base = messages::application_rules_group(lang, &target.name);
            match profile_display {
                Some(profile) => messages::application_rules_profile_scoped(lang, profile, &base),
                None => base,
            }
        }
        TargetKind::Node => {
            let base = messages::application_rules_node(lang, &target.name);
            match profile_display {
                Some(profile) => messages::application_rules_profile_scoped(lang, profile, &base),
                None => base,
            }
        }
    }
}

pub(super) fn route_mode_label(mode: RouteMode, lang: Language) -> &'static str {
    match mode {
        RouteMode::FollowRules => messages::application_rules_route_mode_follow_rules(lang),
        RouteMode::ForceOutbound => messages::application_rules_route_mode_force_outbound(lang),
    }
}

fn apply_rule_target(rule: &mut Rule, target: Target) {
    rule.target = target;
    if !supports_route_mode(&rule.target.kind) {
        rule.route_mode = RouteMode::FollowRules;
    }
}

fn resolve_target_selection(
    target: &Target,
    targets: &[Target],
    target_groups: &[TargetCategoryItem],
    profiles: &[Profile],
    lang: Language,
) -> (i32, i32, String, bool) {
    let index = targets
        .iter()
        .position(|candidate| target.matches(candidate))
        .map_or(-1, |idx| idx as i32);
    let category = target_category_index(target_groups, index);
    let label = target_label(target, profiles, lang);
    let present = targets.is_empty() || index >= 0;
    (index, category, label, present)
}

pub(super) fn match_mode_label(mode: MatchMode, lang: Language) -> &'static str {
    match mode {
        MatchMode::ExactPath => messages::application_rules_mode_exact(lang),
        MatchMode::DirectoryImage => messages::application_rules_mode_directory(lang),
        MatchMode::ProcessName => messages::application_rules_mode_process_name(lang),
    }
}

fn match_scope_label(rule: &Rule, lang: Language) -> String {
    let name = image_name(&rule.image_path);
    match rule.match_mode {
        MatchMode::ExactPath => rule.image_path.clone(),
        MatchMode::DirectoryImage => match rule.match_directory.as_deref() {
            Some(dir) if dir.starts_with('/') => format!("{dir}/**/{name}"),
            Some(dir) => format!(r"{dir}\**\{name}"),
            None => rule.image_path.clone(),
        },
        MatchMode::ProcessName => messages::application_rules_scope_process_name(lang, name),
    }
}

pub(super) fn image_name(path: &str) -> &str {
    peko_client_core::desktop_application_rules::image_name(path)
}

fn sanitize_search_query(query: String) -> String {
    query
        .chars()
        .filter(|ch| !ch.is_control() && !('\u{f700}'..='\u{f7ff}').contains(ch))
        .collect()
}

pub(super) fn routing_pipeline_order_label(
    order: peko_client_core::rule_manager::RoutingPipelineOrder,
    lang: Language,
) -> &'static str {
    use peko_client_core::rule_manager::RoutingPipelineOrder;
    match order {
        RoutingPipelineOrder::Default => messages::routing_pipeline_order_default(lang),
        RoutingPipelineOrder::AppDefaultBeforeGlobalSite => {
            messages::routing_pipeline_order_app_default_first(lang)
        }
        RoutingPipelineOrder::GlobalSiteBeforeAppSite => {
            messages::routing_pipeline_order_global_site_first(lang)
        }
    }
}

pub(super) fn active_override_prepend_count(engine: &Engine) -> usize {
    if !engine.settings.global_override_enabled {
        return 0;
    }
    let builtin = engine
        .settings
        .active_profile
        .as_deref()
        .is_some_and(|id| engine.profiles.iter().any(|p| p.id == id && p.is_default()));
    peko_client_core::config::overrides::GlobalOverride::applied(
        &engine.store,
        engine.settings.global_override_enabled,
        builtin,
    )
    .ok()
    .flatten()
    .map_or(0, |ov| ov.prepend_rules().len())
}
