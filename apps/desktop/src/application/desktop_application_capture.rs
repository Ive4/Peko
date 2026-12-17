use super::*;
use peko::control::{CaptureChange, CaptureSnapshot, CaptureState, CaptureStatus};
use peko_client_core::{
    application_rules::{LIMIT, Target},
    application_scope::{Scope, ScopeMode},
    desktop_application_rules::{Rule, validate},
};
use peko_desktop_protocol::{ApplicationCaptureItem, UiData};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub(super) enum Event {
    Open,
    Mode(String),
    Search(String),
    Pick,
    Remove(String),
    Revert,
    Refresh,
    Save,
}

#[derive(Clone)]
pub(super) enum Leave {
    Close,
    Navigate(Page),
    Window(runtime::window::Id),
}

pub(super) type ReadResult = Result<Option<CaptureState>, String>;
pub(super) type SaveResult = Result<(Option<CaptureSnapshot>, Option<CaptureState>), String>;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Issue {
    Legacy,
    Load,
    Save,
    Conflict,
    Unconfirmed,
    Pick,
    InvalidPath,
    EmptyOnly,
    ModeUnavailable,
}

impl Issue {
    fn text(self, lang: Language) -> &'static str {
        match self {
            Self::Legacy => messages::application_capture_legacy(lang),
            Self::Load => messages::application_capture_load_error(lang),
            Self::Save => messages::application_capture_save_error(lang),
            Self::Conflict => messages::application_capture_conflict(lang),
            Self::Unconfirmed => messages::application_capture_save_unconfirmed(lang),
            Self::Pick => messages::application_capture_pick_error(lang),
            Self::InvalidPath => messages::application_capture_invalid_path(lang),
            Self::EmptyOnly => messages::application_capture_empty_only(lang),
            Self::ModeUnavailable => messages::application_capture_mode_unavailable(lang),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) editor: Option<Editor>,
    pub(super) latest: Option<CaptureState>,
    pub(super) generation: u64,
    pub(super) poll_unconfirmed: bool,
    request: u64,
}

#[derive(PartialEq, Eq)]
pub(super) struct LiveContext {
    revision: u64,
    running: bool,
    proxy_mode: ProxyMode,
    protected: bool,
    poll_unconfirmed: bool,
}

impl State {
    pub(super) fn with_latest(latest: Option<CaptureState>) -> Self {
        Self {
            latest,
            ..Default::default()
        }
    }

    pub(super) fn dirty(&self) -> bool {
        self.editor.as_ref().is_some_and(Editor::dirty)
    }

    pub(super) fn saving(&self) -> bool {
        self.editor.as_ref().is_some_and(|editor| editor.saving)
    }

    pub(super) fn sync_reply(&mut self, latest: Option<CaptureState>, poll_unconfirmed: bool) {
        self.latest = latest;
        self.poll_unconfirmed = poll_unconfirmed;
    }
}

#[derive(Debug, Default)]
pub(super) struct Editor {
    state: Option<CaptureState>,
    latest: Option<CaptureState>,
    draft: Scope,
    query: String,
    loading: Option<u64>,
    saving: bool,
    refresh_after_save: bool,
    confirmed: bool,
    issue: Option<Issue>,
    issue_detail: Option<String>,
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
            return issue.text(lang).to_owned();
        }
        self.editable_state()
            .then(|| self.draft_issue())
            .flatten()
            .map_or_else(String::new, |issue| issue.text(lang).to_owned())
    }

    fn dirty(&self) -> bool {
        self.state
            .as_ref()
            .is_some_and(|state| state.snapshot.saved != self.draft)
    }

    fn busy(&self) -> bool {
        self.loading.is_some() || self.saving
    }

    fn replace_state(&mut self, state: CaptureState) {
        self.draft.clone_from(&state.snapshot.saved);
        self.state = Some(state);
        self.latest = None;
        self.confirmed = true;
        self.clear_issue();
    }

    fn read(&mut self, state: CaptureState) {
        if self.issue == Some(Issue::Unconfirmed) {
            self.latest = Some(state);
            return;
        }
        if self.dirty()
            && self.state.as_ref().is_some_and(|base| {
                state.snapshot.revision != base.snapshot.revision
                    || state.snapshot.saved != base.snapshot.saved
            })
        {
            self.latest = Some(state);
            self.set_issue(Issue::Conflict, None);
            self.confirmed = false;
        } else if self.dirty() {
            self.state = Some(state);
            self.confirmed = true;
            if matches!(
                self.issue,
                Some(Issue::Legacy | Issue::Load | Issue::ModeUnavailable)
            ) {
                self.clear_issue();
            }
        } else {
            self.replace_state(state);
        }
    }

    fn editable_state(&self) -> bool {
        self.state.as_ref().is_some_and(state_editable)
    }

    fn writable(&self) -> bool {
        self.confirmed
            && !self.busy()
            && self.editable_state()
            && !matches!(self.issue, Some(Issue::Conflict | Issue::Unconfirmed))
    }

    fn draft_issue(&self) -> Option<Issue> {
        let state = self.state.as_ref()?;
        if !state.capability.modes.is_empty() && !state.capability.modes.contains(&self.draft.mode)
        {
            return Some(Issue::ModeUnavailable);
        }
        if self.draft.mode == ScopeMode::Only && self.draft.app_ids.is_empty() {
            return Some(Issue::EmptyOnly);
        }
        if self.draft.mode != ScopeMode::All {
            if self.draft.app_ids.len() > LIMIT {
                return Some(Issue::InvalidPath);
            }
            for id in &self.draft.app_ids {
                if validate_executable_id(id).is_err() {
                    return Some(Issue::InvalidPath);
                }
            }
        }
        None
    }

    fn can_save(&self) -> bool {
        self.writable()
            && self.draft_issue().is_none()
            && self
                .state
                .as_ref()
                .is_some_and(|state| self.dirty() || !state.selected)
    }

    fn change(&self) -> Option<CaptureChange> {
        let state = self.state.as_ref()?;
        self.can_save().then(|| CaptureChange {
            scope: self.draft.clone(),
            expected_revision: state.snapshot.revision,
        })
    }
}

fn state_editable(state: &CaptureState) -> bool {
    !state.capability.modes.is_empty()
        && !matches!(
            state.status,
            CaptureStatus::Unavailable | CaptureStatus::Protected
        )
}

fn validate_executable_id(path: &str) -> anyhow::Result<()> {
    let rule = Rule::exact(path, Target::default(), true);
    validate(&[rule])
}

fn parse_mode(value: &str) -> Option<ScopeMode> {
    match value {
        "all" => Some(ScopeMode::All),
        "only" => Some(ScopeMode::Only),
        "exclude" => Some(ScopeMode::Exclude),
        _ => None,
    }
}

fn mode_value(mode: ScopeMode) -> &'static str {
    match mode {
        ScopeMode::All => "all",
        ScopeMode::Only => "only",
        ScopeMode::Exclude => "exclude",
    }
}

fn mode_label(mode: ScopeMode, lang: Language) -> &'static str {
    match mode {
        ScopeMode::All => messages::application_capture_mode_all(lang),
        ScopeMode::Only => messages::application_capture_mode_only(lang),
        ScopeMode::Exclude => messages::application_capture_mode_exclude(lang),
    }
}

fn scope_label(scope: &Scope, lang: Language) -> String {
    let mode = mode_label(scope.mode, lang);
    if scope.mode == ScopeMode::All {
        mode.into()
    } else {
        messages::application_capture_mode_count(lang, scope.app_ids.len(), mode)
    }
}

fn capability_reason_text(reason: Option<&str>, lang: Language) -> String {
    match reason {
        None => String::new(),
        Some("windows_native_capture_unqualified") => {
            messages::application_capture_reason_windows_unqualified(lang).into()
        }
        Some("native_adapter_unavailable") => {
            messages::application_capture_reason_adapter_unavailable(lang).into()
        }
        Some("capture_preferences_invalid") => {
            messages::application_capture_reason_prefs_invalid(lang).into()
        }
        Some("capture_preferences_unreadable") => {
            messages::application_capture_reason_prefs_unreadable(lang).into()
        }
        Some(other) => messages::application_capture_reason(lang, other),
    }
}

impl App {
    pub(super) fn application_capture_context(&self) -> Option<LiveContext> {
        self.application_capture
            .editor
            .as_ref()
            .map(|_| LiveContext {
                revision: self.view_revision,
                running: self.snapshot.running,
                proxy_mode: self.snapshot.proxy_mode(),
                protected: self.settings.claude_protection.is_some(),
                poll_unconfirmed: self.application_capture.poll_unconfirmed,
            })
    }

    pub(super) fn refresh_application_capture(&mut self) -> Task<Message> {
        let Some(editor) = &mut self.application_capture.editor else {
            return Task::none();
        };
        if self.exiting {
            return Task::none();
        }
        editor.confirmed = false;
        if editor.saving {
            editor.refresh_after_save = true;
            return Task::none();
        }
        self.application_capture.request = self.application_capture.request.wrapping_add(1);
        let request = self.application_capture.request;
        editor.loading = Some(request);
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let Some(engine) = engine else {
                    return Ok(None);
                };
                let mut engine = engine.lock().await;
                engine
                    .refresh_application_capture_state()
                    .await
                    .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::ApplicationCaptureLoaded(request, result),
        )
    }

    pub(super) fn finish_application_capture_read(&mut self, request: u64, result: ReadResult) {
        if let Ok(Some(state)) = &result {
            self.application_capture.latest = Some(state.clone());
        }
        let Some(editor) = self
            .application_capture
            .editor
            .as_mut()
            .filter(|editor| editor.loading == Some(request))
        else {
            return;
        };
        editor.loading = None;
        match result {
            Ok(Some(state)) => editor.read(state),
            _ if matches!(
                editor.issue,
                Some(Issue::Save | Issue::Conflict | Issue::Unconfirmed)
            ) => {}
            Ok(None) => editor.set_issue(Issue::Legacy, None),
            Err(error) => editor.set_issue(Issue::Load, sanitize_ui_error(&error)),
        }
    }

    fn open_application_capture(&mut self) -> Task<Message> {
        self.application_capture.generation = self.application_capture.generation.wrapping_add(1);
        self.application_capture.editor = Some(Editor::default());
        self.refresh_application_capture()
    }

    pub(super) fn leave_application_capture(&mut self, leave: Leave) -> Task<Message> {
        if self.application_capture.saving() {
            return Task::none();
        }
        if self.application_capture.dirty() {
            let lang = self.presentation_language;
            return self.ask(
                messages::application_capture_discard_title(lang),
                messages::application_capture_discard_detail(lang).into(),
                messages::discard_changes(lang),
                desktop_view::Pending::ApplicationCapture(leave),
            );
        }
        self.finish_application_capture(leave)
    }

    pub(super) fn finish_application_capture(&mut self, leave: Leave) -> Task<Message> {
        self.application_capture.editor = None;
        match leave {
            Leave::Close => Task::none(),
            Leave::Navigate(page) => self.update(Message::Navigate(page)),
            Leave::Window(id) => self.update(Message::Window((
                id,
                runtime::window::Event::CloseRequested,
            ))),
        }
    }

    fn application_capture_can_edit(&self) -> bool {
        self.confirmation.is_none()
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
            && !self.working
            && !self.exiting
            && !self.updates.busy()
    }

    fn application_capture_writable(&self, editor: &Editor) -> bool {
        editor.writable() && self.application_capture_can_edit() && !self.picking_file
    }

    pub(super) fn application_capture_event(&mut self, event: Event) -> Task<Message> {
        if self.exiting
            || !matches!(self.page, Page::Settings | Page::ApplicationProxy)
            || self.confirmation.is_some()
        {
            return Task::none();
        }
        let Some(editor) = &self.application_capture.editor else {
            if matches!(event, Event::Open) {
                return self.open_application_capture();
            }
            return Task::none();
        };
        let writable = self.application_capture_writable(editor);
        let editor = self.application_capture.editor.as_mut().unwrap();
        match event {
            Event::Search(query) => editor.query = query,
            Event::Refresh => return self.refresh_application_capture(),
            Event::Revert if !editor.busy() => {
                if let Some(state) = editor.latest.take() {
                    editor.replace_state(state);
                } else if let Some(state) = &editor.state {
                    editor.draft.clone_from(&state.snapshot.saved);
                    editor.clear_issue();
                }
                return self.refresh_application_capture();
            }
            Event::Mode(mode) if writable => {
                let Some(parsed) = parse_mode(&mode) else {
                    editor.set_issue(Issue::ModeUnavailable, None);
                    return Task::none();
                };
                if editor
                    .state
                    .as_ref()
                    .is_some_and(|state| state.capability.modes.contains(&parsed))
                {
                    editor.draft.mode = parsed;
                    editor.clear_issue();
                } else {
                    editor.set_issue(Issue::ModeUnavailable, None);
                }
            }
            Event::Pick
                if writable
                    && editor.draft.mode != ScopeMode::All
                    && editor.draft.app_ids.len() < LIMIT =>
            {
                return self.pick_file(desktop_view::Picker::ApplicationCapture(
                    self.application_capture.generation,
                ));
            }
            Event::Remove(id) if writable && editor.draft.mode != ScopeMode::All => {
                editor.draft.app_ids.remove(&id);
                editor.clear_issue();
            }
            Event::Save if writable => {
                if let Some(change) = editor.change() {
                    return self.save_application_capture(change);
                }
                if let Some(issue) = editor.draft_issue() {
                    editor.set_issue(issue, None);
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn application_capture_file_picked(
        &mut self,
        generation: u64,
        result: &Result<Option<PathBuf>, String>,
    ) {
        if generation != self.application_capture.generation
            || !self
                .application_capture
                .editor
                .as_ref()
                .is_some_and(|editor| {
                    !editor.saving
                        && editor.editable_state()
                        && editor.draft.mode != ScopeMode::All
                        && self.application_capture_can_edit()
                })
        {
            return;
        }
        let editor = self.application_capture.editor.as_mut().unwrap();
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
                if editor.draft.app_ids.contains(path) {
                    editor.query.clear();
                    return;
                }
                if editor.draft.app_ids.len() >= LIMIT || validate_executable_id(path).is_err() {
                    report_pick_problem(editor, Issue::InvalidPath);
                    return;
                }
                editor.draft.app_ids.insert(path.into());
                editor.query.clear();
                if matches!(
                    editor.issue,
                    Some(Issue::Pick | Issue::InvalidPath | Issue::EmptyOnly)
                ) {
                    editor.clear_issue();
                }
            }
        }
    }

    fn save_application_capture(&mut self, change: CaptureChange) -> Task<Message> {
        let editor = self.application_capture.editor.as_mut().unwrap();
        editor.saving = true;
        editor.clear_issue();
        let generation = self.application_capture.generation;
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let engine = engine.ok_or_else(String::new)?;
                let mut engine = engine.lock().await;
                let snapshot = engine
                    .apply_application_capture(change)
                    .await
                    .map_err(|error| format!("{error:#}"))?;
                let state = engine
                    .refresh_application_capture_state()
                    .await
                    .ok()
                    .flatten();
                Ok((Some(snapshot), state))
            },
            move |result| Message::ApplicationCaptureSaved(generation, result),
        )
    }

    pub(super) fn finish_application_capture_save(
        &mut self,
        generation: u64,
        result: SaveResult,
    ) -> Task<Message> {
        if generation != self.application_capture.generation {
            return Task::none();
        }
        let Some(editor) = self
            .application_capture
            .editor
            .as_mut()
            .filter(|editor| editor.saving)
        else {
            return Task::none();
        };
        editor.saving = false;
        let refresh_after_save = std::mem::take(&mut editor.refresh_after_save);
        match result {
            Ok((Some(snapshot), Some(state)))
                if state.snapshot == snapshot
                    && editor
                        .state
                        .as_ref()
                        .is_some_and(|base| state.snapshot.revision > base.snapshot.revision) =>
            {
                self.application_capture.latest = Some(state.clone());
                editor.replace_state(state);
            }
            Ok((_, observed)) => {
                if let Some(state) = &observed {
                    self.application_capture.latest = Some(state.clone());
                }
                editor.latest = observed;
                editor.confirmed = false;
                editor.set_issue(Issue::Unconfirmed, None);
            }
            Err(error)
                if error.contains("Application capture changed")
                    || error.contains("refresh the scope") =>
            {
                editor.set_issue(Issue::Conflict, None);
                return self.refresh_application_capture();
            }
            Err(error) => {
                editor.set_issue(Issue::Save, sanitize_ui_error(&error));
                return self.refresh_application_capture();
            }
        }
        if refresh_after_save {
            self.refresh_application_capture()
        } else {
            Task::none()
        }
    }

    pub(super) fn present_application_capture(&self, data: &UiData) {
        let lang = self.presentation_language;
        data.set_application_capture_summary(self.application_capture_summary(lang).into());
        let editor = self.application_capture.editor.as_ref();
        let writable = editor.is_some_and(|editor| self.application_capture_writable(editor));
        data.set_application_capture_writable(writable);
        data.set_application_capture_can_add(
            writable
                && editor.is_some_and(|editor| {
                    editor.draft.mode != ScopeMode::All && editor.draft.app_ids.len() < LIMIT
                }),
        );
        data.set_application_capture_busy(editor.is_some_and(Editor::busy) || self.picking_file);
        data.set_application_capture_dirty(self.application_capture.dirty());
        data.set_application_capture_query(editor.map_or("", |editor| &editor.query).into());

        let (modes, current_mode) = editor.map_or((Vec::new(), None), |editor| {
            let mut modes = editor
                .state
                .as_ref()
                .map(|state| state.capability.modes.clone())
                .unwrap_or_default();
            if modes.is_empty() {
                modes = vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude];
            } else if !modes.contains(&editor.draft.mode) {
                modes.push(editor.draft.mode);
            }
            (modes, Some(editor.draft.mode))
        });
        data.set_application_capture_mode_options(presentation::model(
            data.get_application_capture_mode_options(),
            modes
                .iter()
                .map(|mode| mode_label(*mode, lang).into())
                .collect(),
        ));
        data.set_application_capture_mode_values(presentation::model(
            data.get_application_capture_mode_values(),
            modes.iter().map(|mode| mode_value(*mode).into()).collect(),
        ));
        data.set_application_capture_mode_label(
            current_mode
                .map_or("", |mode| mode_label(mode, lang))
                .into(),
        );
        data.set_application_capture_mode_needs_apps(
            current_mode.is_some_and(|mode| mode != ScopeMode::All),
        );

        let rows = editor.map_or_else(Vec::new, |editor| {
            if editor.draft.mode == ScopeMode::All {
                return Vec::new();
            }
            let query = editor.query.trim().to_lowercase();
            editor
                .draft
                .app_ids
                .iter()
                .filter(|id| contains_query(id, &query))
                .map(|id| ApplicationCaptureItem {
                    name: application_rules_view::image_name(id).into(),
                    id: id.as_str().into(),
                })
                .collect()
        });
        data.set_application_capture_rows(presentation::model(
            data.get_application_capture_rows(),
            rows,
        ));
        data.set_application_capture_applied("".into());
        data.set_application_capture_status_text("".into());
    }

    pub(super) fn present_application_capture_dialog(&self, data: &UiData, editor: &Editor) {
        let lang = self.presentation_language;
        let (description, status_text, applied) = self.application_capture_status(editor);
        data.set_modal_title(messages::application_capture_title(lang).into());
        data.set_modal_description(description.into());
        data.set_modal_error(editor.error_text(lang).into());
        data.set_application_capture_status_text(status_text.into());
        data.set_application_capture_applied(applied.into());
        data.set_modal_accept(messages::application_capture_apply(lang).into());
        data.set_modal_can_accept(self.application_capture_writable(editor) && editor.can_save());
    }

    fn application_capture_summary(&self, lang: Language) -> String {
        let Some(state) = &self.application_capture.latest else {
            return String::new();
        };
        if self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some()
            || state.status == CaptureStatus::Protected
        {
            return messages::application_capture_summary_protected(lang).into();
        }
        if state.status == CaptureStatus::Unavailable || state.capability.modes.is_empty() {
            return messages::application_capture_summary_unavailable(lang).into();
        }
        if state.status == CaptureStatus::Applied
            && self.snapshot.running
            && !self.application_capture.poll_unconfirmed
            && state.selected
            && state.applied_revision == Some(state.snapshot.revision)
            && let Some(applied) = &state.snapshot.applied
        {
            return if applied.mode != ScopeMode::All
                && applied.app_ids.len() < state.snapshot.saved.app_ids.len()
            {
                messages::application_capture_summary_active_filtered(
                    lang,
                    applied.app_ids.len(),
                    mode_label(applied.mode, lang),
                    state.snapshot.saved.app_ids.len(),
                )
            } else {
                messages::application_capture_summary_active(lang, scope_label(applied, lang))
            };
        }
        if state.selected {
            messages::application_capture_summary_pending(
                lang,
                scope_label(&state.snapshot.saved, lang),
            )
        } else {
            messages::application_capture_summary_stopped(lang).into()
        }
    }

    fn application_capture_status(&self, editor: &Editor) -> (&'static str, String, String) {
        let lang = self.presentation_language;
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return (
                messages::application_capture_protected(lang),
                String::new(),
                String::new(),
            );
        }
        let Some(state) = &editor.state else {
            return if editor.loading.is_some() {
                (
                    messages::application_capture_loading(lang),
                    String::new(),
                    String::new(),
                )
            } else {
                (
                    messages::application_capture_read_only(lang),
                    String::new(),
                    String::new(),
                )
            };
        };
        let reason_line = capability_reason_text(state.capability.reason.as_deref(), lang);
        if state.status == CaptureStatus::Protected {
            let saved_hint = if state.selected {
                messages::application_capture_saved_scope(
                    lang,
                    scope_label(&state.snapshot.saved, lang),
                )
            } else {
                String::new()
            };
            return (
                messages::application_capture_protected(lang),
                saved_hint,
                String::new(),
            );
        }
        if state.status == CaptureStatus::Unavailable || state.capability.modes.is_empty() {
            return (
                messages::application_capture_unqualified(lang),
                reason_line,
                String::new(),
            );
        }
        match state.status {
            CaptureStatus::Applied
                if self.snapshot.running
                    && !self.application_capture.poll_unconfirmed
                    && editor.confirmed
                    && !editor.saving
                    && state.selected
                    && state.applied_revision == Some(state.snapshot.revision) =>
            {
                if let Some(applied) = &state.snapshot.applied {
                    let filtered = applied.mode != ScopeMode::All
                        && applied.app_ids.len() < state.snapshot.saved.app_ids.len();
                    let description = if filtered {
                        messages::application_capture_live_filtered(lang)
                    } else {
                        messages::application_capture_live(lang)
                    };
                    let applied_text = if applied.mode == ScopeMode::All {
                        messages::application_capture_applied_all(
                            lang,
                            mode_label(applied.mode, lang),
                            state.snapshot.revision,
                        )
                    } else if filtered {
                        messages::application_capture_applied_filtered(
                            lang,
                            applied.app_ids.len(),
                            mode_label(applied.mode, lang),
                            state.snapshot.revision,
                            state.snapshot.saved.app_ids.len(),
                        )
                    } else {
                        messages::application_capture_applied_exact(
                            lang,
                            applied.app_ids.len(),
                            mode_label(applied.mode, lang),
                            state.snapshot.revision,
                        )
                    };
                    return (description, String::new(), applied_text);
                }
                (
                    messages::application_capture_waiting_ready(lang),
                    messages::application_capture_saved_scope(
                        lang,
                        scope_label(&state.snapshot.saved, lang),
                    ),
                    String::new(),
                )
            }
            CaptureStatus::Stopped | CaptureStatus::Applied => {
                let description = if !state.selected {
                    messages::application_capture_stopped_inactive(lang)
                } else if !self.snapshot.running {
                    messages::application_capture_stopped_core(lang)
                } else {
                    messages::application_capture_waiting_ready(lang)
                };
                let status_line = messages::application_capture_saved_scope(
                    lang,
                    scope_label(&state.snapshot.saved, lang),
                );
                (description, status_line, String::new())
            }
            CaptureStatus::Protected | CaptureStatus::Unavailable => unreachable!(),
        }
    }
}
