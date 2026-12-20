//! Desktop plugin manager state, dynamic form drafts, and async installation bridge.

use super::*;
use peko_client_core::{
    import_plugins::{
        FieldType, InstalledPlugin, PluginManifest, ProfilePluginBindingView,
        install_import_plugin_from_source,
    },
    network::Route,
};
use peko_desktop_protocol::{
    ImportPluginItem, Intent, PluginFieldItem, Text as SharedString, UiData,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum ImportMode {
    #[default]
    Standard,
    Plugin,
}

pub(super) type PluginSubmissionParts = (
    String,
    Option<String>,
    BTreeMap<String, String>,
    Vec<String>,
);

#[derive(Debug, Default)]
pub(super) struct PluginFormDraft {
    pub active_plugins: Vec<InstalledPlugin>,
    pub selected_plugin_id: String,
    pub raw_input: String,
    pub initial_raw_input: String,
    pub raw_input_reset: i32,
    pub values: BTreeMap<String, String>,
    pub initial_values: BTreeMap<String, String>,
    pub saved_secret_keys: BTreeSet<String>,
    pub cleared_secrets: BTreeSet<String>,
    pub has_session: bool,
    pub reauth_message: String,
    pub reauth_mode: bool,
    pub retry_activate_after_reauth: bool,
    pub missing_plugin: bool,
    pub plugin_name_fallback: String,
    pub reset_revision: i32,
    pub error: String,
    original_raw_input: String,
    original_values: BTreeMap<String, String>,
}

impl PluginFormDraft {
    pub(super) fn selected_plugin(&self) -> Option<&InstalledPlugin> {
        if self.missing_plugin {
            return None;
        }
        self.active_plugins
            .iter()
            .find(|plugin| plugin.manifest.id == self.selected_plugin_id)
    }

    pub(super) fn plugin_display_name(&self) -> &str {
        self.selected_plugin()
            .map(|plugin| plugin.manifest.name.as_str())
            .unwrap_or_else(|| self.plugin_name_fallback.as_str())
    }

    fn sync_initial_values_from_live(&mut self, bump_reset: bool) {
        let mut next_initial = BTreeMap::new();
        if let Some(manifest) = self.selected_plugin().map(|p| &p.manifest) {
            for field in &manifest.fields {
                if field.kind != FieldType::Secret
                    && let Some(value) = self.values.get(&field.key)
                {
                    next_initial.insert(field.key.clone(), value.clone());
                }
            }
        }
        self.initial_values = next_initial;
        self.initial_raw_input = self.raw_input.clone();
        if bump_reset {
            self.reset_revision = self.reset_revision.wrapping_add(1);
            self.raw_input_reset = self.raw_input_reset.wrapping_add(1);
        }
    }

    pub(super) fn reset_for_close(&mut self) {
        let next_reset = self.reset_revision.wrapping_add(1);
        let next_input_reset = self.raw_input_reset.wrapping_add(1);
        *self = Self {
            reset_revision: next_reset,
            raw_input_reset: next_input_reset,
            ..Default::default()
        };
    }

    fn seed_defaults_for_selected(&mut self) {
        self.raw_input.clear();
        self.initial_raw_input.clear();
        self.original_raw_input.clear();
        self.saved_secret_keys.clear();
        self.cleared_secrets.clear();
        self.has_session = false;
        self.reauth_message.clear();
        self.reauth_mode = false;
        self.retry_activate_after_reauth = false;
        self.missing_plugin = false;
        self.plugin_name_fallback.clear();
        self.error.clear();

        self.values = self
            .selected_plugin()
            .map(|plugin| plugin.manifest.default_field_values())
            .unwrap_or_default();
        self.original_values = self.values.clone();
        self.sync_initial_values_from_live(true);
    }

    pub(super) fn open_for_add(
        active_plugins: Vec<InstalledPlugin>,
        preferred_id: Option<&str>,
        prev_reset: i32,
        prev_input_reset: i32,
    ) -> Self {
        let selected_plugin_id = preferred_id
            .filter(|id| {
                active_plugins
                    .iter()
                    .any(|plugin| plugin.manifest.id == *id)
            })
            .map(str::to_owned)
            .or_else(|| {
                active_plugins
                    .first()
                    .map(|plugin| plugin.manifest.id.clone())
            })
            .unwrap_or_default();
        let mut draft = Self {
            active_plugins,
            selected_plugin_id,
            reset_revision: prev_reset,
            raw_input_reset: prev_input_reset,
            ..Default::default()
        };
        draft.seed_defaults_for_selected();
        draft
    }

    pub(super) fn sync_active_plugins(&mut self, active_plugins: Vec<InstalledPlugin>) {
        let same_ids = self.active_plugins.len() == active_plugins.len()
            && self
                .active_plugins
                .iter()
                .zip(active_plugins.iter())
                .all(|(a, b)| a.digest == b.digest && a.manifest.id == b.manifest.id);
        if same_ids && !self.selected_plugin_id.is_empty() {
            return;
        }
        let preferred =
            (!self.selected_plugin_id.is_empty()).then_some(self.selected_plugin_id.clone());
        *self = Self::open_for_add(
            active_plugins,
            preferred.as_deref(),
            self.reset_revision,
            self.raw_input_reset,
        );
    }

    pub(super) fn open_for_edit(
        plugin: Option<InstalledPlugin>,
        plugin_id: &str,
        binding: Option<ProfilePluginBindingView>,
        reauth_message: Option<String>,
        retry_activate: bool,
        prev_reset: i32,
        prev_input_reset: i32,
    ) -> Self {
        let is_active = plugin.as_ref().is_some_and(InstalledPlugin::is_active);
        let fallback_name = plugin
            .as_ref()
            .map(|p| p.manifest.name.clone())
            .unwrap_or_else(|| plugin_id.to_owned());
        let active_plugins = match plugin {
            Some(plugin) if is_active => vec![plugin],
            _ => Vec::new(),
        };
        let mut draft = Self {
            active_plugins,
            selected_plugin_id: plugin_id.to_owned(),
            reauth_mode: reauth_message.is_some(),
            reauth_message: reauth_message.unwrap_or_default(),
            retry_activate_after_reauth: retry_activate,
            missing_plugin: !is_active,
            plugin_name_fallback: fallback_name,
            reset_revision: prev_reset,
            raw_input_reset: prev_input_reset,
            ..Default::default()
        };
        if let Some(binding) = binding {
            draft.apply_binding(&binding);
        } else {
            draft.values = draft
                .selected_plugin()
                .map(|plugin| plugin.manifest.default_field_values())
                .unwrap_or_default();
            draft.original_values = draft.values.clone();
            draft.sync_initial_values_from_live(true);
            draft.raw_input_reset = draft.raw_input_reset.wrapping_add(1);
        }
        draft
    }

    pub(super) fn apply_binding(&mut self, binding: &ProfilePluginBindingView) {
        self.has_session = binding.has_session;
        self.saved_secret_keys = binding.saved_secret_keys.iter().cloned().collect();
        self.cleared_secrets.clear();
        self.raw_input = binding.raw_input.clone().unwrap_or_default();
        self.initial_raw_input = self.raw_input.clone();
        self.original_raw_input = self.raw_input.clone();

        let mut merged = self
            .selected_plugin()
            .map(|plugin| plugin.manifest.default_field_values())
            .unwrap_or_default();
        for (key, value) in &binding.public_fields {
            merged.insert(key.clone(), value.clone());
        }
        self.values = merged;
        self.original_values = self.values.clone();
        self.sync_initial_values_from_live(true);
    }

    pub(super) fn select_plugin(&mut self, plugin_id: &str) {
        if self
            .active_plugins
            .iter()
            .any(|plugin| plugin.manifest.id == plugin_id)
            && self.selected_plugin_id != plugin_id
        {
            self.selected_plugin_id = plugin_id.to_owned();
            self.seed_defaults_for_selected();
        }
    }

    pub(super) fn set_raw_input(&mut self, value: String) {
        // Never touch `initial_raw_input` or `raw_input_reset` while typing to keep focus/IME intact.
        self.raw_input = value;
        self.error.clear();
    }

    pub(super) fn set_field(&mut self, key: &str, value: String) {
        let kind = self
            .selected_plugin()
            .and_then(|plugin| plugin.manifest.fields.iter().find(|f| f.key == key))
            .map(|field| field.kind.clone());
        if matches!(kind, Some(FieldType::Secret)) && !value.is_empty() {
            self.cleared_secrets.remove(key);
        }
        self.values.insert(key.to_owned(), value);
        self.error.clear();
        // Only discrete controls (select/checkbox) re-sync non-secret drafts & bump reset revision so
        // revealed/hidden inputs populate without ever disturbing text/secret input focus during typing.
        if matches!(kind, Some(FieldType::Select | FieldType::Checkbox)) {
            self.sync_initial_values_from_live(true);
        }
    }

    pub(super) fn set_clear_secret(&mut self, key: &str, clear: bool) {
        if clear {
            self.cleared_secrets.insert(key.to_owned());
            self.values.remove(key);
        } else {
            self.cleared_secrets.remove(key);
        }
        self.error.clear();
        self.sync_initial_values_from_live(true);
    }

    pub(super) fn dirty(&self) -> bool {
        self.raw_input != self.original_raw_input
            || self.values != self.original_values
            || !self.cleared_secrets.is_empty()
    }

    pub(super) fn effective_saved_secrets(&self, edit_mode: bool) -> BTreeSet<String> {
        if !edit_mode {
            return BTreeSet::new();
        }
        self.saved_secret_keys
            .difference(&self.cleared_secrets)
            .cloned()
            .collect()
    }

    pub(super) fn can_submit(&self, edit_mode: bool, profile_name: &str) -> bool {
        if edit_mode {
            if profile_name.trim().is_empty() {
                return false;
            }
            if self.missing_plugin {
                return true;
            }
        }
        let Some(plugin) = self.selected_plugin() else {
            return false;
        };
        let manifest = &plugin.manifest;
        let filtered = manifest.filter_visible_fields(&self.values);
        let raw_visible = manifest.raw_input_visible(&self.values);
        let raw = if raw_visible && !self.raw_input.trim().is_empty() {
            Some(self.raw_input.trim())
        } else {
            None
        };
        let saved = self.effective_saved_secrets(edit_mode);
        manifest.validate_submission(raw, &filtered, &saved).is_ok()
    }

    pub(super) fn submission(&self, edit_mode: bool) -> Result<PluginSubmissionParts, String> {
        let plugin = self
            .selected_plugin()
            .ok_or_else(|| "请选择有效的导入插件".to_owned())?;
        let manifest = &plugin.manifest;
        let filtered = manifest.filter_visible_fields(&self.values);
        let raw_visible = manifest.raw_input_visible(&self.values);
        let raw_opt = if raw_visible && !self.raw_input.trim().is_empty() {
            Some(self.raw_input.trim().to_owned())
        } else if edit_mode {
            // Send explicit empty string in edit mode so hidden or cleared raw_input is cleared on save.
            Some(String::new())
        } else {
            None
        };
        let saved = self.effective_saved_secrets(edit_mode);
        manifest
            .validate_submission(
                raw_opt.as_deref().filter(|s| !s.trim().is_empty()),
                &filtered,
                &saved,
            )
            .map_err(|err| format!("{err:#}"))?;
        let cleared: Vec<String> = self.cleared_secrets.iter().cloned().collect();
        Ok((plugin.manifest.id.clone(), raw_opt, filtered, cleared))
    }

    pub(super) fn present(&self, data: &UiData, edit_mode: bool) {
        let ids: Vec<SharedString> = self
            .active_plugins
            .iter()
            .map(|plugin| SharedString::from(plugin.manifest.id.as_str()))
            .collect();
        let options: Vec<SharedString> = self
            .active_plugins
            .iter()
            .map(|plugin| SharedString::from(plugin.manifest.name.as_str()))
            .collect();
        data.set_import_plugin_ids(presentation::model(data.get_import_plugin_ids(), ids));
        data.set_import_plugin_options(presentation::model(
            data.get_import_plugin_options(),
            options,
        ));
        data.set_import_plugin_selected_id(self.selected_plugin_id.as_str().into());

        if let Some(plugin) = self.selected_plugin() {
            let manifest = &plugin.manifest;
            data.set_import_plugin_selected_label(manifest.name.as_str().into());
            data.set_import_plugin_selected_summary(manifest.description.as_str().into());
            data.set_import_plugin_selected_before_activate(manifest.lifecycle.before_activate);

            let raw_visible = manifest.raw_input_visible(&self.values);
            data.set_import_plugin_show_input(raw_visible);
            if let Some(input) = &manifest.input {
                data.set_import_plugin_input_label(input.label.as_str().into());
                data.set_import_plugin_input_placeholder(input.placeholder.as_str().into());
                data.set_import_plugin_input_description(input.description.as_str().into());
                data.set_import_plugin_input_required(input.required);
            } else {
                data.set_import_plugin_input_label(String::new().into());
                data.set_import_plugin_input_placeholder(String::new().into());
                data.set_import_plugin_input_description(String::new().into());
                data.set_import_plugin_input_required(false);
            }
            data.set_import_plugin_input_initial(self.initial_raw_input.as_str().into());
            data.set_import_plugin_input_reset(self.raw_input_reset);

            let field_items = build_field_items(manifest, self, edit_mode);
            data.set_import_plugin_fields(presentation::model(
                data.get_import_plugin_fields(),
                field_items,
            ));
            data.set_import_plugin_has_advanced(manifest.has_visible_advanced_fields(&self.values));
            data.set_import_plugin_expand_advanced(manifest.should_expand_advanced(&self.values));
        } else {
            data.set_import_plugin_selected_label(String::new().into());
            data.set_import_plugin_selected_summary(String::new().into());
            data.set_import_plugin_selected_before_activate(false);
            data.set_import_plugin_show_input(false);
            data.set_import_plugin_input_label(String::new().into());
            data.set_import_plugin_input_placeholder(String::new().into());
            data.set_import_plugin_input_description(String::new().into());
            data.set_import_plugin_input_required(false);
            data.set_import_plugin_input_initial(String::new().into());
            data.set_import_plugin_input_reset(self.raw_input_reset);
            data.set_import_plugin_fields(presentation::model(
                data.get_import_plugin_fields(),
                Vec::new(),
            ));
            data.set_import_plugin_has_advanced(false);
            data.set_import_plugin_expand_advanced(false);
        }
    }
}

fn build_field_items(
    manifest: &PluginManifest,
    draft: &PluginFormDraft,
    edit_mode: bool,
) -> Vec<PluginFieldItem> {
    manifest
        .fields
        .iter()
        .map(|field| {
            let visible = manifest.is_field_visible(field, &draft.values);
            let kind = match field.kind {
                FieldType::Text => "text",
                FieldType::Secret => "secret",
                FieldType::Checkbox => "checkbox",
                FieldType::Select => "select",
            };
            // Secrets are write-only in IPC frames; `initial_value` stays permanently empty.
            let initial_value = if field.kind == FieldType::Secret {
                SharedString::default()
            } else {
                draft
                    .initial_values
                    .get(&field.key)
                    .map(|v| SharedString::from(v.as_str()))
                    .unwrap_or_default()
            };
            let checked = field.kind == FieldType::Checkbox
                && draft.values.get(&field.key).is_some_and(|v| v == "true");
            let selected_value = if field.kind == FieldType::Select {
                draft.values.get(&field.key).cloned().unwrap_or_default()
            } else {
                String::new()
            };
            let selected_label = if field.kind == FieldType::Select {
                field
                    .options
                    .iter()
                    .find(|opt| opt.value == selected_value)
                    .map(|opt| opt.label.clone())
                    .unwrap_or_else(|| selected_value.clone())
            } else {
                String::new()
            };
            let option_values: Vec<SharedString> = field
                .options
                .iter()
                .map(|opt| SharedString::from(opt.value.as_str()))
                .collect();
            let option_labels: Vec<SharedString> = field
                .options
                .iter()
                .map(|opt| SharedString::from(opt.label.as_str()))
                .collect();
            PluginFieldItem {
                key: field.key.as_str().into(),
                label: field.label.as_str().into(),
                kind: kind.into(),
                required: field.required,
                placeholder: field.placeholder.as_str().into(),
                description: field.description.as_str().into(),
                advanced: field.advanced,
                visible,
                initial_value,
                checked,
                selected_value: selected_value.into(),
                selected_label: selected_label.into(),
                option_values: option_values.into(),
                option_labels: option_labels.into(),
                has_saved_secret: edit_mode && draft.saved_secret_keys.contains(&field.key),
                clear_secret: edit_mode && draft.cleared_secrets.contains(&field.key),
                reset_revision: draft.reset_revision,
            }
        })
        .collect()
}

#[derive(Debug, Default)]
pub(super) struct ImportPluginManager {
    pub source: String,
    pub items: Vec<InstalledPlugin>,
    pub busy: bool,
    pub error: String,
}

impl App {
    pub(super) fn plugin_store(&self) -> Result<Store, String> {
        if let Some(engine) = &self.engine
            && let Ok(guard) = engine.try_lock()
        {
            return Ok(guard.store.clone());
        }
        Store::default_root()
            .map(|root| Store { root })
            .map_err(|err| format!("{err:#}"))
    }

    pub(super) fn load_active_import_plugins(&self) -> Vec<InstalledPlugin> {
        self.plugin_store()
            .and_then(|store| {
                store
                    .list_import_plugins()
                    .map_err(|err| format!("{err:#}"))
            })
            .map(|items| {
                items
                    .into_iter()
                    .filter(InstalledPlugin::is_active)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn open_import_with_plugin(&mut self, plugin_id: Option<&str>) {
        self.import_plugins = None;
        self.profile_editor = None;
        self.reset_edit_age_key();
        self.import_open = true;
        self.import_mode = ImportMode::Plugin;
        let active = self.load_active_import_plugins();
        self.import_plugin_form = PluginFormDraft::open_for_add(
            active,
            plugin_id,
            self.import_plugin_form.reset_revision,
            self.import_plugin_form.raw_input_reset,
        );
    }

    pub(super) fn open_plugin_profile_editor(
        &mut self,
        profile: &Profile,
        reauth_message: Option<String>,
        retry_activate: bool,
    ) -> Task<Message> {
        let plugin_id = profile.plugin_id().unwrap_or_default().to_owned();
        let store = self.plugin_store().ok();
        let plugin = store
            .as_ref()
            .and_then(|s| s.load_import_plugin(&plugin_id).ok());
        let local_binding = if !self.backend_remote {
            store
                .as_ref()
                .and_then(|s| s.load_profile_plugin_binding(&profile.id).ok().flatten())
                .map(|b| b.redacted_view())
        } else {
            None
        };
        let (prev_reset, prev_input_reset) = self
            .profile_editor
            .as_ref()
            .and_then(|e| e.plugin_form.as_ref())
            .map_or((0, 0), |f| (f.reset_revision, f.raw_input_reset));
        let form = PluginFormDraft::open_for_edit(
            plugin,
            &plugin_id,
            local_binding,
            reauth_message,
            retry_activate,
            prev_reset,
            prev_input_reset,
        );
        self.profile_editor = Some(desktop_view::ProfileEditor {
            id: profile.id.clone(),
            name: profile.name.clone(),
            source: profile.source.clone(),
            age_key: String::new(),
            clear_age_key: false,
            original: (profile.name.clone(), profile.source.clone()),
            error: String::new(),
            plugin_id: Some(plugin_id),
            plugin_form: Some(form),
        });
        self.reset_edit_age_key();
        if self.backend_remote
            && let Some(engine) = self.engine.clone()
        {
            let profile_id = profile.id.clone();
            return Task::batch([
                desktop_runtime::widget::operation::focus("profile-edit-name"),
                Task::perform(
                    async move {
                        let engine = engine.lock().await;
                        engine
                            .profile_plugin_binding_view(&profile_id)
                            .await
                            .map_err(|err| format!("{err:#}"))
                    },
                    {
                        let profile_id = profile.id.clone();
                        move |result| Message::ProfilePluginBindingLoaded(profile_id, result)
                    },
                ),
            ]);
        }
        desktop_runtime::widget::operation::focus("profile-edit-name")
    }

    pub(super) fn open_plugin_reauth_editor(&mut self, profile_id: &str) -> Task<Message> {
        let Some(profile) = self
            .profiles
            .iter()
            .find(|p| p.id == profile_id && !p.is_default() && p.is_plugin())
            .cloned()
        else {
            return Task::none();
        };
        let notice_text = self.display_notice().into_owned();
        let message = if notice_text.trim().is_empty() {
            self.presentation_language
                .text(
                    "插件凭据或会话已失效，请更新认证信息并重新认证。",
                    "Plugin credentials or session expired. Update and re-authenticate.",
                )
                .to_owned()
        } else {
            notice_text
        };
        self.dismiss_notice();
        self.open_plugin_profile_editor(&profile, Some(message), true)
    }

    pub(super) fn save_plugin_profile_edit(
        &mut self,
        refresh: bool,
        reauth: bool,
    ) -> Task<Message> {
        if self.profile_busy() || self.exiting || self.picking_file {
            return Task::none();
        }
        let Some(editor) = &mut self.profile_editor else {
            return Task::none();
        };
        let trimmed_name = editor.name.trim().to_owned();
        if trimmed_name.is_empty() {
            editor.error =
                messages::subscription_name_and_source_required(self.presentation_language).into();
            return Task::none();
        }
        if editor
            .plugin_form
            .as_ref()
            .is_some_and(|f| f.missing_plugin)
        {
            let action = Action::EditProfile(
                editor.id.clone(),
                trimmed_name,
                editor.source.trim().to_owned(),
                peko_client_core::subscription::AgeKeyUpdate::Keep,
            );
            return self.dispatch(action);
        }
        let Some(form) = &editor.plugin_form else {
            return Task::none();
        };
        let (_, raw_input, fields, cleared_secrets) = match form.submission(true) {
            Ok(parts) => parts,
            Err(error) => {
                editor.error = error;
                return Task::none();
            }
        };
        let retry_activate = form.retry_activate_after_reauth && reauth;
        let request = peko::engine::EditProfilePluginRequest {
            id: editor.id.clone(),
            name: trimmed_name,
            raw_input,
            fields,
            cleared_secrets,
            clear_session: false,
            refresh,
            reauth,
        };
        editor.error.clear();
        self.dispatch_subscription(Action::EditProfilePlugin {
            request,
            retry_activate,
        })
    }

    pub(super) fn submit_plugin_import(&mut self) -> Task<Message> {
        if self.subscription_busy || self.exiting {
            return Task::none();
        }
        let (plugin_id, raw_input, fields, _) = match self.import_plugin_form.submission(false) {
            Ok(parts) => parts,
            Err(error) => {
                self.import_plugin_form.error = error;
                return Task::none();
            }
        };
        self.import_plugin_form.error.clear();
        let name = self.profile_name.trim().to_owned();
        self.dispatch_subscription(Action::ImportWithPlugin {
            plugin_id,
            name,
            raw_input,
            fields,
        })
    }

    pub(super) fn plugin_form_intent(&mut self, intent: Intent, a: &str, b: &str) -> Task<Message> {
        match intent {
            Intent::ImportMode => {
                if !self.import_open || self.subscription_busy || self.exiting {
                    return Task::none();
                }
                if a == "plugin" {
                    self.import_mode = ImportMode::Plugin;
                    let active = self.load_active_import_plugins();
                    self.import_plugin_form.sync_active_plugins(active);
                } else {
                    self.import_mode = ImportMode::Standard;
                }
                self.import_plugin_form.error.clear();
                Task::none()
            }
            Intent::ImportPluginSelect => {
                if self.import_open
                    && self.import_mode == ImportMode::Plugin
                    && !self.subscription_busy
                {
                    self.import_plugin_form.select_plugin(a);
                }
                Task::none()
            }
            Intent::ImportPluginInput => {
                if let Some(editor) = &mut self.profile_editor
                    && let Some(form) = &mut editor.plugin_form
                {
                    form.set_raw_input(a.to_owned());
                    editor.error.clear();
                } else if self.import_open && self.import_mode == ImportMode::Plugin {
                    self.import_plugin_form.set_raw_input(a.to_owned());
                }
                Task::none()
            }
            Intent::ImportPluginField => {
                if let Some(editor) = &mut self.profile_editor
                    && let Some(form) = &mut editor.plugin_form
                {
                    form.set_field(a, b.to_owned());
                    editor.error.clear();
                } else if self.import_open && self.import_mode == ImportMode::Plugin {
                    self.import_plugin_form.set_field(a, b.to_owned());
                }
                Task::none()
            }
            Intent::ImportPluginClearSecret => {
                let clear = b == "true";
                if let Some(editor) = &mut self.profile_editor
                    && let Some(form) = &mut editor.plugin_form
                {
                    form.set_clear_secret(a, clear);
                    editor.error.clear();
                }
                Task::none()
            }
            Intent::ImportPluginReauth => {
                if b == "open" {
                    return self.open_plugin_reauth_editor(a);
                }
                match a {
                    "save-only" => self.save_plugin_profile_edit(false, false),
                    "save-and-refresh" => self.save_plugin_profile_edit(true, false),
                    _ => Task::none(),
                }
            }
            _ => Task::none(),
        }
    }

    pub(super) fn open_import_plugins(&mut self) -> Task<Message> {
        self.import_open = false;
        self.reset_edit_age_key();
        self.profile_editor = None;
        self.import_plugins = None;
        self.page = Page::Plugins;
        self.plugins.filter = "import_plugin".to_owned();
        self.plugins.tab = if self.plugins.items.iter().any(|item| {
            item.installed && item.kind == peko_client_core::plugins::PluginKind::ImportPlugin
        }) {
            "installed"
        } else {
            "store"
        }
        .to_owned();
        self.reload_managed_plugins()
    }

    pub(super) fn handle_import_plugin_action(
        &mut self,
        action: &str,
        value: &str,
    ) -> Task<Message> {
        match action {
            "use" => {
                let can_use = self.import_plugins.as_ref().is_some_and(|manager| {
                    !manager.busy
                        && manager
                            .items
                            .iter()
                            .any(|item| item.manifest.id == value && item.is_active())
                });
                if can_use {
                    self.open_import_with_plugin(Some(value));
                }
                Task::none()
            }
            "source" => {
                if let Some(manager) = self.import_plugins.as_mut() {
                    manager.source = value.to_owned();
                    manager.error.clear();
                }
                Task::none()
            }
            "install" => {
                let source = match self.import_plugins.as_mut() {
                    Some(manager) if !manager.busy => {
                        let source = manager.source.trim().to_owned();
                        if source.is_empty() {
                            manager.error = self
                                .presentation_language
                                .text(
                                    "请输入 GitHub 仓库（如 ive4/Clash-Plugins）或本地目录",
                                    "Enter a GitHub repo (e.g. ive4/Clash-Plugins) or local folder",
                                )
                                .to_owned();
                            return Task::none();
                        }
                        manager.busy = true;
                        manager.error.clear();
                        source
                    }
                    _ => return Task::none(),
                };

                let engine = self.engine.clone();
                let mixed_port = self.snapshot.running.then_some(self.settings.mixed_port);
                Task::perform(
                    async move {
                        let store = match engine {
                            Some(engine) => engine.lock().await.store.clone(),
                            None => Store {
                                root: Store::default_root().map_err(|err| format!("{err:#}"))?,
                            },
                        };
                        let mut routes = Vec::new();
                        if let Some(port) = mixed_port {
                            routes.push(Route {
                                label: "当前代理",
                                proxy: Some(format!("http://127.0.0.1:{port}")),
                            });
                        }
                        routes.push(Route {
                            label: "直连",
                            proxy: None,
                        });
                        let installed = install_import_plugin_from_source(&store, &source, &routes)
                            .await
                            .map_err(|err| format!("{err:#}"))?;
                        let enabled = store
                            .set_import_plugin_enabled(&installed.manifest.id, true)
                            .map_err(|err| format!("{err:#}"))?;
                        Ok(enabled)
                    },
                    Message::ImportPluginInstalled,
                )
            }
            "toggle" => {
                let Some(manager) = self.import_plugins.as_mut() else {
                    return Task::none();
                };
                if manager.busy {
                    return Task::none();
                }
                let next_enabled = manager
                    .items
                    .iter()
                    .find(|item| item.manifest.id == value)
                    .map(|item| !item.is_active())
                    .unwrap_or(true);
                match self.plugin_store().and_then(|store| {
                    let updated = store
                        .set_import_plugin_enabled(value, next_enabled)
                        .map_err(|err| format!("{err:#}"))?;
                    let items = store
                        .list_import_plugins()
                        .map_err(|err| format!("{err:#}"))?;
                    Ok((updated, items))
                }) {
                    Ok((updated, items)) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.items = items;
                            manager.error.clear();
                        }
                        self.plugins.loaded = false;
                        let msg = if updated.is_active() {
                            format!("已启用插件：{}", updated.manifest.name)
                        } else {
                            format!("已禁用插件：{}", updated.manifest.name)
                        };
                        self.show_notice(msg, false);
                    }
                    Err(err) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.error = err;
                        }
                    }
                }
                Task::none()
            }
            "remove" => {
                let Some(manager) = self.import_plugins.as_mut() else {
                    return Task::none();
                };
                if manager.busy {
                    return Task::none();
                }
                let removed_name = manager
                    .items
                    .iter()
                    .find(|item| item.manifest.id == value)
                    .map(|item| item.manifest.name.clone())
                    .unwrap_or_else(|| value.to_owned());
                match self.plugin_store().and_then(|store| {
                    store
                        .remove_import_plugin(value)
                        .map_err(|err| format!("{err:#}"))?;
                    store
                        .list_import_plugins()
                        .map_err(|err| format!("{err:#}"))
                }) {
                    Ok(items) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.items = items;
                            manager.error.clear();
                        }
                        self.plugins.loaded = false;
                        self.show_notice(format!("已删除插件：{removed_name}"), false);
                    }
                    Err(err) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.error = err;
                        }
                    }
                }
                Task::none()
            }
            _ => Task::none(),
        }
    }

    pub(super) fn finish_import_plugin_install(&mut self, result: Result<InstalledPlugin, String>) {
        match result {
            Ok(installed) => {
                let items = self
                    .plugin_store()
                    .and_then(|store| {
                        store
                            .list_import_plugins()
                            .map_err(|err| format!("{err:#}"))
                    })
                    .unwrap_or_default();
                if let Some(manager) = self.import_plugins.as_mut() {
                    manager.busy = false;
                    manager.source.clear();
                    manager.error.clear();
                    manager.items = items;
                }
                self.plugins.loaded = false;
                self.show_notice(
                    format!("已安装并启用插件：{}", installed.manifest.name),
                    false,
                );
            }
            Err(err) => {
                if let Some(manager) = self.import_plugins.as_mut() {
                    manager.busy = false;
                    manager.error = err;
                }
            }
        }
    }

    pub(super) fn present_import_plugins(&self, data: &UiData, language: Language) {
        let Some(manager) = &self.import_plugins else {
            return;
        };
        data.set_modal_title(language.text("插件管理", "Plugin Manager").into());
        data.set_modal_error(manager.error.as_str().into());
        data.set_import_plugin_source(manager.source.as_str().into());
        data.set_import_plugin_busy(manager.busy);
        let rows: Vec<ImportPluginItem> = manager
            .items
            .iter()
            .map(|plugin| {
                let mut parts = vec![plugin.manifest.id.clone()];
                if !plugin.manifest.matcher.schemes.is_empty() {
                    let schemes = plugin
                        .manifest
                        .matcher
                        .schemes
                        .iter()
                        .map(|s| format!("{s}://"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(schemes);
                }
                if !plugin.manifest.permissions.network.allowed_hosts.is_empty() {
                    parts.push(plugin.manifest.permissions.network.allowed_hosts.join(", "));
                }
                let status_label = if plugin.is_active() {
                    language.text("已启用", "Enabled")
                } else if plugin.approved {
                    language.text("已禁用", "Disabled")
                } else {
                    language.text("待启用", "Pending")
                };
                ImportPluginItem {
                    id: plugin.manifest.id.as_str().into(),
                    name: plugin.manifest.name.as_str().into(),
                    version: plugin.manifest.version.as_str().into(),
                    description: plugin.manifest.description.as_str().into(),
                    detail: parts.join(" · ").into(),
                    active: plugin.is_active(),
                    before_activate: plugin.manifest.lifecycle.before_activate,
                    status_label: status_label.into(),
                }
            })
            .collect();
        data.set_import_plugins(presentation::model(data.get_import_plugins(), rows));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_core::import_plugins::ProfilePluginBinding;
    use peko_desktop_protocol::{UiData, models::ViewModels};
    use serde_json::json;

    fn test_app_with_plugin() -> (tempfile::TempDir, App) {
        let root = tempfile::tempdir().unwrap();
        let resources = root.path().join("resources");
        std::fs::create_dir(&resources).unwrap();
        std::fs::write(
            resources.join(if cfg!(windows) { "meow.exe" } else { "meow" }),
            b"fixture",
        )
        .unwrap();
        std::fs::write(
            resources.join("default.yaml"),
            b"proxies: []\nrules: [MATCH,DIRECT]\n",
        )
        .unwrap();
        let files = peko::assets::GEO_FILES
            .iter()
            .map(|name| {
                let path = resources.join(name);
                std::fs::write(&path, b"fixture").unwrap();
                let (sha256, size) = peko::assets::hash_file(&path).unwrap();
                peko::assets::GeoFile {
                    name: (*name).into(),
                    source: String::new(),
                    sha256,
                    size,
                }
            })
            .collect();
        let manifest = peko::assets::GeoManifest {
            version: "fixture".into(),
            updated: 0,
            installed_at: None,
            source: Default::default(),
            files,
        };
        std::fs::write(
            resources.join(peko::assets::MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let store = Store::at(root.path().join("data")).unwrap();

        let src = root.path().join("nextin-fixture");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "ive4.nextin",
                "name": "Nextin",
                "version": "0.2.0",
                "description": "Test v2 plugin",
                "lifecycle": { "before_activate": true },
                "input": {
                    "enabled": true,
                    "label": "Nextin Link",
                    "placeholder": "nextin://...",
                    "required": true,
                    "visible_when": { "field": "import_mode", "equals": "nextin_link" }
                },
                "fields": [
                    {
                        "key": "import_mode",
                        "label": "Import Mode",
                        "type": "select",
                        "required": true,
                        "default": "panel_login",
                        "options": [
                            { "value": "panel_login", "label": "Panel Login" },
                            { "value": "panel_token", "label": "Auth Token" },
                            { "value": "nextin_link", "label": "Nextin Link" },
                            { "value": "mihomo_url", "label": "Mihomo URL" }
                        ]
                    },
                    {
                        "key": "panel_url",
                        "label": "Panel URL",
                        "type": "text",
                        "required": true,
                        "visible_when": { "field": "import_mode", "in": ["panel_login", "panel_token"] }
                    },
                    {
                        "key": "email",
                        "label": "Email",
                        "type": "text",
                        "required": true,
                        "visible_when": { "field": "import_mode", "equals": "panel_login" }
                    },
                    {
                        "key": "password",
                        "label": "Password",
                        "type": "secret",
                        "required": true,
                        "visible_when": { "field": "import_mode", "equals": "panel_login" }
                    },
                    {
                        "key": "auth_data",
                        "label": "Auth Token",
                        "type": "secret",
                        "required": true,
                        "visible_when": { "field": "import_mode", "equals": "panel_token" }
                    },
                    {
                        "key": "mihomo_url",
                        "label": "Mihomo URL",
                        "type": "text",
                        "required": false,
                        "advanced": true,
                        "visible_when": { "field": "import_mode", "in": ["panel_login", "mihomo_url"] }
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            src.join("entry.js"),
            "function resolve(ctx) { return { action: 'result', yaml: 'proxies: []\\nrules: [MATCH,DIRECT]\\n' }; }\n",
        )
        .unwrap();
        store.install_import_plugin(&src).unwrap();
        store
            .set_import_plugin_enabled("ive4.nextin", true)
            .unwrap();

        let engine = Engine::with_resources(store, resources).unwrap();
        let app = App::initial_state(Ok(engine), None);
        (root, app)
    }

    #[test]
    fn plugin_mode_switch_renders_fields_and_auto_expands_advanced() {
        let (_root, mut app) = test_app_with_plugin();
        let data = UiData::default();
        let mut models = ViewModels::default();
        models.attach(&data);

        let _ = app.intent(Intent::AddProfile, "", "");
        let _ = app.intent(Intent::ImportMode, "plugin", "");
        app.present(&data, &mut models);

        assert_eq!(data.get_import_mode(), "plugin");
        assert_eq!(data.get_import_plugin_selected_id(), "ive4.nextin");
        assert!(!data.get_import_plugin_show_input());
        assert!(!data.get_import_plugin_expand_advanced());
        assert!(!data.get_modal_can_accept());

        // Switching to mihomo_url exposes only an advanced field -> auto-expand advanced.
        let _ = app.intent(Intent::ImportPluginField, "import_mode", "mihomo_url");
        app.present(&data, &mut models);
        assert!(data.get_import_plugin_has_advanced());
        assert!(data.get_import_plugin_expand_advanced());

        // Switching to nextin_link reveals raw_input.
        let _ = app.intent(Intent::ImportPluginField, "import_mode", "nextin_link");
        app.present(&data, &mut models);
        assert!(data.get_import_plugin_show_input());
        assert!(data.get_import_plugin_input_required());
        let _ = app.intent(Intent::ImportPluginInput, "nextin://abc", "");
        app.present(&data, &mut models);
        assert!(data.get_modal_can_accept());
    }

    #[test]
    fn typing_plugin_fields_never_churns_reset_revision_or_leaks_secrets() {
        let (_root, mut app) = test_app_with_plugin();
        let data = UiData::default();
        let mut models = ViewModels::default();
        models.attach(&data);

        let _ = app.intent(Intent::AddProfile, "", "");
        let _ = app.intent(Intent::ImportMode, "plugin", "");
        app.present(&data, &mut models);

        let initial_rev = data
            .get_import_plugin_fields()
            .row_data(1)
            .unwrap()
            .reset_revision;
        let _ = app.intent(
            Intent::ImportPluginField,
            "panel_url",
            "https://panel.example",
        );
        let _ = app.intent(Intent::ImportPluginField, "email", "user@example.com");
        let _ = app.intent(Intent::ImportPluginField, "password", "super-secret-value");
        app.present(&data, &mut models);

        assert!(data.get_modal_can_accept());
        let fields = data.get_import_plugin_fields();
        let panel_row = fields.row_data(1).unwrap();
        let password_row = fields.row_data(3).unwrap();
        assert_eq!(panel_row.reset_revision, initial_rev);
        assert_eq!(panel_row.initial_value, "");
        assert_eq!(password_row.reset_revision, initial_rev);
        assert_eq!(password_row.initial_value, "");

        let serialized = serde_json::to_string(&data.snapshot()).unwrap();
        assert!(!serialized.contains("super-secret-value"));
    }

    #[test]
    fn plugin_manager_use_opens_add_dialog_with_plugin_preselected() {
        let (_root, mut app) = test_app_with_plugin();
        let store = app.plugin_store().unwrap();
        app.plugins.items = store
            .list_managed_plugins_with_store(app.presentation_language)
            .unwrap();
        app.plugins.loaded = true;

        let _ = app.intent(Intent::ImportPluginOpen, "", "");
        assert!(app.import_plugins.is_none());
        assert_eq!(app.page, Page::Plugins);
        assert_eq!(app.plugins.filter, "import_plugin");
        assert_eq!(app.plugins.tab, "installed");

        let _ = app.intent(Intent::PluginAction, "use", "ive4.nextin");
        assert_eq!(app.page, Page::Profiles);
        assert!(app.import_open);
        assert_eq!(app.import_mode, ImportMode::Plugin);
        assert_eq!(app.import_plugin_form.selected_plugin_id, "ive4.nextin");
    }

    #[test]
    fn edit_plugin_profile_echoes_public_fields_and_clears_secrets_without_leaks() {
        let (_root, mut app) = test_app_with_plugin();
        let data = UiData::default();
        let mut models = ViewModels::default();
        models.attach(&data);

        let profile_id = "sub-nextin-1".to_owned();
        app.profiles.push(Profile {
            id: profile_id.clone(),
            name: "My Nextin".into(),
            source: "plugin://ive4.nextin".into(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        });
        let store = app.plugin_store().unwrap();
        store
            .save_profile_plugin_binding(
                &profile_id,
                &ProfilePluginBinding {
                    plugin_id: "ive4.nextin".into(),
                    raw_input: None,
                    public_fields: BTreeMap::from([
                        ("import_mode".into(), "panel_login".into()),
                        ("panel_url".into(), "https://panel.example".into()),
                        ("email".into(), "user@example.com".into()),
                    ]),
                    secret_fields: BTreeMap::from([("password".into(), "saved-secret-pw".into())]),
                    session: Some(json!({ "token": "session-xyz" })),
                },
            )
            .unwrap();

        let _ = app.intent(Intent::EditProfile, &profile_id, "");
        app.present(&data, &mut models);

        assert_eq!(data.get_modal(), 2);
        assert!(data.get_edit_is_plugin());
        assert!(data.get_edit_plugin_has_session());
        assert!(data.get_modal_can_accept());

        let fields = data.get_import_plugin_fields();
        let panel_row = fields.row_data(1).unwrap();
        let password_row = fields.row_data(3).unwrap();
        assert_eq!(panel_row.initial_value, "https://panel.example");
        assert!(password_row.has_saved_secret);
        assert!(!password_row.clear_secret);
        assert_eq!(password_row.initial_value, "");

        let serialized = serde_json::to_string(&data.snapshot()).unwrap();
        assert!(!serialized.contains("saved-secret-pw"));
        assert!(!serialized.contains("session-xyz"));

        // Clearing required saved secret blocks submission until replacement is provided.
        let _ = app.intent(Intent::ImportPluginClearSecret, "password", "true");
        app.present(&data, &mut models);
        assert!(!data.get_modal_can_accept());
        assert!(
            data.get_import_plugin_fields()
                .row_data(3)
                .unwrap()
                .clear_secret
        );

        let _ = app.intent(Intent::ImportPluginField, "password", "new-secret-pw");
        app.present(&data, &mut models);
        assert!(data.get_modal_can_accept());
    }

    #[test]
    fn reauth_notice_opens_plugin_edit_in_reauth_mode() {
        let (_root, mut app) = test_app_with_plugin();
        let data = UiData::default();
        let mut models = ViewModels::default();
        models.attach(&data);

        let profile_id = "sub-nextin-reauth".to_owned();
        app.profiles.push(Profile {
            id: profile_id.clone(),
            name: "Nextin Reauth".into(),
            source: "plugin://ive4.nextin".into(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        });
        let store = app.plugin_store().unwrap();
        store
            .save_profile_plugin_binding(
                &profile_id,
                &ProfilePluginBinding {
                    plugin_id: "ive4.nextin".into(),
                    raw_input: None,
                    public_fields: BTreeMap::from([
                        ("import_mode".into(), "panel_token".into()),
                        ("panel_url".into(), "https://panel.example".into()),
                    ]),
                    secret_fields: BTreeMap::from([("auth_data".into(), "old-token".into())]),
                    session: None,
                },
            )
            .unwrap();

        let _ = app.update(Message::Finished(Box::new(Reply {
            view_revision: 1,
            request_diagnostics_enabled: false,
            request_diagnostics_unconfirmed: false,
            remote: false,
            profile_edit: false,
            profile_import: false,
            profile_updated: false,
            selected_node: None,
            scope: Scope::Other,
            recovery_failed: false,
            start_requested: false,
            stop_requested: false,
            settings: app.settings.clone(),
            profiles: None,
            snapshot: None,
            rule_document: None,
            rule_library: None,
            application_capture: None,
            rules_applied: false,
            notice: Err("订阅需要重新认证：登录会话已过期".into()),
            running: false,
            geo_status: String::new(),
            autostart: false,
            protection_changed: false,
            tray_nodes: None,
            reauth_profile: Some(profile_id.clone()),
        })));

        app.present(&data, &mut models);
        assert_eq!(
            data.get_notice_reauth_profile().as_str(),
            profile_id.as_str()
        );

        let _ = app.intent(Intent::ImportPluginReauth, &profile_id, "open");
        app.present(&data, &mut models);
        assert_eq!(data.get_modal(), 2);
        assert!(data.get_edit_is_plugin());
        assert!(data.get_edit_plugin_reauth_mode());
        assert!(
            data.get_edit_plugin_reauth_message()
                .contains("登录会话已过期")
        );
        assert!(
            app.profile_editor
                .as_ref()
                .unwrap()
                .plugin_form
                .as_ref()
                .unwrap()
                .retry_activate_after_reauth
        );
    }
}
