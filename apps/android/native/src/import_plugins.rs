//! Android native host state for import plugins, conditional forms, and re-authentication retries.

use peko_mobile_runtime::Session;
use peko_mobile_runtime::core::{
    self,
    config::{Language, Store},
    import_plugins::{FieldType, InstalledPlugin, ProfilePluginBindingView},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MobileImportMode {
    #[default]
    Standard,
    Plugin,
}

impl MobileImportMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Plugin => "plugin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReauthRetryAction {
    Activate(String),
    Connect,
    RestartCore,
}

pub(crate) type MobilePluginSubmissionParts = (
    String,
    Option<String>,
    BTreeMap<String, String>,
    Vec<String>,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MobileImportPluginRow {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub before_activate: bool,
    pub source: String,
    pub error: String,
    pub invalid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MobilePluginFieldRow {
    pub key: String,
    pub label: String,
    pub kind: String,
    pub required: bool,
    pub placeholder: String,
    pub description: String,
    pub advanced: bool,
    pub visible: bool,
    pub initial_value: String,
    pub checked: bool,
    pub selected_value: String,
    pub selected_label: String,
    pub option_values: Vec<String>,
    pub option_labels: Vec<String>,
    pub has_saved_secret: bool,
    pub clear_secret: bool,
    pub reset_revision: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingEditorOpen {
    pub selected_id: String,
    pub profile_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PluginManagerProjection {
    pub plugins: Vec<MobileImportPluginRow>,
    pub busy: bool,
    pub error: String,
    pub install_reset: i32,
    pub import_mode: &'static str,
    pub options: Vec<String>,
    pub ids: Vec<String>,
    pub selected_id: String,
    pub selected_label: String,
    pub selected_summary: String,
    pub selected_before_activate: bool,
    pub show_input: bool,
    pub input_required: bool,
    pub input_label: String,
    pub input_placeholder: String,
    pub input_description: String,
    pub input_initial: String,
    pub input_reset: i32,
    pub fields: Vec<MobilePluginFieldRow>,
    pub has_advanced: bool,
    pub expand_advanced: bool,
    pub can_submit: bool,
    pub edit_is_plugin: bool,
    pub edit_plugin_name: String,
    pub edit_plugin_missing: bool,
    pub edit_plugin_has_session: bool,
    pub edit_plugin_reauth_mode: bool,
    pub edit_plugin_reauth_message: String,
    pub editing: bool,
    pub pending_editor: Option<PendingEditorOpen>,
}

#[derive(Debug, Default)]
pub(crate) struct MobilePluginFormDraft {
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
    pub retry_action: Option<ReauthRetryAction>,
    pub missing_plugin: bool,
    pub plugin_name_fallback: String,
    pub reset_revision: i32,
}

impl MobilePluginFormDraft {
    pub(crate) fn selected_plugin(&self) -> Option<&InstalledPlugin> {
        if self.missing_plugin {
            return None;
        }
        self.active_plugins
            .iter()
            .find(|plugin| plugin.manifest.id == self.selected_plugin_id)
    }

    fn plugin_display_name(&self) -> &str {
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

    pub(crate) fn reset_for_close(&mut self) {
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
        self.saved_secret_keys.clear();
        self.cleared_secrets.clear();
        self.has_session = false;
        self.reauth_message.clear();
        self.reauth_mode = false;
        self.retry_action = None;
        self.missing_plugin = false;
        self.plugin_name_fallback.clear();
        self.values = self
            .selected_plugin()
            .map(|plugin| plugin.manifest.default_field_values())
            .unwrap_or_default();
        self.sync_initial_values_from_live(true);
    }

    pub(crate) fn open_for_add(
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

    pub(crate) fn open_for_edit(
        plugin: Option<InstalledPlugin>,
        plugin_id: &str,
        binding: Option<ProfilePluginBindingView>,
        reauth_message: Option<String>,
        retry_action: Option<ReauthRetryAction>,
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
            retry_action,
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
            draft.sync_initial_values_from_live(true);
        }
        draft
    }

    pub(crate) fn apply_binding(&mut self, binding: &ProfilePluginBindingView) {
        self.has_session = binding.has_session;
        self.saved_secret_keys = binding.saved_secret_keys.iter().cloned().collect();
        self.cleared_secrets.clear();
        self.raw_input = binding.raw_input.clone().unwrap_or_default();
        let mut merged = self
            .selected_plugin()
            .map(|plugin| plugin.manifest.default_field_values())
            .unwrap_or_default();
        for (key, value) in &binding.public_fields {
            merged.insert(key.clone(), value.clone());
        }
        self.values = merged;
        self.sync_initial_values_from_live(true);
    }

    pub(crate) fn select_plugin(&mut self, plugin_id: &str) {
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

    pub(crate) fn set_raw_input(&mut self, value: String) {
        // Never mutate initial_raw_input or raw_input_reset while typing so IME composition stays intact.
        self.raw_input = value;
    }

    pub(crate) fn set_field(&mut self, key: &str, value: String) {
        let kind = self
            .selected_plugin()
            .and_then(|plugin| plugin.manifest.fields.iter().find(|f| f.key == key))
            .map(|field| field.kind.clone());
        if matches!(kind, Some(FieldType::Secret)) && !value.is_empty() {
            self.cleared_secrets.remove(key);
        }
        self.values.insert(key.to_owned(), value);
        if matches!(kind, Some(FieldType::Select | FieldType::Checkbox)) {
            self.sync_initial_values_from_live(true);
        }
    }

    pub(crate) fn set_clear_secret(&mut self, key: &str, clear: bool) {
        if clear {
            self.cleared_secrets.insert(key.to_owned());
            self.values.remove(key);
        } else {
            self.cleared_secrets.remove(key);
        }
        self.sync_initial_values_from_live(true);
    }

    pub(crate) fn effective_saved_secrets(&self, edit_mode: bool) -> BTreeSet<String> {
        if !edit_mode {
            return BTreeSet::new();
        }
        self.saved_secret_keys
            .difference(&self.cleared_secrets)
            .cloned()
            .collect()
    }

    pub(crate) fn can_submit(&self, edit_mode: bool) -> bool {
        if edit_mode && self.missing_plugin {
            return false;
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

    pub(crate) fn submission(
        &self,
        edit_mode: bool,
    ) -> Result<MobilePluginSubmissionParts, String> {
        let plugin = self
            .selected_plugin()
            .ok_or_else(|| "请选择有效的导入插件".to_owned())?;
        let manifest = &plugin.manifest;
        let filtered = manifest.filter_visible_fields(&self.values);
        let raw_visible = manifest.raw_input_visible(&self.values);
        let raw_opt = if raw_visible && !self.raw_input.trim().is_empty() {
            Some(self.raw_input.trim().to_owned())
        } else if edit_mode {
            Some(String::new())
        } else {
            None
        };
        let saved = self.effective_saved_secrets(edit_mode);
        manifest
            .validate_submission(
                raw_opt.as_deref().filter(|text| !text.trim().is_empty()),
                &filtered,
                &saved,
            )
            .map_err(|err| format!("{err:#}"))?;
        Ok((
            plugin.manifest.id.clone(),
            raw_opt,
            filtered,
            self.cleared_secrets.iter().cloned().collect(),
        ))
    }

    fn build_field_rows(&self, edit_mode: bool) -> Vec<MobilePluginFieldRow> {
        let Some(manifest) = self.selected_plugin().map(|plugin| &plugin.manifest) else {
            return Vec::new();
        };
        manifest
            .fields
            .iter()
            .map(|field| {
                let kind = match field.kind {
                    FieldType::Text => "text",
                    FieldType::Secret => "secret",
                    FieldType::Checkbox => "checkbox",
                    FieldType::Select => "select",
                };
                let visible = manifest.is_field_visible(field, &self.values);
                let live_value = self
                    .values
                    .get(&field.key)
                    .map(String::as_str)
                    .unwrap_or("");
                let checked = field.kind == FieldType::Checkbox && live_value == "true";
                let (selected_value, selected_label) = if field.kind == FieldType::Select {
                    let value = if live_value.is_empty() {
                        field
                            .default
                            .as_deref()
                            .or_else(|| field.options.first().map(|opt| opt.value.as_str()))
                            .unwrap_or("")
                    } else {
                        live_value
                    };
                    let label = field
                        .options
                        .iter()
                        .find(|opt| opt.value == value)
                        .map(|opt| opt.label.as_str())
                        .unwrap_or(value);
                    (value.to_owned(), label.to_owned())
                } else {
                    (String::new(), String::new())
                };
                // Never place live secret text inside initial_value or snapshots.
                let initial_value = if field.kind == FieldType::Secret {
                    String::new()
                } else {
                    self.initial_values
                        .get(&field.key)
                        .cloned()
                        .unwrap_or_default()
                };
                MobilePluginFieldRow {
                    key: field.key.clone(),
                    label: field.label.clone(),
                    kind: kind.to_owned(),
                    required: field.required,
                    placeholder: field.placeholder.clone(),
                    description: field.description.clone(),
                    advanced: field.advanced,
                    visible,
                    initial_value,
                    checked,
                    selected_value,
                    selected_label,
                    option_values: field.options.iter().map(|opt| opt.value.clone()).collect(),
                    option_labels: field.options.iter().map(|opt| opt.label.clone()).collect(),
                    has_saved_secret: edit_mode && self.saved_secret_keys.contains(&field.key),
                    clear_secret: edit_mode && self.cleared_secrets.contains(&field.key),
                    reset_revision: self.reset_revision,
                }
            })
            .collect()
    }
}

#[derive(Debug, Default)]
pub(crate) struct MobileImportPluginState {
    pub mode: MobileImportMode,
    pub plugins: Vec<MobileImportPluginRow>,
    pub busy: bool,
    pub error: String,
    pub install_reset: i32,
    pub editing_profile_id: Option<String>,
    pub form: MobilePluginFormDraft,
    pub pending_editor: Option<PendingEditorOpen>,
    pub pending_reauth_retry: Option<ReauthRetryAction>,
}

impl MobileImportPluginState {
    pub(crate) fn open(store: &Store) -> Self {
        let mut state = Self::default();
        let _ = state.reload_catalog(store, Language::SimplifiedChinese);
        state
    }

    pub(crate) fn reload_catalog(
        &mut self,
        store: &Store,
        language: Language,
    ) -> anyhow::Result<Vec<InstalledPlugin>> {
        let installed = store.list_import_plugins()?;
        self.plugins = installed
            .iter()
            .map(|plugin| MobileImportPluginRow {
                id: plugin.manifest.id.clone(),
                name: plugin.manifest.name.clone(),
                version: plugin.manifest.version.clone(),
                description: plugin.manifest.description.clone(),
                enabled: plugin.is_active(),
                before_activate: plugin.manifest.lifecycle.before_activate,
                source: if plugin.manifest.matcher.schemes.is_empty() {
                    plugin.manifest.matcher.url_prefixes.join(" · ")
                } else {
                    plugin
                        .manifest
                        .matcher
                        .schemes
                        .iter()
                        .map(|scheme| format!("{scheme}://"))
                        .collect::<Vec<_>>()
                        .join(" · ")
                },
                error: if plugin.approved {
                    String::new()
                } else {
                    language
                        .text(
                            "插件签名或内容已变化，请停用后重新启用",
                            "Plugin files changed; re-enable to approve",
                        )
                        .to_owned()
                },
                invalid: !plugin.approved,
            })
            .collect();
        if self.editing_profile_id.is_none() {
            let active: Vec<InstalledPlugin> = installed
                .iter()
                .filter(|plugin| plugin.is_active())
                .cloned()
                .collect();
            let preferred = (!self.form.selected_plugin_id.is_empty())
                .then_some(self.form.selected_plugin_id.clone());
            let prev_reset = self.form.reset_revision;
            let prev_input_reset = self.form.raw_input_reset;
            let same_ids = self.form.active_plugins.len() == active.len()
                && self
                    .form
                    .active_plugins
                    .iter()
                    .zip(active.iter())
                    .all(|(a, b)| a.digest == b.digest && a.manifest.id == b.manifest.id);
            if !same_ids || self.form.selected_plugin_id.is_empty() {
                self.form = MobilePluginFormDraft::open_for_add(
                    active,
                    preferred.as_deref(),
                    prev_reset,
                    prev_input_reset,
                );
            }
        }
        Ok(installed)
    }

    pub(crate) fn open_add(
        &mut self,
        store: &Store,
        preferred_id: Option<&str>,
        language: Language,
    ) {
        self.editing_profile_id = None;
        self.pending_reauth_retry = None;
        let active: Vec<InstalledPlugin> = self
            .reload_catalog(store, language)
            .unwrap_or_default()
            .into_iter()
            .filter(|plugin| plugin.is_active())
            .collect();
        self.form = MobilePluginFormDraft::open_for_add(
            active,
            preferred_id,
            self.form.reset_revision,
            self.form.raw_input_reset,
        );
    }

    pub(crate) fn open_use_plugin(&mut self, store: &Store, plugin_id: &str, language: Language) {
        self.mode = MobileImportMode::Plugin;
        self.open_add(store, Some(plugin_id), language);
        self.pending_editor = Some(PendingEditorOpen {
            selected_id: String::new(),
            profile_name: String::new(),
        });
    }

    pub(crate) fn open_edit(
        &mut self,
        session: &Session,
        profile_id: &str,
        reauth_message: Option<String>,
        retry_action: Option<ReauthRetryAction>,
        language: Language,
    ) {
        let _ = self.reload_catalog(&session.store, language);
        let Some(profile) = session.profiles.iter().find(|p| p.id == profile_id) else {
            self.close_editor();
            return;
        };
        let Some(plugin_id) = profile.plugin_id() else {
            self.close_editor();
            return;
        };
        let plugin = session.store.load_import_plugin(plugin_id).ok();
        let binding = session.profile_plugin_binding(profile_id).ok().flatten();
        let effective_plugin_id = binding
            .as_ref()
            .map(|view| view.plugin_id.clone())
            .unwrap_or_else(|| plugin_id.to_owned());
        self.mode = MobileImportMode::Standard;
        self.editing_profile_id = Some(profile_id.to_owned());
        self.form = MobilePluginFormDraft::open_for_edit(
            plugin,
            &effective_plugin_id,
            binding,
            reauth_message,
            retry_action,
            self.form.reset_revision,
            self.form.raw_input_reset,
        );
    }

    pub(crate) fn open_reauth_from_notice(
        &mut self,
        session: &Session,
        profile_id: &str,
        reauth_message: Option<String>,
        language: Language,
    ) {
        let retry = self.pending_reauth_retry.take();
        let name = session
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        self.open_edit(
            session,
            profile_id,
            Some(reauth_message.unwrap_or_else(|| {
                language
                    .text(
                        "登录态已失效，请检查或更新凭据后重新认证。",
                        "Session expired. Review credentials and re-authenticate.",
                    )
                    .to_owned()
            })),
            retry,
            language,
        );
        self.pending_editor = Some(PendingEditorOpen {
            selected_id: profile_id.to_owned(),
            profile_name: name,
        });
    }

    pub(crate) fn mark_reauth_required(
        &mut self,
        store: &Store,
        profile_id: &str,
        message: String,
    ) {
        if self.editing_profile_id.as_deref() != Some(profile_id) {
            return;
        }
        self.form.reauth_mode = true;
        self.form.reauth_message = message;
        if let Ok(Some(binding)) = store.load_profile_plugin_binding(profile_id) {
            self.form.has_session = binding.session.is_some();
        }
    }

    pub(crate) fn close_editor(&mut self) {
        self.editing_profile_id = None;
        self.mode = MobileImportMode::Standard;
        self.form.reset_for_close();
    }

    pub(crate) fn set_mode(&mut self, store: &Store, mode: &str, language: Language) {
        if mode == "plugin" {
            self.mode = MobileImportMode::Plugin;
            self.editing_profile_id = None;
            let active: Vec<InstalledPlugin> = self
                .reload_catalog(store, language)
                .unwrap_or_default()
                .into_iter()
                .filter(|plugin| plugin.is_active())
                .collect();
            let same_ids = self.form.active_plugins.len() == active.len()
                && self
                    .form
                    .active_plugins
                    .iter()
                    .zip(active.iter())
                    .all(|(a, b)| a.digest == b.digest && a.manifest.id == b.manifest.id);
            if !same_ids || self.form.selected_plugin_id.is_empty() {
                self.form = MobilePluginFormDraft::open_for_add(
                    active,
                    None,
                    self.form.reset_revision,
                    self.form.raw_input_reset,
                );
            }
        } else {
            self.mode = MobileImportMode::Standard;
        }
    }

    pub(crate) fn plugin_is_enabled(&self, id: &str) -> bool {
        self.plugins
            .iter()
            .find(|plugin| plugin.id == id)
            .is_some_and(|plugin| plugin.enabled)
    }

    pub(crate) fn take_projection(&mut self) -> PluginManagerProjection {
        let editing = self.editing_profile_id.is_some();
        let selected = self.form.selected_plugin();
        let manifest = selected.map(|plugin| &plugin.manifest);
        let values = &self.form.values;
        let ids: Vec<String> = self
            .form
            .active_plugins
            .iter()
            .map(|plugin| plugin.manifest.id.clone())
            .collect();
        let options: Vec<String> = self
            .form
            .active_plugins
            .iter()
            .map(|plugin| plugin.manifest.name.clone())
            .collect();
        let selected_label = selected
            .map(|plugin| plugin.manifest.name.clone())
            .unwrap_or_default();
        let selected_summary = selected
            .map(|plugin| plugin.manifest.description.clone())
            .unwrap_or_default();
        let selected_before_activate =
            selected.is_some_and(|plugin| plugin.manifest.lifecycle.before_activate);
        let (
            show_input,
            input_required,
            input_label,
            input_placeholder,
            input_description,
            has_advanced,
            expand_advanced,
        ) = if let Some(manifest) = manifest {
            let spec = manifest.input.as_ref();
            (
                manifest.raw_input_visible(values),
                manifest.raw_input_required(values),
                spec.map(|s| s.label.clone()).unwrap_or_default(),
                spec.map(|s| s.placeholder.clone()).unwrap_or_default(),
                spec.map(|s| s.description.clone()).unwrap_or_default(),
                manifest.has_visible_advanced_fields(values),
                manifest.should_expand_advanced(values),
            )
        } else {
            (
                false,
                false,
                String::new(),
                String::new(),
                String::new(),
                false,
                false,
            )
        };
        let fields = self.form.build_field_rows(editing);
        let can_submit = self.form.can_submit(editing);
        let pending_editor = self.pending_editor.take();
        PluginManagerProjection {
            plugins: self.plugins.clone(),
            busy: self.busy,
            error: self.error.clone(),
            install_reset: self.install_reset,
            import_mode: self.mode.as_str(),
            options,
            ids,
            selected_id: self.form.selected_plugin_id.clone(),
            selected_label,
            selected_summary,
            selected_before_activate,
            show_input,
            input_required,
            input_label,
            input_placeholder,
            input_description,
            input_initial: self.form.initial_raw_input.clone(),
            input_reset: self.form.raw_input_reset,
            fields,
            has_advanced,
            expand_advanced,
            can_submit,
            edit_is_plugin: editing,
            edit_plugin_name: if editing {
                self.form.plugin_display_name().to_owned()
            } else {
                String::new()
            },
            edit_plugin_missing: editing && self.form.missing_plugin,
            edit_plugin_has_session: editing && self.form.has_session,
            edit_plugin_reauth_mode: editing && self.form.reauth_mode,
            edit_plugin_reauth_message: if editing {
                self.form.reauth_message.clone()
            } else {
                String::new()
            },
            editing,
            pending_editor,
        }
    }
}

pub(crate) fn profile_plugin_label(profile: &core::config::Profile, language: Language) -> String {
    if !profile.is_plugin() {
        return String::new();
    }
    language.text("插件", "Plugin").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_mobile_runtime::NativeHost;
    use serde_json::{Value, json};
    use std::sync::Arc;

    struct FakeHost;
    impl NativeHost for FakeHost {
        fn request(&self, _: Value) -> anyhow::Result<Value> {
            Ok(json!({"ok":true}))
        }
    }

    fn write_test_plugin(root: &std::path::Path) -> std::path::PathBuf {
        let dir = root.join("nextin");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "ive4.nextin",
                "name": "Nextin",
                "version": "0.2.0",
                "lifecycle": { "before_activate": true },
                "input": {
                    "enabled": true,
                    "required": true,
                    "label": "Nextin 链接",
                    "visible_when": { "field": "import_mode", "equals": "nextin_link" }
                },
                "fields": [
                    {
                        "key": "import_mode",
                        "label": "导入方式",
                        "type": "select",
                        "required": true,
                        "default": "panel_login",
                        "options": [
                            { "value": "panel_login", "label": "面板登录" },
                            { "value": "nextin_link", "label": "一键链接" },
                            { "value": "mihomo_url", "label": "仅 YAML" }
                        ]
                    },
                    {
                        "key": "panel_url",
                        "label": "面板地址",
                        "type": "text",
                        "required": true,
                        "visible_when": { "field": "import_mode", "equals": "panel_login" }
                    },
                    {
                        "key": "password",
                        "label": "密码",
                        "type": "secret",
                        "required": true,
                        "visible_when": { "field": "import_mode", "equals": "panel_login" }
                    },
                    {
                        "key": "mihomo_url",
                        "label": "YAML 地址",
                        "type": "secret",
                        "required": true,
                        "advanced": true,
                        "visible_when": { "field": "import_mode", "equals": "mihomo_url" }
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.join("entry.js"),
            "function resolve(){ return { action:'result', yaml:'proxies: []\\nrules: [MATCH,DIRECT]\\n', name:'Test', session:{t:'s1'} }; }",
        )
        .unwrap();
        dir
    }

    #[tokio::test]
    async fn android_plugin_state_redacts_secrets_and_tracks_conditional_visibility() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("client");
        std::fs::create_dir_all(&data).unwrap();
        let mut session = Session::open(data, Arc::new(FakeHost)).unwrap();
        let plugin_dir = write_test_plugin(dir.path());
        session
            .install_import_plugin(&plugin_dir.display().to_string())
            .await
            .unwrap();

        let profile = session
            .import_with_plugin(
                "ive4.nextin",
                None,
                None,
                BTreeMap::from([
                    ("import_mode".into(), "panel_login".into()),
                    ("panel_url".into(), "https://panel.example.invalid".into()),
                    ("password".into(), "secret-pw".into()),
                ]),
            )
            .await
            .unwrap();

        let mut state = MobileImportPluginState::open(&session.store);
        assert_eq!(state.plugins.len(), 1);
        assert!(state.plugins[0].enabled);

        state.set_mode(&session.store, "plugin", Language::SimplifiedChinese);
        let initial = state.take_projection();
        assert_eq!(initial.import_mode, "plugin");
        assert!(!initial.show_input);
        assert!(!initial.expand_advanced);
        assert!(!initial.can_submit);

        // Typing never churns reset_revision and never echoes secrets into projection.
        let panel_rev = initial.fields[1].reset_revision;
        state
            .form
            .set_field("panel_url", "https://panel.example.invalid".into());
        state.form.set_field("password", "typed-secret".into());
        let after_typing = state.take_projection();
        assert!(after_typing.can_submit);
        assert_eq!(after_typing.fields[1].reset_revision, panel_rev);
        assert_eq!(after_typing.fields[2].initial_value, "");
        assert!(!format!("{after_typing:?}").contains("typed-secret"));

        // Switching to mihomo_url exposes only an advanced field -> expand_advanced becomes true.
        state.form.set_field("import_mode", "mihomo_url".into());
        let mihomo = state.take_projection();
        assert!(mihomo.has_advanced);
        assert!(mihomo.expand_advanced);
        assert!(!mihomo.can_submit);

        // Edit/reauth loads redacted binding and preserves retry action cleanly.
        state.pending_reauth_retry = Some(ReauthRetryAction::Activate(profile.id.clone()));
        state.open_reauth_from_notice(
            &session,
            &profile.id,
            Some("session expired".into()),
            Language::SimplifiedChinese,
        );
        let edit = state.take_projection();
        assert!(edit.edit_is_plugin);
        assert!(edit.edit_plugin_reauth_mode);
        assert_eq!(edit.edit_plugin_reauth_message, "session expired");
        assert!(edit.edit_plugin_has_session);
        assert!(edit.pending_editor.is_some());
        assert!(!format!("{edit:?}").contains("secret-pw"));
        assert_eq!(
            state.form.retry_action,
            Some(ReauthRetryAction::Activate(profile.id))
        );
    }
}
